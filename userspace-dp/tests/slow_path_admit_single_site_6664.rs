//! #6664: `is_slow_path_eligible` must be reachable from production code
//! through exactly ONE door — `slow_path_admit` — and both kernel-reinject
//! refusal points must walk through it.
//!
//! WHY A SOURCE GUARD RATHER THAN A BEHAVIOURAL TEST. The second refusal point
//! is the trailing chokepoint in `poll_binding_process_descriptor`, and no test
//! in this crate drives that function. That is not an oversight this issue
//! could fix: it takes a live binding, a UMEM, a descriptor ring and a worker
//! context. So the accounting there is unobservable to the suite, and before
//! #6664 that was demonstrated rather than assumed — a mutation deleting the
//! `poll_descriptor` copy of the fail-closed accounting passed the entire
//! cargo suite.
//!
//! #6664's answer was to collapse the predicate and the accounting into one
//! function so there is a single site to get wrong. This test is what makes
//! that answer load-bearing instead of a convention: reverting either refusal
//! point to a bare `is_slow_path_eligible()` call reds here, at the wiring,
//! which is the property a behavioural test cannot reach.
//!
//! FAIL-ON-REVERT, in both directions:
//!   * a second production call to `is_slow_path_eligible` (e.g. restoring the
//!     `poll_descriptor` chokepoint to call the predicate directly, which
//!     would refuse the frame but never count the drop) -> RED;
//!   * a refusal point that stops calling `slow_path_admit` -> RED;
//!   * the one permitted call moving out of `slow_path_admit`'s body -> RED.
//!
//! SCOPE, stated so a reader does not over-read it. Comment lines are stripped
//! before matching, so no prose here or anywhere else can satisfy this test.
//! Whole files whose NAME contains "test" are excluded; a `#[cfg(test)]` module
//! inlined into a production-named file is NOT excluded and would trip the
//! guard. That is over-strict in the safe direction — it can only deny a new
//! call site, never admit one — and no such module exists today.

use std::fs;
use std::path::{Path, PathBuf};

fn repo_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// True for a file that holds tests rather than production code.
fn is_test_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.contains("test"))
}

/// The file's lines with comment-only lines blanked, so a match can never come
/// from prose. Trailing `// ...` on a code line is left alone: a call written
/// there is still a call.
fn code_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        .lines()
        .map(|l| {
            let t = l.trim_start();
            if t.starts_with("//") { String::new() } else { l.to_string() }
        })
        .collect()
}

struct Site {
    file: PathBuf,
    line: usize,
}

fn production_call_sites(needle: &str) -> Vec<Site> {
    let mut files = Vec::new();
    rust_sources(&repo_src(), &mut files);
    files.sort();
    assert!(
        files.len() > 100,
        "scanned only {} Rust sources under {}; this guard is not reading the \
         crate it claims to audit",
        files.len(),
        repo_src().display()
    );
    let mut sites = Vec::new();
    for path in files {
        if is_test_file(&path) {
            continue;
        }
        for (i, line) in code_lines(&path).iter().enumerate() {
            // `fn <needle>(` is the definition, not a call.
            if line.contains(needle) && !line.contains(&format!("fn {}", needle.trim_end_matches('('))) {
                sites.push(Site { file: path.clone(), line: i + 1 });
            }
        }
    }
    sites
}

fn rel(p: &Path) -> String {
    p.strip_prefix(repo_src())
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

#[test]
fn is_slow_path_eligible_has_exactly_one_production_caller_6664() {
    let sites = production_call_sites("is_slow_path_eligible(");
    let listed: Vec<String> = sites.iter().map(|s| format!("{}:{}", rel(&s.file), s.line)).collect();

    assert_eq!(
        sites.len(),
        1,
        "`is_slow_path_eligible` must be consulted from exactly ONE production \
         site — inside `slow_path_admit`, which also records the fail-closed \
         drop. Found {}: {:?}.\n\
         A second caller is how the predicate and the accounting come apart: \
         the frame is still refused, so no forwarding test changes, but the \
         refusal is never counted and the operator sees a metric frozen at zero \
         — indistinguishable from \"no such packets ever arrived\".",
        sites.len(),
        listed
    );

    let site = &sites[0];
    assert_eq!(
        rel(&site.file),
        "afxdp/tx/dispatch/slow_path.rs",
        "the single caller moved to {}; #6664's invariant is that it lives in \
         `slow_path_admit`",
        rel(&site.file)
    );

    // ...and inside slow_path_admit's body, not merely in the same file.
    let lines = code_lines(&site.file);
    let start = lines
        .iter()
        .position(|l| l.contains("fn slow_path_admit("))
        .expect("slow_path_admit is gone from slow_path.rs");
    let end = lines[start..]
        .iter()
        .position(|l| l == "}")
        .map(|off| start + off)
        .expect("slow_path_admit has no closing brace at column 0");
    assert!(
        site.line > start && site.line <= end + 1,
        "the only `is_slow_path_eligible` call is at line {} but \
         `slow_path_admit`'s body spans {}..={}; the predicate is being \
         consulted outside the one function that also accounts for a refusal",
        site.line,
        start + 1,
        end + 1
    );
}

#[test]
fn both_reinject_refusal_points_call_slow_path_admit_6664() {
    let sites = production_call_sites("slow_path_admit(");
    let mut files: Vec<String> = sites.iter().map(|s| rel(&s.file)).collect();
    files.sort();
    files.dedup();

    assert_eq!(
        files,
        vec![
            "afxdp/poll_descriptor/mod.rs".to_string(),
            "afxdp/tx/dispatch/slow_path.rs".to_string(),
        ],
        "both kernel-reinject refusal points must route through \
         `slow_path_admit`: the filtered `maybe_reinject_slow_path` wrapper in \
         tx/dispatch/slow_path.rs and the trailing chokepoint in \
         poll_binding_process_descriptor. Found {files:?}.\n\
         The chokepoint is not covered by any behavioural test in this crate \
         (it needs a live binding, UMEM and descriptor ring), so this is the \
         only place a regression there is visible."
    );
}

/// #7480: the raw reinject primitive's caller set, pinned.
///
/// `maybe_reinject_slow_path_from_frame` hands ANY parseable L3 frame to the
/// kernel. Its own doc block is what a caller reads before deciding it may
/// bypass `is_slow_path_eligible`, so that enumeration is a security-relevant
/// claim — and it was WRONG. #1946 wrote "the ONE INTENTIONAL unfiltered
/// caller"; #6664 discovered a second (the host-terminated IPsec passthrough in
/// `poll_stages.rs`, which calls the primitive with a SYNTHETIC `LocalDelivery`
/// decision) and corrected the SIBLING comment at the `handle_forward_build_failure`
/// call site while leaving the primitive's own doc saying "ONE". Two spellings
/// of the same fact in one file, disagreeing, with the stale one on the item a
/// caller actually reads.
///
/// A comment cannot be kept true by review, so this pins the set instead. The
/// four production sites are two filtered and two unfiltered:
///
///   * `tx/dispatch/slow_path.rs` x2 — the filtered `maybe_reinject_slow_path`
///     wrapper (routes through `slow_path_admit`), and the UNFILTERED
///     `handle_forward_build_failure` ForwardCandidate fallback;
///   * `poll_descriptor/mod.rs` x1 — the #1913 trailing chokepoint, filtered;
///   * `poll_stages.rs` x1 — the UNFILTERED IPsec passthrough.
///
/// FAIL-ON-REVERT: any new production call site reds here. That is the point —
/// a new caller is a new way to hand an unadjudicated frame to the kernel FIB,
/// and it must be classified as filtered or unfiltered, added to this list, and
/// reflected in the primitive's doc block in the same change.
#[test]
fn raw_reinject_primitive_caller_set_is_pinned_7480() {
    let mut sites = production_call_sites("maybe_reinject_slow_path_from_frame(");
    sites.extend(production_call_sites(
        "maybe_reinject_slow_path_from_frame_with_outlet(",
    ));
    let mut files: Vec<String> = sites.iter().map(|s| rel(&s.file)).collect();
    files.sort();

    let expected = vec![
        "afxdp/poll_descriptor/mod.rs".to_string(),
        "afxdp/poll_stages.rs".to_string(),
        "afxdp/tx/dispatch/slow_path.rs".to_string(),
        "afxdp/tx/dispatch/slow_path.rs".to_string(),
        "afxdp/tx/dispatch/slow_path.rs".to_string(),
    ];

    let listed: Vec<String> = sites
        .iter()
        .map(|s| format!("{}:{}", rel(&s.file), s.line))
        .collect();

    assert_eq!(
        files, expected,
        "the raw reinject primitive's production caller set changed. Found {listed:?}.\n\
         Every caller of either primitive can hand an unadjudicated frame to the \
         kernel FIB, where there is no nftables `hook forward` chain, ip_forward \
         is force-enabled while armed, and rp_filter is 0 on the TUN — so nothing \
         downstream re-checks it. A new site must be classified filtered vs \
         unfiltered, listed here, AND reflected in the primitive's doc block, \
         which is what a future caller reads before bypassing the predicate."
    );
}

/// Extract a brace-delimited block starting at the first `{` at or after
/// `anchor` in comment-stripped source text, skipping string/char literals so
/// literal braces cannot desync brace balance.
fn brace_block_after<'a>(source: &'a str, anchor: &str) -> Option<&'a str> {
    let start_pos = source.find(anchor)?;
    let bytes = source.as_bytes();
    let n = bytes.len();
    // Walk to the opening `{` of the arm or function body (skipping parens for
    // `fn foo(...) -> Ret {`). If `anchor` already ends with `{`, start there.
    // Stop and return `None` on a top-level `;` (`paren == 0`) so a statement
    // like `let _ = adjudication.denial;` cannot skip into a later sibling block.
    let mut i = if anchor.ends_with('{') {
        start_pos + anchor.len() - 1
    } else {
        let mut cursor = start_pos + anchor.len();
        let mut paren = 0usize;
        while cursor < n {
            match bytes[cursor] {
                b'(' => paren += 1,
                b')' => paren = paren.saturating_sub(1),
                b';' if paren == 0 => return None,
                b'{' if paren == 0 => break,
                _ => {}
            }
            cursor += 1;
        }
        cursor
    };
    if i >= n || bytes[i] != b'{' {
        return None;
    }
    let open = i;
    let mut depth = 0usize;
    while i < n {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < n {
                    if bytes[i] == b'\\' {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            b'\'' if i + 2 < n && (bytes[i + 1] == b'\\' || bytes[i + 2] == b'\'') => {
                i += 1;
                if bytes[i] == b'\\' {
                    i += 2;
                }
                while i < n && bytes[i] != b'\'' && bytes[i] != b'\n' {
                    i += 1;
                }
                i += 1;
                continue;
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&source[open..=i]);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// True iff `helper_body` constructs `TransitPolicyAdjudication { ... }` with a
/// `denial` field bound to `denial` (shorthand `denial` or `denial: denial`),
/// independent of field ordering and rejecting `denial: None` (#17290).
fn struct_literal_binds_denial(helper_body: &str) -> bool {
    let Some(block) = brace_block_after(helper_body, "TransitPolicyAdjudication") else {
        return false;
    };
    let inner = block
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or("");
    let mut fields = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                fields.push(compact_ws(&inner[start..idx]));
                start = idx + 1;
            }
            _ => {}
        }
    }
    fields.push(compact_ws(&inner[start..]));
    fields.iter().any(|f| f == "denial" || f == "denial:denial")
}

/// #7480: the NoRoute arm must actually ADJUDICATE before the trailing
/// chokepoint, and must express its refusal as a `PolicyDenied` downgrade.
///
/// WHY A SOURCE GUARD. Same reason as the two above: the call site is inside
/// `poll_binding_process_descriptor`, which no test in this crate can drive (it
/// needs a live binding, a UMEM and a descriptor ring). The policy SEMANTICS are
/// unit-tested against `noroute_policy_denial` and `transit_policy_adjudication`
/// directly; what no behavioural test in this crate can see is whether the arm
/// still calls the adjudication chain and downgrades denied frames.
///
/// #17290: anchored on the composition chain (`NoRoute` arm ->
/// `transit_policy_adjudication` -> `noroute_policy_denial_gated*` ->
/// `noroute_policy_denial_at`) with brace-balanced block extraction rather than
/// requiring an inlined call name or a fixed adjacent `MissingNeighbor` arm
/// (#12906 extracted `transit_policy_adjudication` into `transit_policy.rs`).
///
/// FAIL-ON-REVERT: delete the adjudication call from the NoRoute arm, stop
/// downgrading `adjudication.denial` to `PolicyDenied`, drop the denial field
/// in `transit_policy_adjudication`, or bypass the `#9522` gated entry point
/// (`noroute_policy_denial_gated*`), and this reds.
#[test]
fn noroute_arm_adjudicates_before_reinjecting_7480() {
    let poll_mod = code_lines(&repo_src().join("afxdp/poll_descriptor/mod.rs")).join("\n");
    let arm = brace_block_after(&poll_mod, "ForwardingDisposition::NoRoute => {")
        .expect("the NoRoute arm is gone from poll_descriptor/mod.rs");
    let compact_arm = compact_ws(arm);

    // 1. Follow the adjudication hop: either direct `noroute_policy_denial_gated*(`
    //    in the arm, or the #12906 `transit_policy_adjudication(` helper in
    //    `poll_descriptor/transit_policy.rs`.
    let direct_gated = compact_arm.contains("noroute_policy_denial_gated(")
        || compact_arm.contains("noroute_policy_denial_gated_at(");
    if direct_gated {
        let denial_branch = brace_block_after(arm, "noroute_policy_denial_gated_at(")
            .or_else(|| brace_block_after(arm, "noroute_policy_denial_gated("))
            .expect(
                "direct noroute_policy_denial_gated* call in NoRoute arm must branch on its result",
            );
        assert!(
            compact_ws(denial_branch)
                .contains("decision.resolution.disposition=ForwardingDisposition::PolicyDenied"),
            "the NoRoute arm's direct gated-denial branch no longer downgrades a \
             denied frame to PolicyDenied. The downgrade IS the enforcement: it is \
             what makes the existing chokepoint refuse the frame and account the \
             fail-closed drop."
        );
    } else {
        assert!(
            compact_arm.contains("transit_policy_adjudication(")
                && compact_arm.contains("adjudication.denial"),
            "the NoRoute arm no longer adjudicates the zone pair via \
             `transit_policy_adjudication` (consuming `adjudication.denial`) or a \
             direct `noroute_policy_denial_gated*` call. Without it a NoRoute frame \
             is slow-path eligible and the trailing #1913 chokepoint hands it to \
             the kernel FIB — the #6664/#7480 bypass."
        );

        // 2. The `adjudication.denial` branch itself must downgrade the frame to
        //    `PolicyDenied` (scoped to that branch so a sibling NAT-fence branch
        //    cannot mask dropping the policy-denial downgrade).
        let denial_branch = brace_block_after(arm, "adjudication.denial")
            .expect("the NoRoute arm must branch on `adjudication.denial`");
        assert!(
            compact_ws(denial_branch)
                .contains("decision.resolution.disposition=ForwardingDisposition::PolicyDenied"),
            "the NoRoute `adjudication.denial` branch no longer downgrades a denied \
             frame to PolicyDenied. The downgrade IS the enforcement: it is what makes \
             the existing chokepoint refuse the frame and account the fail-closed drop."
        );

        // 3. Verify `transit_policy_adjudication` calls the #9522 gated entry point
        //    and returns its `denial` verbatim in `TransitPolicyAdjudication`.
        let transit_policy =
            code_lines(&repo_src().join("afxdp/poll_descriptor/transit_policy.rs")).join("\n");
        let helper_body = brace_block_after(&transit_policy, "fn transit_policy_adjudication(")
            .expect("transit_policy_adjudication is gone from poll_descriptor/transit_policy.rs");
        let compact_helper = compact_ws(helper_body);

        let helper_calls_gated = compact_helper
            .contains("letdenial=crate::afxdp::forwarding::noroute_policy_denial_gated(")
            || compact_helper
                .contains("letdenial=crate::afxdp::forwarding::noroute_policy_denial_gated_at(")
            || compact_helper.contains("letdenial=noroute_policy_denial_gated(")
            || compact_helper.contains("letdenial=noroute_policy_denial_gated_at(");
        assert!(
            helper_calls_gated,
            "`transit_policy_adjudication` must bind `let denial =` from the #9522 \
             shared gated entry point (`noroute_policy_denial_gated` / \
             `noroute_policy_denial_gated_at`). Calling the raw helper or dropping \
             the call lets capped/uncapped NoRoute adjudication drift or bypass #7480."
        );
        assert!(
            struct_literal_binds_denial(helper_body),
            "`transit_policy_adjudication` must return the computed `denial` in \
             `TransitPolicyAdjudication` rather than discarding it or substituting None."
        );
    }

    // 4. Always verify `noroute_policy_denial_gated_at` in `afxdp/forwarding/mod.rs`
    //    delegates to `noroute_policy_denial_at` (complete hop chain).
    let fwd_mod = code_lines(&repo_src().join("afxdp/forwarding/mod.rs")).join("\n");
    let gated_body = brace_block_after(&fwd_mod, "fn noroute_policy_denial_gated_at(")
        .expect("noroute_policy_denial_gated_at is gone from afxdp/forwarding/mod.rs");
    assert!(
        compact_ws(gated_body).contains("noroute_policy_denial_at("),
        "`noroute_policy_denial_gated_at` must delegate to `noroute_policy_denial_at`"
    );
}

#[test]
fn brace_block_after_stops_at_semicolon_and_denial_field_order_17290() {
    let discarded = "let _ = adjudication.denial;\nif other { decision.resolution.disposition = ForwardingDisposition::PolicyDenied; }";
    assert!(
        brace_block_after(discarded, "adjudication.denial").is_none(),
        "a semicolon statement must not skip into a later sibling block"
    );
    let branched = "if let Some(r) = adjudication.denial { decision.resolution.disposition = ForwardingDisposition::PolicyDenied; }";
    assert!(brace_block_after(branched, "adjudication.denial").is_some());

    assert!(struct_literal_binds_denial(
        "TransitPolicyAdjudication { denial, from_zone_id }"
    ));
    assert!(struct_literal_binds_denial(
        "TransitPolicyAdjudication { from_zone_id, denial, }"
    ));
    assert!(struct_literal_binds_denial(
        "TransitPolicyAdjudication { from_zone_id, denial: denial }"
    ));
    assert!(!struct_literal_binds_denial(
        "TransitPolicyAdjudication { from_zone_id, denial: None }"
    ));
}
