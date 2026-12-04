//! #9957/#10132: pin the production fragment-association reverse-info boundary.
//!
//! The AF_INET non-first NAT64 builder requires `Nat64ReverseInfo`. #10132 now
//! wires that payload through the AF_INET association installed on an admitted
//! reverse first-fragment session hit, while ordinary same-family association
//! installs continue to pass `None`. The NAT64 lookup returns the optional
//! reverse payload; the ordinary same-family lookup still discards it.
//!
//! The end-to-end regression in `tests_nat64_tunnel.rs` proves the packet
//! disposition; this source guard makes the producer/consumer wiring itself
//! load-bearing.
//!
//! The census matches method FAMILIES, not frozen names: an audited entrypoint
//! is `install`/`lookup` or any `_`-suffixed variant (`install_with_session`,
//! `lookup_with_session`, ...). #11359 renamed both production entrypoints to
//! their `_with_session` forms without changing the wiring, and the frozen-name
//! census went stale (#12941): it demanded 2 production callers and found 0 on
//! a healthy master. Family matching keeps the census pinned to the same
//! admission/consult boundary across parameter-growth renames while every
//! FAIL-ON-REVERT direction below stays loud.
//!
//! FAIL-ON-REVERT: adding a production `.frag_assoc.install*(...)` or
//! `.frag_assoc.lookup*(...)` caller anywhere in the tree, moving either
//! audited callsite out of `afxdp/poll_descriptor/frag_assoc.rs`, removing the
//! ordinary `None` install, or dropping the NAT64 reverse binding reds this
//! test. Test-only low-level fixtures are excluded by filename.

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

fn is_test_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.contains("test"))
}

/// Remove comment-only lines while preserving line numbers.
///
/// This deliberately matches the established source-guard convention in this
/// crate: a call in prose cannot satisfy the guard, while a call on a code line
/// remains visible even when it has a trailing comment.
fn code_only(source: &str) -> String {
    source
        .lines()
        .map(|line| {
            if line.trim_start().starts_with("//") {
                ""
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn production_sources() -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    rust_sources(&repo_src(), &mut files);
    files.sort();
    assert!(
        files.len() > 100,
        "scanned only {} Rust sources under {}; this guard is not reading the crate it claims to audit",
        files.len(),
        repo_src().display()
    );
    files
        .into_iter()
        .filter(|path| !is_test_file(path))
        .map(|path| {
            let source = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            (path, code_only(&source))
        })
        .collect()
}

#[derive(Debug)]
struct Site {
    file: PathBuf,
    line: usize,
    offset: usize,
    method: String,
    third_arg: Option<String>,
}

fn rel(path: &Path) -> String {
    path.strip_prefix(repo_src())
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn line_at(source: &str, offset: usize) -> usize {
    source[..offset].bytes().filter(|byte| *byte == b'\n').count() + 1
}

fn skip_ws(source: &str, mut offset: usize) -> usize {
    while source
        .as_bytes()
        .get(offset)
        .is_some_and(|byte| byte.is_ascii_whitespace())
    {
        offset += 1;
    }
    offset
}

fn is_ident_start(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphabetic()
}

fn is_ident_continue(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphanumeric()
}

fn identifier_at(source: &str, offset: usize) -> Option<(&str, usize)> {
    let bytes = source.as_bytes();
    if !bytes.get(offset).is_some_and(|byte| is_ident_start(*byte)) {
        return None;
    }
    let mut end = offset + 1;
    while bytes.get(end).is_some_and(|byte| is_ident_continue(*byte)) {
        end += 1;
    }
    Some((&source[offset..end], end))
}

/// Whether a called method belongs to the audited `family`: the bare verb or a
/// snake-case `_`-suffixed variant (`install`, `install_with_session`, ...).
/// Parameter-growth renames keep the `_`-suffix convention (#11359), so the
/// family — not a frozen name — is the stable identity of the audited boundary
/// (#12941). An identifier that merely starts with the verb (`installation`)
/// is a different method and stays outside the census.
fn in_method_family(method: &str, family: &str) -> bool {
    method == family || method.starts_with(&(family.to_owned() + "_"))
}

/// Find a method call after either a direct `.frag_assoc` receiver or a local
/// alias. Whitespace/newlines between every receiver component are accepted.
/// Returns the called method name and the offset of its opening parenthesis.
fn method_after_receiver(source: &str, receiver_end: usize) -> Option<(&str, usize)> {
    let dot = skip_ws(source, receiver_end);
    if source.as_bytes().get(dot) != Some(&b'.') {
        return None;
    }
    let method_start = skip_ws(source, dot + 1);
    let (method, method_end) = identifier_at(source, method_start)?;
    let open = skip_ws(source, method_end);
    (source.as_bytes().get(open) == Some(&b'(')).then_some((method, open))
}

/// Find local names assigned a value containing the fragment-association field.
/// The right-hand side is read through its semicolon so multiline aliases are
/// covered instead of relying on the current formatting.
fn frag_assoc_aliases(source: &str) -> Vec<String> {
    let mut aliases = Vec::new();
    let mut search_from = 0usize;
    while let Some(relative) = source[search_from..].find("let") {
        let let_start = search_from + relative;
        let before_is_ident = let_start > 0
            && source
                .as_bytes()
                .get(let_start - 1)
                .is_some_and(|byte| is_ident_continue(*byte));
        let after_let = let_start + 3;
        let after_is_ident = source
            .as_bytes()
            .get(after_let)
            .is_some_and(|byte| is_ident_continue(*byte));
        if before_is_ident || after_is_ident {
            search_from = after_let;
            continue;
        }
        let mut cursor = skip_ws(source, after_let);
        if source.get(cursor..cursor + 4) == Some("mut ") {
            cursor = skip_ws(source, cursor + 4);
        }
        let Some((name, name_end)) = identifier_at(source, cursor) else {
            search_from = after_let;
            continue;
        };
        let Some(eq_relative) = source[name_end..].find('=') else {
            search_from = name_end;
            continue;
        };
        let equal = name_end + eq_relative;
        let Some(semi_relative) = source[equal + 1..].find(';') else {
            search_from = equal + 1;
            continue;
        };
        let semi = equal + 1 + semi_relative;
        let rhs = &source[equal + 1..semi];
        if rhs.contains("frag_assoc") {
            aliases.push(name.to_string());
        }
        search_from = semi + 1;
    }
    aliases.sort();
    aliases.dedup();
    aliases
}

fn balanced_call_end(source: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, ch) in source[open..].char_indices() {
        let absolute = open + idx;
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
                if depth == 0 {
                    return Some(absolute);
                }
            }
            _ => {}
        }
    }
    None
}

fn third_argument(source: &str, open: usize, close: usize) -> Option<String> {
    let mut depth = 0usize;
    let mut arg_start = open + 1;
    let mut commas = 0usize;
    for (idx, ch) in source[open + 1..close].char_indices() {
        let absolute = open + 1 + idx;
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => {
                if commas == 2 {
                    return Some(source[arg_start..absolute].trim().to_string());
                }
                commas += 1;
                arg_start = absolute + 1;
            }
            _ => {}
        }
    }
    (commas == 2).then(|| source[arg_start..close].trim().to_string())
}

/// All calls of an `install`/`lookup`-family method (see `in_method_family`)
/// on a `.frag_assoc` receiver or on a local alias of one.
fn method_sites_in_source(path: &Path, source: &str, family: &str) -> Vec<Site> {
    let mut starts = Vec::new();
    let mut search_from = 0usize;
    while let Some(relative) = source[search_from..].find(".frag_assoc") {
        let start = search_from + relative;
        let receiver_end = start + ".frag_assoc".len();
        if let Some((method, open)) = method_after_receiver(source, receiver_end)
            && in_method_family(method, family)
        {
            starts.push((start, open, method));
        }
        search_from = receiver_end;
    }
    for alias in frag_assoc_aliases(source) {
        let mut search_from = 0usize;
        while let Some(relative) = source[search_from..].find(&alias) {
            let start = search_from + relative;
            let before_is_ident = start > 0
                && source
                    .as_bytes()
                    .get(start - 1)
                    .is_some_and(|byte| is_ident_continue(*byte));
            let alias_end = start + alias.len();
            let after_is_ident = source
                .as_bytes()
                .get(alias_end)
                .is_some_and(|byte| is_ident_continue(*byte));
            if !before_is_ident
                && !after_is_ident
                && let Some((method, open)) = method_after_receiver(source, alias_end)
                && in_method_family(method, family)
            {
                starts.push((start, open, method));
            }
            search_from = alias_end;
        }
    }
    starts.sort_unstable();
    starts.dedup();
    starts
        .into_iter()
        .map(|(offset, open, method)| {
            let close = balanced_call_end(source, open).unwrap_or_else(|| {
                panic!(
                    "unbalanced {family} call at {}:{}",
                    rel(path),
                    line_at(source, offset)
                )
            });
            Site {
                file: path.to_path_buf(),
                line: line_at(source, offset),
                offset,
                method: method.to_string(),
                third_arg: third_argument(source, open, close),
            }
        })
        .collect()
}

fn production_method_sites(family: &str) -> Vec<Site> {
    let mut sites = production_sources()
        .into_iter()
        .filter(|(_, source)| source.contains("frag_assoc"))
        .flat_map(|(path, source)| method_sites_in_source(&path, &source, family))
        .collect::<Vec<_>>();
    sites.sort_by(|left, right| (&left.file, left.offset).cmp(&(&right.file, right.offset)));
    sites
}

fn listed(sites: &[Site]) -> Vec<String> {
    sites
        .iter()
        .map(|site| format!("{}:{} {}", rel(&site.file), site.line, site.method))
        .collect()
}

/// Reload a production file's comment-stripped text for per-site checks.
///
/// `production_method_sites` drops the source strings, but `Site.offset` is
/// relative to `code_only` output, so re-reading the same file reproduces the
/// exact text the offset was computed against.
fn code_source_for(path: &Path) -> String {
    let raw =
        fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    code_only(&raw)
}

fn lookup_discards_reverse(source: &str, offset: usize) -> bool {
    let statement_start = source[..offset].rfind(';').map_or(0, |idx| idx + 1);
    let compact = source[statement_start..offset]
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>();
    compact.contains("let(decision,_reverse)=")
}

/// Return `(fn_name, fn_body)` for the top-level function enclosing `offset` in
/// comment-stripped `source`. Used to verify that each `frag_assoc` installer
/// guards its own NAT64 vs non-NAT64 domain rather than keying on a frozen
/// caller count (#17290).
fn enclosing_fn(source: &str, offset: usize) -> Option<(String, &str)> {
    let prefix = &source[..offset];
    let mut search_end = prefix.len();
    while let Some(pos) = prefix[..search_end].rfind("fn ") {
        let before_ok = pos == 0
            || !is_ident_continue(prefix.as_bytes()[pos - 1]);
        if before_ok {
            let name_start = skip_ws(source, pos + 3);
            if let Some((name, name_end)) = identifier_at(source, name_start) {
                // Find the function's opening `{` after its parameter/return list.
                let mut cursor = name_end;
                let bytes = source.as_bytes();
                let mut paren = 0usize;
                while cursor < source.len() {
                    match bytes[cursor] {
                        b'(' => paren += 1,
                        b')' => paren = paren.saturating_sub(1),
                        b'{' if paren == 0 => {
                            if let Some(close) = balanced_call_end(source, cursor)
                                && offset >= cursor
                                && offset <= close
                            {
                                return Some((name.to_string(), &source[cursor..=close]));
                            }
                            break;
                        }
                        b';' if paren == 0 => break,
                        _ => {}
                    }
                    cursor += 1;
                }
            }
        }
        search_end = pos;
    }
    None
}

/// Verify `arg` carries `nat64_reverse` gated on equality (`==`) with
/// `AF_INET` (rejecting `AF_INET6` and `!= AF_INET` — #17290).
fn has_af_inet_equality_guard(arg: &str) -> bool {
    let compact: String = arg.chars().filter(|c| !c.is_whitespace()).collect();
    if !contains_standalone_ident(&compact, "nat64_reverse") {
        return false;
    }
    let bytes = compact.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = compact[search..].find("AF_INET") {
        let pos = search + rel;
        let end = pos + "AF_INET".len();
        let after_ok = !bytes.get(end).is_some_and(|b| is_ident_continue(*b));
        if after_ok {
            // Accept `==AF_INET` or `==libc::AF_INET` (reject `!=` and bare mention).
            let before = &compact[..pos];
            let eq_before = before.ends_with("==") || before.ends_with("==libc::");
            if eq_before {
                return true;
            }
        }
        search = end;
    }
    false
}

fn contains_standalone_ident(text: &str, ident: &str) -> bool {
    let bytes = text.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = text[search..].find(ident) {
        let pos = search + rel;
        let end = pos + ident.len();
        let before_ok = pos == 0 || !is_ident_continue(bytes[pos - 1]);
        let after_ok = !bytes.get(end).is_some_and(|b| is_ident_continue(*b));
        if before_ok && after_ok {
            return true;
        }
        search = end;
    }
    false
}

/// True iff `compact_body` checks `decision.nat.nat64` positively (not preceded
/// by `!`), proving a non-NAT64 installer rejects NAT64 rather than gating ON
/// NAT64 (`!decision.nat.nat64`) — #17290.
fn excludes_nat64_without_negation(compact_body: &str) -> bool {
    let needle = "decision.nat.nat64";
    let bytes = compact_body.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = compact_body[search..].find(needle) {
        let pos = search + rel;
        if pos == 0 || bytes[pos - 1] != b'!' {
            return true;
        }
        search = pos + needle.len();
    }
    false
}

#[test]
fn production_fragment_association_installs_keep_family_specific_reverse_info_9957() {
    let sites = production_method_sites("install");
    let listing = listed(&sites);
    assert!(
        !sites.is_empty(),
        "#9957/#10132 expected production FragAssoc install-family callers, found none"
    );
    assert!(
        sites
            .iter()
            .all(|site| rel(&site.file) == "afxdp/poll_descriptor/frag_assoc.rs"),
        "#9957/#10132 production association installs moved outside the audited \
         poll-descriptor module: {listing:?}"
    );

    // #17290: classify EVERY production install site by its real invariant
    // rather than pinning a frozen caller count (which broke when #13526 added
    // `missing_neighbor_install_fragment_assoc` with `reverse = None`):
    //   - Exactly ONE NAT64 install site passes `nat64_reverse` gated on
    //     `== AF_INET` inside a NAT64-gated function (`!decision.nat.nat64`).
    //   - Every other production install site MUST pass `None` for reverse info
    //     and explicitly exclude NAT64 (positive `decision.nat.nat64` guard) so
    //     ordinary same-family / plain / missing-neighbor installs can never
    //     populate `Nat64ReverseInfo`.
    let mut nat64_sites = Vec::new();
    let mut non_nat64_sites = Vec::new();
    let mut violations = Vec::new();

    for site in &sites {
        let source = code_source_for(&site.file);
        let Some((fn_name, fn_body)) = enclosing_fn(&source, site.offset) else {
            violations.push(format!(
                "{}:{} {} has no enclosing fn body",
                rel(&site.file),
                site.line,
                site.method
            ));
            continue;
        };
        let compact_body: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        match site.third_arg.as_deref() {
            Some("None") => {
                // Non-NAT64 installer: must exclude `decision.nat.nat64` (without `!`).
                if !excludes_nat64_without_negation(&compact_body) {
                    violations.push(format!(
                        "{}:{} ({fn_name}) passes reverse=None without a positive decision.nat.nat64 exclusion",
                        rel(&site.file),
                        site.line
                    ));
                }
                non_nat64_sites.push(format!("{}:{} ({fn_name})", rel(&site.file), site.line));
            }
            Some(arg) if has_af_inet_equality_guard(arg) => {
                if !compact_body.contains("!decision.nat.nat64") {
                    violations.push(format!(
                        "{}:{} ({fn_name}) passes nat64_reverse without gating on !decision.nat.nat64",
                        rel(&site.file),
                        site.line
                    ));
                }
                nat64_sites.push(format!("{}:{} ({fn_name})", rel(&site.file), site.line));
            }
            other => {
                violations.push(format!(
                    "{}:{} ({fn_name}) passes unexpected reverse arg {other:?} \
                     (must be `None` for non-NAT64 or `== AF_INET`-gated `nat64_reverse` for NAT64)",
                    rel(&site.file),
                    site.line
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "#9957/#10132 fragment-association install invariant violation(s):\n  {}",
        violations.join("\n  ")
    );
    assert_eq!(
        nat64_sites.len(),
        1,
        "#10132 expected exactly 1 NAT64 AF_INET reverse-info install site, found {nat64_sites:?} (all: {listing:?})"
    );
    assert!(
        !non_nat64_sites.is_empty(),
        "#9957 expected at least 1 ordinary same-family/plain reverse=None install site (all: {listing:?})"
    );
}

#[test]
fn production_fragment_association_lookups_preserve_nat64_reverse_9957() {
    let sites = production_method_sites("lookup");
    let listing = listed(&sites);
    assert!(
        !sites.is_empty(),
        "#9957/#10132 expected production fragment-association lookup callers, found none"
    );
    assert!(
        sites
            .iter()
            .all(|site| rel(&site.file) == "afxdp/poll_descriptor/frag_assoc.rs"),
        "#9957/#10132 production association lookups moved outside the audited \
         poll-descriptor module: {listing:?}"
    );
    let mut preserving = Vec::new();
    let mut discarding = Vec::new();
    let mut unclassified = Vec::new();
    for site in &sites {
        let source = code_source_for(&site.file);
        let statement_start = source[..site.offset].rfind(';').map_or(0, |idx| idx + 1);
        let binding: String = source[statement_start..site.offset]
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        let label = format!("{}:{} {}", rel(&site.file), site.line, site.method);
        if binding.contains("let(decision,reverse)=") {
            preserving.push(label);
        } else if binding.contains("let(decision,_reverse)=") {
            discarding.push(label);
        } else {
            unclassified.push(format!("{label} (binding={binding})"));
        }
    }
    assert!(
        unclassified.is_empty(),
        "#9957/#10132 unclassified fragment-association lookup binding(s): {unclassified:?}"
    );
    assert_eq!(
        preserving.len(),
        1,
        "#10132 expected exactly 1 NAT64 reverse-preserving lookup site, found {preserving:?} (all: {listing:?})"
    );
    assert!(
        !discarding.is_empty(),
        "#9957 expected at least 1 ordinary reverse-discarding lookup site (all: {listing:?})"
    );
}

#[test]
fn parser_handles_multiline_fragment_association_receiver_9957() {
    let source = code_only(
        "let result = forwarding.nat64\n    .frag_assoc\n    .install_with_session(\n        key,\n        decision,\n        None,\n        now,\n        generation,\n        owner,\n    );",
    );
    let sites = method_sites_in_source(Path::new("synthetic.rs"), &source, "install");
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].method, "install_with_session");
    assert_eq!(sites[0].third_arg.as_deref(), Some("None"));
}

#[test]
fn parser_handles_multiline_fragment_association_alias_9957() {
    let source = code_only(
        "let cache = forwarding.nat64.frag_assoc;\ncache\n    .install(\n        key,\n        decision,\n        None,\n        now,\n        generation,\n        owner,\n    );",
    );
    let sites = method_sites_in_source(Path::new("synthetic.rs"), &source, "install");
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].method, "install");
    assert_eq!(sites[0].third_arg.as_deref(), Some("None"));
}

#[test]
fn census_family_excludes_same_prefix_foreign_methods_9957() {
    // `installation(` / `installed(` merely share the verb prefix; without the
    // `_` family boundary they must not count as audited install callers,
    // while the suffixed production entrypoint does.
    let source = code_only(
        "forwarding.nat64.frag_assoc.installation(key, decision, None, now, generation, owner);\nforwarding.nat64.frag_assoc.installed();\nforwarding.nat64.frag_assoc.install_with_session(\n    key,\n    decision,\n    None,\n    now,\n    generation,\n    owner,\n);",
    );
    let sites = method_sites_in_source(Path::new("synthetic.rs"), &source, "install");
    assert_eq!(sites.len(), 1, "{:?}", listed(&sites));
    assert_eq!(sites[0].method, "install_with_session");
    assert_eq!(sites[0].third_arg.as_deref(), Some("None"));
}

#[test]
fn lookup_binding_is_tied_to_the_same_call_9957() {
    let good = code_only(
        "let (decision, _reverse) = forwarding.nat64\n    .frag_assoc\n    .lookup_with_session(\n        &key,\n        now,\n        generation,\n        session_is_live,\n        owner_active,\n    );",
    );
    let good_sites = method_sites_in_source(Path::new("synthetic.rs"), &good, "lookup");
    assert_eq!(good_sites.len(), 1);
    assert_eq!(good_sites[0].method, "lookup_with_session");
    assert!(lookup_discards_reverse(&good, good_sites[0].offset));

    let bad = code_only(
        "let (decision, reverse) = forwarding.nat64\n    .frag_assoc\n    .lookup_with_session(\n        &key,\n        now,\n        generation,\n        session_is_live,\n        owner_active,\n    );",
    );
    let bad_sites = method_sites_in_source(Path::new("synthetic.rs"), &bad, "lookup");
    assert_eq!(bad_sites.len(), 1);
    assert!(!lookup_discards_reverse(&bad, bad_sites[0].offset));
}

#[test]
fn frag_assoc_reverse_guard_rejects_inverted_predicates_17290() {
    assert!(has_af_inet_equality_guard(
        "(addr_family == libc::AF_INET).then_some(nat64_reverse).flatten()"
    ));
    assert!(
        !has_af_inet_equality_guard(
            "(addr_family == libc::AF_INET6).then_some(nat64_reverse).flatten()"
        ),
        "AF_INET6 must not match AF_INET guard"
    );
    assert!(
        !has_af_inet_equality_guard(
            "(addr_family != libc::AF_INET).then_some(nat64_reverse).flatten()"
        ),
        "!= AF_INET must not match == AF_INET guard"
    );
    assert!(!has_af_inet_equality_guard("nat64_reverse"));

    assert!(excludes_nat64_without_negation(
        "ifdecision.nat.nat64||(!plain&&!same){returnfalse;}"
    ));
    assert!(
        !excludes_nat64_without_negation("if!decision.nat.nat64{returnfalse;}"),
        "negated !decision.nat.nat64 must not satisfy non-NAT64 exclusion"
    );
}
