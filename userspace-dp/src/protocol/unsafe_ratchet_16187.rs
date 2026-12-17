//! #16187: per-directory `unsafe` ratchet over production source.
//!
//! Measured at filing (origin/master `1f3e4e130e`): ~390 word-`unsafe`
//! hits across 64 non-test files under `userspace-dp/src/`, and zero
//! `deny(unsafe_code)` / `forbid` anywhere in the tree — a new `unsafe`
//! anywhere compiled silently. This file is the narrowed survivor of
//! rust-dp R10 (synthesis W1.13): per-directory ratchet cells in the
//! existing #7689 both-directions counting style, plus publication of
//! the measured baseline (below and in `userspace-dp/README.md`).
//! Deliberately NOT done, both unanimously rejected in review:
//! a crate-root `deny(unsafe_code)` (an `#[allow]` on a parent `mod`
//! propagates to whole subtrees — either useless at `afxdp` scope or a
//! 64-entry list nobody reviews; the finder's "~15 modules" was
//! fiction) and splitting `xsk_ffi.rs` (a cohesive xdpilone mirror —
//! ABI → Umem → Socket → rings — whose split destroys upstream
//! diffability for size alone).
//!
//! COUNTING CONTRACT — read this before touching a ceiling.
//! A hit is a whole-word `unsafe` in code, counted per directory
//! (the file's immediate parent under `src/`; crate-root files are
//! `"."`). Production source only:
//!   * comments and string/char bodies are blanked first (the shared
//!     `blank_comments_and_strings`), so prose that merely mentions
//!     `unsafe` — `policy.rs`'s "would be unsafe", a `// SAFETY:`
//!     comment — never counts, and adding a safety comment can never
//!     red this ratchet;
//!   * inline `#[cfg(test)]` / `#[cfg(all(test, ...))]` items — modules,
//!     free functions, `impl` methods, and `impl` blocks — are blanked too
//!     (the shared `blank_cfg_test_items`, #20751), so test-only unsafe inside
//!     a production file is not production surface (while `#[cfg(any(test,
//!     ...))]` remains counted as production);
//!   * files reachable only under `#[cfg(test)]` are excluded via
//!     `cfg_test_modules` (the #12270 declaration graph — keyed on
//!     resolved file paths, transitively closed over `mod`/`include!`,
//!     so `#[path]`-renamed test files are still fixtures). Reachable
//!     from BOTH production and a test declaration counts as
//!     production: the graph admits a target only when every
//!     ungated edge into it starts from a test-only file, for `mod`
//!     targets as for `include!` targets (`declared`, #16187 review
//!     fold — dual `#[path] mod` previously classified such a file
//!     test-only and its unsafe would never have been counted);
//!   * `test_alloc.rs` is named explicitly: it is the #4971 test-only
//!     counting allocator (`#[cfg(test)] mod test_alloc;` at the crate
//!     root), and the declaration graph resolves crate-root modules
//!     against `main/` (its pinned limit, see #12270), so the graph
//!     alone would misclassify this one file as production. Its
//!     allocator internals are test harness, not packet-path surface.
//! Test files are otherwise NOT policed by this ratchet: test-only
//! unsafe (FFI fixture construction, `xsk_ffi_tests.rs`) is reviewed
//! as test code. The seeded-unsafe acceptance check therefore seeds
//! production files; a seeded test-file unsafe staying green is by
//! design, stated here so nobody mistakes it for a hole someone
//! forgot.
//!
//! Residue formerly named here: the previously uncompiled orphan
//! `afxdp/tx/dispatch/tests/nat64_attribution_6922.rs` was restored
//! as a compiled `#[cfg(test)]` fixture by #16465 (`mod
//! nat64_attribution_6922;` in `tx/dispatch/tests/mod.rs`), so the
//! #12270 declaration graph now classifies it as test-only and its
//! 6 hits leave the production population; the
//! `afxdp/tx/dispatch/tests` ceiling is tightened to 0 in the same
//! change, as the improvement arm requires.
//!
//! Both directions, same shape as #7689: a directory that GAINS
//! unsafe reds (lower the ceiling only when unsafe is genuinely
//! removed), and a directory that LOSES unsafe also reds until its
//! ceiling is tightened — an untightened ceiling is room a future
//! unsafe can grow into silently, which is exactly how a ratchet
//! decays into permission. A new directory with any production
//! unsafe has no ceiling and reds by name. Zero ceilings are kept
//! in the table (not omitted) so the directory stays named as
//! covered-at-zero: a first unsafe there is the regression this
//! cell exists to catch (`forwarding_build/`, `session/`,
//! `filter/` … today).
//!
//! FAIL-ON-REVERT / seeded check: add `unsafe {}` to any production
//! file in a covered directory (or a first one in a zero-ceiling
//! directory) and the per-directory cell reds naming the directory,
//! both numbers, and the instruction. Remove a real `unsafe` and the
//! improvement arm reds until the ceiling follows it down.
//!
//! Production/perf impact: none. This file is `#[cfg(test)]`-only;
//! no production code, attribute, or hot-path behaviour changes.

use crate::test_support::source_scan::{
    afxdp_rs_files, blank_cfg_test_items, blank_comments_and_strings, cfg_test_modules,
};

/// Per-directory production `unsafe` ceilings. ONLY EVER DECREASES.
///
/// Reconciled at `93cf45afce` (#20751) against the exact measured census below
/// after consolidating `#[cfg(test)]`-gated item blanking (`blank_cfg_test_items`)
/// into the shared scanner (403 production hits across 26 non-zero directories,
/// 63 covered directories total; 29 previously misattributed `#[cfg(test)]`-gated
/// helper occurrences removed from `.`, `afxdp`, `afxdp/bpf_map`,
/// `afxdp/coordinator/wg_control`, `afxdp/forwarding`, `afxdp/umem`, and `pktio`).
/// Do not widen a ceiling to mask an unaudited addition; audit every production
/// `unsafe` site and re-measure with the stated rule instead.
const UNSAFE_CEILING_PER_DIR: &[(&str, usize)] = &[
    (".", 86),
    ("afxdp", 135),
    ("afxdp/binding_state", 2),
    ("afxdp/bpf_map", 49),
    ("afxdp/coordinator", 0),
    ("afxdp/coordinator/reconcile", 0),
    ("afxdp/coordinator/wg_control", 31),
    ("afxdp/cos", 3),
    ("afxdp/cos/queue_ops", 0),
    ("afxdp/cos/queue_service", 4),
    ("afxdp/forwarding", 11),
    ("afxdp/forwarding_build", 0),
    ("afxdp/forwarding_build/cos", 0),
    ("afxdp/frame", 12),
    ("afxdp/frame/build", 1),
    ("afxdp/frame/rewrite", 1),
    ("afxdp/ha", 0),
    ("afxdp/icmp_embed", 0),
    ("afxdp/mirror", 1),
    ("afxdp/neighbor_dispatch", 0),
    ("afxdp/poll_descriptor", 5),
    ("afxdp/session_glue", 0),
    ("afxdp/session_glue/commands", 0),
    ("afxdp/shared_ops", 0),
    ("afxdp/tx", 8),
    ("afxdp/tx/dispatch", 4),
    ("afxdp/tx/dispatch/tests", 0),
    ("afxdp/tx/drain", 2),
    ("afxdp/tx/transmit", 2),
    ("afxdp/types", 1),
    ("afxdp/types/forwarding", 0),
    ("afxdp/types/shared_cos_lease", 0),
    ("afxdp/umem", 8),
    ("afxdp/wg", 5),
    ("afxdp/worker", 3),
    ("afxdp/worker/cos", 0),
    ("afxdp/worker/loop_body", 2),
    ("bin", 0),
    ("dpi", 0),
    ("event_stream", 2),
    ("event_stream/codec", 0),
    ("fairness_eval", 0),
    ("filter", 0),
    ("filter/engine", 0),
    ("filter/engine/cache_sensitive", 0),
    ("forwarding_groups", 0),
    ("fragment_assoc", 0),
    ("fragment_overlap", 0),
    ("geoip", 0),
    ("l2", 0),
    ("lb", 0),
    ("mpls", 0),
    ("nat", 0),
    ("nat/allocator", 0),
    ("nat/source", 0),
    ("nat64", 0),
    ("pktio", 16),
    ("protocol", 0),
    ("screen", 4),
    ("server", 5),
    ("server/handlers", 0),
    ("server/helpers", 0),
    ("session", 0),
];

/// Files excluded from the production population by name, each with
/// its reason. Kept as data (not a silent `continue`) so the fixture
/// cell below can assert every entry still names a real file and the
/// exclusion cannot quietly become a hiding place: a production file
/// added here without the cell noticing is exactly the fail-open
/// direction this guard must not have.
const NAMED_PRODUCTION_EXCLUSIONS: &[(&str, &str)] = &[(
    "test_alloc.rs",
    "#4971 test-only counting allocator; #[cfg(test)] at the crate root, \
     which the #12270 declaration graph cannot resolve (pinned limit)",
)];

fn dir_of(rel: &str) -> String {
    match rel.rsplit_once('/') {
        Some((dir, _)) => dir.to_string(),
        None => ".".to_string(),
    }
}

/// Whole-word test: the bytes around `at..at+len` must not be
/// identifier bytes. `unsafe` inside a longer identifier
/// (`unsafe_foo`, `myunsafe`) is not the keyword and must not count;
/// `unsafe_foo` after blanking still contains the substring, so a
/// naive `matches("unsafe")` census would count identifiers as
/// unsafe surface.
pub(crate) fn is_word_at(bytes: &[u8], at: usize, word: &str) -> bool {
    let w = word.as_bytes();
    if at + w.len() > bytes.len() || &bytes[at..at + w.len()] != w {
        return false;
    }
    let before_ok = at == 0 || !(bytes[at - 1] == b'_' || bytes[at - 1].is_ascii_alphanumeric());
    let after = at + w.len();
    let after_ok =
        after >= bytes.len() || !(bytes[after] == b'_' || bytes[after].is_ascii_alphanumeric());
    before_ok && after_ok
}

/// Count whole-word `unsafe` in production code in `raw`: comments,
/// strings and char literals blanked, inline `#[cfg(test)]` module
/// bodies blanked. Split out so both directions can be pinned
/// against fixtures instead of against the tree — a cell that only
/// asserts "the false positive is gone" would also pass if the scan
/// were deleted.
pub(crate) fn unsafe_count_in_source(raw: &str) -> usize {
    let cleaned = blank_cfg_test_items(&blank_comments_and_strings(raw));
    let bytes = cleaned.as_bytes();
    let mut count = 0usize;
    let mut from = 0usize;
    while let Some(hit) = cleaned[from..].find("unsafe") {
        let at = from + hit;
        if is_word_at(bytes, at, "unsafe") {
            count += 1;
        }
        from = at + "unsafe".len();
    }
    count
}

/// Scan the production population once: (per-directory counts,
/// production file count, walked file count). Shared by the ratchet
/// and the population guard so both read the same census.
fn production_unsafe_census() -> (std::collections::BTreeMap<String, usize>, usize, usize) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let fixtures = cfg_test_modules(&root);
    let excluded: std::collections::HashSet<&str> = NAMED_PRODUCTION_EXCLUSIONS
        .iter()
        .map(|(f, _)| *f)
        .collect();
    let mut files = Vec::new();
    afxdp_rs_files(&root, &mut files);
    files.sort();
    let walked = files.len();
    let mut per_dir: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut production_files = 0usize;
    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .expect("under src")
            .to_string_lossy()
            .replace('\\', "/");
        if fixtures.contains(&rel) || excluded.contains(rel.as_str()) {
            continue;
        }
        production_files += 1;
        let raw = std::fs::read_to_string(path).expect("read source");
        let count = unsafe_count_in_source(&raw);
        if count > 0 {
            *per_dir.entry(dir_of(&rel)).or_default() += count;
        }
    }
    (per_dir, production_files, walked)
}

/// #16187 both-directions fixture for the unsafe scan.
///
/// Every row pins one side or the other, deliberately in one cell:
/// a scan that always returns 0 satisfies every "must not count"
/// row, and a scan that counts substrings satisfies every "must
/// count" row — only the whole table pins the real function.
#[test]
fn unsafe_scan_counts_code_not_prose_16187() {
    // (source, expected count, why)
    let cases: &[(&str, usize, &str)] = &[
        // --- MUST COUNT: real production unsafe, every syntactic form ---
        ("unsafe { x(); }", 1, "unsafe block"),
        ("unsafe fn f() {}", 1, "unsafe fn"),
        ("unsafe impl Send for X {}", 1, "unsafe impl"),
        ("unsafe extern \"C\" { fn g(); }", 1, "unsafe extern block"),
        ("unsafe trait T {}", 1, "unsafe trait"),
        (
            "let a = unsafe { f() }; let b = unsafe { g() };",
            2,
            "two blocks on one line both count",
        ),
        // --- MUST NOT COUNT: prose, strings, identifiers ---
        (
            "// this would be unsafe\nlet x = 1;",
            0,
            "line-comment prose",
        ),
        (
            "/// `unsafe` on the precondition\nfn f() {}",
            0,
            "doc-comment prose",
        ),
        ("/* unsafe */ fn f() {}", 0, "block-comment prose"),
        (
            "// SAFETY: the unsafe below is sound\nunsafe { f(); }",
            1,
            "a SAFETY comment does not count, the block after it does",
        ),
        (
            "let s = \"unsafe\"; let t = \"an unsafe block\";",
            0,
            "string bodies do not count",
        ),
        (
            "fn unsafe_foo() {} let myunsafe = 1;",
            0,
            "identifiers containing the substring do not count",
        ),
        ("let unsafe_ = 1;", 0, "identifier with unsafe prefix"),
        // --- MUST NOT COUNT: test-only code inside a production file ---
        (
            "#[cfg(test)]\nmod tests { fn t() { unsafe { f(); } } }\nfn prod() {}",
            0,
            "inline cfg(test) module body is test code, not production surface",
        ),
        (
            "fn prod() { unsafe { f(); } }\n#[cfg(test)]\nmod tests { fn t() { unsafe { g(); } } }",
            1,
            "production unsafe before an inline test module still counts",
        ),
        // --- #20751: cfg(test)-gated impl methods & free functions ---
        (
            "impl Foo {\n\
                #[cfg(test)]\n\
                pub(crate) fn helper(&self) { unsafe { a(); } unsafe { b(); } unsafe { c(); } }\n\
                pub(crate) fn live(&self) { unsafe { d(); } }\n\
            }",
            1,
            "cfg(test) impl method with 3 unsafe blocks is excluded; adjacent live method counts 1 (#20751)",
        ),
        (
            "#[cfg(test)]\n\
             fn tun_creation_usable() -> bool { unsafe { libc::open(ptr, 0) } >= 0 }\n\
             fn prod_open() -> bool { unsafe { libc::open(ptr, 0) } >= 0 }",
            1,
            "cfg(test) free function is excluded; adjacent live free function counts 1 (#20751)",
        ),
        (
            "#[cfg(test)]\n\
             pub(crate) unsafe fn test_unsafe_fn() { unsafe { a(); } }\n\
             fn live() { unsafe { b(); } }",
            1,
            "cfg(test) unsafe fn blanks both signature keyword and body (#20751)",
        ),
        (
            "struct S {\n\
                #[cfg(test)]\n\
                probe: u64,\n\
            }\n\
            impl S { fn live(&self) { unsafe { a(); } } }",
            1,
            "cfg(test) struct field must not swallow enclosing struct or following live impl (#20751)",
        ),
        (
            "#[cfg(test)]\n\
             thread_local! { static PROBE: Cell<usize> = Cell::new(0); }\n\
             fn live() { unsafe { a(); } }",
            1,
            "cfg(test) brace-delimited macro invocation stops at `}` without blanking following live unsafe (#20751)",
        ),
        (
            "#[cfg(any(test, feature = \"fuzz-harness\"))]\n\
             fn dual_compiled() { unsafe { a(); } }",
            1,
            "cfg(any(test, ...)) compiles in production under the sibling predicate and MUST count (#20751)",
        ),
    ];
    for (src, want, why) in cases {
        let got = unsafe_count_in_source(src);
        assert_eq!(
            got, *want,
            "unsafe_count_in_source({src:?}) = {got}, want {want} — {why}"
        );
    }
    // NON-VACUITY: the scan must be capable of returning both answers,
    // or the table above could be satisfied by a function that always
    // returns 0 (or always returns the substring count).
    assert_eq!(
        unsafe_count_in_source("unsafe { f(); }"),
        1,
        "the scan never returns a nonzero count — it cannot be measuring anything"
    );
    assert_eq!(
        unsafe_count_in_source("// unsafe\n\"unsafe\""),
        0,
        "the scan never returns zero — it cannot be excluding anything"
    );
    assert_eq!(
        unsafe_count_in_source("let unsafe_foo = 1;"),
        0,
        "the scan counts identifiers — it is measuring substrings, not the keyword"
    );
}

/// Population guard: the census must actually be measuring the
/// production tree, and the exclusion list must not rot.
///
/// Without this, the ratchet below passes vacuously in three
/// distinct ways: a walk that reads nothing reports every directory
/// as 0 (all `<=` ceiling — but the improvement arm would red, so
/// this also pins that the walk is the reason), a fixture graph
/// that suddenly classified production as test would shrink the
/// population silently, and a named exclusion pointing at a deleted
/// or renamed file would hide nothing while claiming to exclude
/// something. Each is asserted against a floor/presence check, not
/// against the ratchet's own output.
#[test]
fn unsafe_ratchet_population_is_real_16187() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let fixtures = cfg_test_modules(&root);
    let (per_dir, production_files, walked) = production_unsafe_census();
    let total: usize = per_dir.values().sum();

    assert!(
        walked >= 700,
        "walk read only {walked} .rs files under src — the walk is broken and \
         every count in the ratchet would be measured against a tree it never opened"
    );
    assert!(
        production_files >= 300,
        "only {production_files} production files classified (walked {walked}, \
         fixtures {}) — the fixture graph is classifying production source as \
         test-only, so the ratchet is blind to the surface it names",
        fixtures.len()
    );
    assert!(
        total >= 300,
        "found only {total} production unsafe hits (expected ~367 at the \
         published baseline) — the scan stopped matching the keyword, so a \
         green ratchet here would mean nothing"
    );
    // Every named exclusion must still name a real file, and must
    // still be a file the fixture graph does NOT already classify —
    // if the graph learns to resolve it, the name must come out of
    // the list or the list is claiming credit for the graph's work
    // and hiding the day the two disagree.
    for (file, _reason) in NAMED_PRODUCTION_EXCLUSIONS {
        assert!(
            root.join(file).exists(),
            "NAMED_PRODUCTION_EXCLUSIONS names {file}, which no longer exists — \
             remove the stale entry; a stale exclusion silently widens what \
             the ratchet tolerates"
        );
        assert!(
            !fixtures.contains(*file),
            "NAMED_PRODUCTION_EXCLUSIONS names {file}, which cfg_test_modules \
             now classifies as a fixture — remove the redundant entry so the \
             exclusion list only carries what the graph cannot"
        );
    }
    // The covered-directory table must name every directory the
    // census found unsafe in, at least as a zero check happens in
    // the ratchet itself; here we pin the converse for the fixture:
    // a ceiling row for a directory that no longer exists on disk is
    // stale permission (it would silently cover a recreated
    // directory at the old number).
    for (dir, _) in UNSAFE_CEILING_PER_DIR {
        if *dir == "." {
            continue;
        }
        assert!(
            root.join(dir).is_dir(),
            "UNSAFE_CEILING_PER_DIR names {dir}, which is not a directory \
             under src — remove the stale row; a stale ceiling silently \
             covers a future directory of that name at the old number"
        );
    }
}

/// The ratchet: no directory may gain production `unsafe`, and any
/// directory that loses some must have its ceiling tightened in the
/// same change.
///
/// FAIL-ON-REVERT: seed `unsafe {}` into any production file and
/// the regression arm reds naming its directory; remove a real
/// `unsafe` without touching the table and the improvement arm reds.
#[test]
fn production_unsafe_only_ever_decreases_per_directory_16187() {
    let (per_dir, _production_files, _walked) = production_unsafe_census();

    let ceilings: std::collections::BTreeMap<&str, usize> =
        UNSAFE_CEILING_PER_DIR.iter().copied().collect();

    let mut regressions: Vec<String> = Vec::new();
    let mut improvements: Vec<String> = Vec::new();
    let mut uncovered: Vec<String> = Vec::new();

    for (dir, actual) in &per_dir {
        match ceilings.get(dir.as_str()) {
            Some(ceiling) if actual > ceiling => regressions.push(format!(
                "{dir}: {actual} production unsafe hits, ceiling {ceiling} (+{})",
                actual - ceiling
            )),
            Some(ceiling) if actual < ceiling => {
                improvements.push(format!("{dir}: {actual}, ceiling {ceiling}"))
            }
            Some(_) => {}
            None => uncovered.push(format!(
                "{dir}: {actual} production unsafe hits, no ceiling"
            )),
        }
    }
    // A ceiling row whose directory now measures ZERO and is absent
    // from the census is an improvement too (the census only records
    // directories with hits) — otherwise emptying a directory of
    // unsafe would leave its old ceiling standing as permission for
    // the next unsafe to return under.
    for (dir, ceiling) in &ceilings {
        if *ceiling > 0 && !per_dir.contains_key(*dir) {
            improvements.push(format!("{dir}: 0, ceiling {ceiling}"));
        }
    }

    assert!(
        uncovered.is_empty() && regressions.is_empty() && improvements.is_empty(),
        "unsafe ratchet found row violations:\n\n\
         {} director(ies) contain production unsafe with NO ceiling row:\n  {}\n\n\
         {} director(ies) GAINED production unsafe:\n  {}\n\n\
         {} director(ies) now have FEWER production unsafe hits than their \
         ceiling; tighten the ceiling to the census count:\n  {}",
        uncovered.len(),
        uncovered.join("\n  "),
        regressions.len(),
        regressions.join("\n  "),
        improvements.len(),
        improvements.join("\n  ")
    );
}
