package refactoraudit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRustScannerMultilineFormattingInvariance19836 pins #19836 (A38):
// identically typed Rust structs formatted across single lines vs wrapped
// after colons, across nested generic commas with rustfmt trailing commas,
// across multi-line attributes/comments, or with visibility on its own line
// must produce identical Fields and DistinctTypes counts.
func TestRustScannerMultilineFormattingInvariance19836(t *testing.T) {
	singleLine := `pub struct CoordinatorLike {
    pub(crate) wg_uncovered_queues: Arc<EpochArcSwap<BTreeMap<u32, Arc<crate::afxdp::wg_uncovered_forward::WgUncoveredIngressQueue>>>>,
    pub(crate) wg_uncovered_queues_dup: Arc<EpochArcSwap<BTreeMap<u32, Arc<crate::afxdp::wg_uncovered_forward::WgUncoveredIngressQueue>>>>,
    pub(crate) last_s5_reinject_status: Option<crate::slowpath_reinject_9506::ReinjectStatusSnapshot>,
    pub(in crate::afxdp) pptp_control: std::sync::Arc<crate::session::pptp_control::PptpControlInbox>,
    pub(in crate::afxdp) event_stream_handle: Arc<arc_swap::ArcSwapOption<crate::event_stream::EventStreamWorkerHandle>>,
    #[cfg(test)]
    pub(crate) runtime_view_at_publish: Option<(Arc<RuntimeView>, Arc<RuntimeView>)>,
    pub(crate) escaped_char_arr: [u8; b'\'' as usize],
    pub(crate) single_tuple: (u32,),
    pub(crate) paren_scalar: (u32),
    pub(crate) cb: Option<Box<dyn Fn(u32, u32) -> Result<u32, String> + Send + Sync>>,
    pub(crate) mask_buf: Option<[u8; 1 << 4]>,
    pub(crate) r#type: &'static str,
    bare: bool
}
`

	wrapped := `#[derive(Debug)]
pub struct CoordinatorLike {
    pub(crate) wg_uncovered_queues: Arc<
        EpochArcSwap<
            BTreeMap<
                u32,
                Arc<crate::afxdp::wg_uncovered_forward::WgUncoveredIngressQueue>,
            >,
        >,
    >,
    // Identical type wrapped differently — must collapse to the same distinct type.
    pub(crate) wg_uncovered_queues_dup:
        Arc<
            EpochArcSwap<
                BTreeMap<u32, Arc<crate::afxdp::wg_uncovered_forward::WgUncoveredIngressQueue>>,
            >,
        >,
    /// Colon-wrapped declaration (Coordinator:449-450).
    pub(crate) last_s5_reinject_status:
        Option<crate::slowpath_reinject_9506::ReinjectStatusSnapshot>,
    /// Colon-wrapped std::sync::Arc (Coordinator:493-494) — must NOT emit phantom "std" field.
    pub(in crate::afxdp) pptp_control:
        std::sync::Arc<crate::session::pptp_control::PptpControlInbox>,
    /// Colon-wrapped ArcSwapOption (Coordinator:757-758).
    pub(in crate::afxdp) event_stream_handle:
        Arc<arc_swap::ArcSwapOption<crate::event_stream::EventStreamWorkerHandle>>,
    #[cfg(
        test
    )]
    #[serde(
        rename = "a: b, c { d }",
        default,
    )]
    #[doc = r#"raw ] string with '}' and ','"#]
    #[allow(clippy::char_lit_as_u8)]
    pub(crate) runtime_view_at_publish: Option<(
        Arc<RuntimeView>,
        Arc<RuntimeView>,
    )>,
    pub(crate) escaped_char_arr: [u8; b'\'' as usize],
    pub(crate) single_tuple: (
        u32,
    ),
    pub(crate) paren_scalar: (
        u32
    ),
    pub(crate) cb: Option<
        Box<
            dyn Fn(
                u32,
                u32,
            ) -> Result<
                u32,
                String,
            > + Send + Sync,
        >,
    >,
    pub(crate) mask_buf: /* nested /* block */ comment with , : } */
        Option<
            [u8; 1 << 4],
        >,
    pub(crate)
    r#type:
        &'static str,
    bare:
        bool
}
`

	scanOne := func(t *testing.T, label, src string) StructRow {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "s.rs"), []byte(src), 0o644); err != nil {
			t.Fatalf("write %s: %v", label, err)
		}
		rows, err := RustStructs(dir, func(string) bool { return true })
		if err != nil {
			t.Fatalf("RustStructs(%s): %v", label, err)
		}
		if len(rows) != 1 {
			t.Fatalf("%s: want 1 struct row, got %d: %+v", label, len(rows), rows)
		}
		return rows[0]
	}

	gotSingle := scanOne(t, "single-line", singleLine)
	gotWrapped := scanOne(t, "wrapped", wrapped)

	// 13 fields, 12 distinct types (wg_uncovered_queues and wg_uncovered_queues_dup share a type;
	// 1-tuple (u32,) stays distinct from (u32)).
	if gotSingle.Fields != 13 || gotSingle.DistinctTypes != 12 {
		t.Fatalf("single-line: got %d fields / %d types, want 13 / 12",
			gotSingle.Fields, gotSingle.DistinctTypes)
	}
	if gotWrapped.Fields != gotSingle.Fields || gotWrapped.DistinctTypes != gotSingle.DistinctTypes {
		t.Fatalf("formatting changed complexity score: single-line=%+v, wrapped=%+v",
			gotSingle, gotWrapped)
	}
}

// TestRustScannerNoPhantomFieldOnWrappedPathType19836 pins GLM's finding in #19836:
// a wrapped continuation starting with `std::sync::Arc<...>` must count as the
// field's type, NEVER as a phantom field named `std` with truncated type `sync::Arc<...>`.
func TestRustScannerNoPhantomFieldOnWrappedPathType19836(t *testing.T) {
	dir := t.TempDir()
	src := `pub struct PhantomCheck {
    pub(in crate::afxdp) pptp_control:
        std::sync::Arc<crate::session::pptp_control::PptpControlInbox>,
    pub(in crate::afxdp) pptp_control_same_type: std::sync::Arc<crate::session::pptp_control::PptpControlInbox>,
}
`
	if err := os.WriteFile(filepath.Join(dir, "p.rs"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	rows, err := RustStructs(dir, func(string) bool { return true })
	if err != nil {
		t.Fatalf("RustStructs: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("want 1 struct, got %+v", rows)
	}
	if rows[0].Fields != 2 || rows[0].DistinctTypes != 1 {
		t.Fatalf("got %d fields / %d types, want 2 fields / 1 distinct type (no phantom `std` field)",
			rows[0].Fields, rows[0].DistinctTypes)
	}
}

// TestRustScannerWrapped20TypeStructRetainsWatchTag19836 pins the #19836
// threshold acceptance criterion: wrapping fields across two lines must not
// drop a 20-distinct-type struct below StructWatchFloor.
func TestRustScannerWrapped20TypeStructRetainsWatchTag19836(t *testing.T) {
	var singleBuf, wrappedBuf strings.Builder
	singleBuf.WriteString("pub struct TwentyTypes {\n")
	wrappedBuf.WriteString("pub struct TwentyTypes {\n")
	for i := 1; i <= StructWatchFloor; i++ {
		if i%3 == 0 {
			fmt.Fprintf(&singleBuf, "    pub(in crate::afxdp) f%02d: std::sync::Arc<T%02d<u32, u64>>,\n", i, i)
			fmt.Fprintf(&wrappedBuf, "    pub(in crate::afxdp) f%02d:\n        std::sync::Arc<\n            T%02d<\n                u32,\n                u64,\n            >,\n        >,\n", i, i)
		} else {
			fmt.Fprintf(&singleBuf, "    pub(crate) f%02d: Type%02d,\n", i, i)
			fmt.Fprintf(&wrappedBuf, "    pub(crate) f%02d:\n        Type%02d,\n", i, i)
		}
	}
	singleBuf.WriteString("}\n")
	wrappedBuf.WriteString("}\n")

	for _, tc := range []struct {
		name string
		src  string
	}{
		{"single-line", singleBuf.String()},
		{"wrapped", wrappedBuf.String()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "w.rs"), []byte(tc.src), 0o644); err != nil {
				t.Fatal(err)
			}
			rows, err := RustStructs(dir, func(string) bool { return true })
			if err != nil {
				t.Fatalf("RustStructs: %v", err)
			}
			if len(rows) != 1 {
				t.Fatalf("want 1 row, got %+v", rows)
			}
			r := rows[0]
			if r.Fields != StructWatchFloor || r.DistinctTypes != StructWatchFloor {
				t.Fatalf("got %d fields / %d types, want %d / %d",
					r.Fields, r.DistinctTypes, StructWatchFloor, StructWatchFloor)
			}
			if got := r.Tag(); got != "[WATCH]" {
				t.Fatalf("tag = %q, want %q", got, "[WATCH]")
			}
		})
	}
}

// TestRustScannerOneTupleWithNestedGenericComma19836 pins that a 1-tuple
// wrapping a multi-arg generic `(HashMap<u32, u64>,)` keeps its trailing comma
// (staying distinct from `(HashMap<u32, u64>)`) while single-line and wrapped
// forms of `(HashMap<u32, u64>,)` canonicalize identically.
func TestRustScannerOneTupleWithNestedGenericComma19836(t *testing.T) {
	dir := t.TempDir()
	src := `pub struct TupleEdge {
    pub one_tuple_single: (HashMap<u32, u64>,),
    pub one_tuple_wrapped: (
        HashMap<
            u32,
            u64,
        >,
    ),
    pub paren_group: (HashMap<u32, u64>),
    pub two_tuple_single: (HashMap<u32, u64>, HashMap<u32, u64>),
    pub two_tuple_wrapped: (
        HashMap<u32, u64>,
        HashMap<u32, u64>,
    ),
    pub shift_one_tuple: (Option<[u8; 1 << 4]>,),
    pub shift_paren: (Option<[u8; 1 << 4]>),
}
`
	if err := os.WriteFile(filepath.Join(dir, "t.rs"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	rows, err := RustStructs(dir, func(string) bool { return true })
	if err != nil {
		t.Fatalf("RustStructs: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("want 1 struct, got %+v", rows)
	}
	// 7 fields, 5 distinct types:
	//   1. (HashMap<u32, u64>,)  [one_tuple_single + one_tuple_wrapped]
	//   2. (HashMap<u32, u64>)   [paren_group]
	//   3. (HashMap<u32, u64>, HashMap<u32, u64>) [two_tuple_single + two_tuple_wrapped]
	//   4. (Option<[u8; 1<<4]>,) [shift_one_tuple]
	//   5. (Option<[u8; 1<<4]>)  [shift_paren]
	if rows[0].Fields != 7 || rows[0].DistinctTypes != 5 {
		t.Fatalf("got %d fields / %d types, want 7 fields / 5 distinct types",
			rows[0].Fields, rows[0].DistinctTypes)
	}
}

// TestRustScannerConstGenericHeaderBlocksAndAsyncFn19836 pins that const
// generic `{ ... }` expressions in struct headers and `where` clauses (inside
// `<...>` or `[...]`), tuple structs with const generic blocks, preceding
// `<` expressions in `const` items, and `AsyncFn*` trait bounds all scan
// accurately without truncating brace structs or emitting phantom tuple rows.
func TestRustScannerConstGenericHeaderBlocksAndAsyncFn19836(t *testing.T) {
	dir := t.TempDir()
	src := `const X: bool = 1 < 2;

pub struct Tuple<const N: usize = { 4 }>(pub [u8; N]);

pub struct Buffer<const N: usize = { 16 * 1024 }> {
    pub data: [u8; N],
    pub len: usize,
}

pub struct Checked<const N: usize>
where
    ConstAssert<{ N > 0 }>: True,
{
    pub value: [u8; N],
    pub flag: bool,
}

pub struct Guarded<const N: usize>
where
    [u8; { N + 1 }]: Default,
{
    pub buf: [u8; N],
}

pub struct WithDefault<T = [u8; { 1 + 2 }]> {
    pub inner: T,
}

pub struct AsyncCallbacks {
    pub a_single: Box<dyn AsyncFn(u32) -> bool>,
    pub a_wrapped: Box<
        dyn AsyncFn(
            u32,
        ) -> bool,
    >,
    pub m_single: Box<dyn AsyncFnMut(u32) -> bool>,
    pub m_wrapped: Box<
        dyn AsyncFnMut(
            u32,
        ) -> bool,
    >,
    pub o_single: Box<dyn AsyncFnOnce(u32) -> bool>,
    pub o_wrapped: Box<
        dyn AsyncFnOnce(
            u32,
        ) -> bool,
    >,
}
`
	if err := os.WriteFile(filepath.Join(dir, "const_generic.rs"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	rows, err := RustStructs(dir, func(string) bool { return true })
	if err != nil {
		t.Fatalf("RustStructs: %v", err)
	}
	byName := make(map[string]StructRow, len(rows))
	for _, r := range rows {
		byName[r.Name] = r
	}
	if _, leaked := byName["Tuple"]; leaked {
		t.Fatalf("tuple struct with const-generic block leaked into rows: %+v", byName["Tuple"])
	}
	want := map[string]struct{ fields, types int }{
		"Buffer":         {2, 2},
		"Checked":        {2, 2},
		"Guarded":        {1, 1},
		"WithDefault":    {1, 1},
		"AsyncCallbacks": {6, 3},
	}
	if len(byName) != len(want) {
		t.Fatalf("got %d structs (%+v), want %d", len(byName), rows, len(want))
	}
	for name, w := range want {
		got, ok := byName[name]
		if !ok {
			t.Errorf("missing struct %s", name)
			continue
		}
		if got.Fields != w.fields || got.DistinctTypes != w.types {
			t.Errorf("%s: got %d fields / %d types, want %d / %d",
				name, got.Fields, got.DistinctTypes, w.fields, w.types)
		}
	}
}
