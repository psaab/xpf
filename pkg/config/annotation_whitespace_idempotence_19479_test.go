package config

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// #19479: annotate comment text with irregular whitespace must normalize
// identically to the hierarchical lexer's block-comment normalization so
// Format()->Parse() and flat set round-trips are strictly idempotent.

func treesEqual19479(a, b *ConfigTree) bool {
	if a == nil || b == nil {
		return a == b
	}
	if len(a.Children) != len(b.Children) {
		return false
	}
	for i := range a.Children {
		if !nodesEqual(a.Children[i], b.Children[i]) {
			return false
		}
	}
	return true
}

func TestAnnotatePathWhitespaceIdempotence19479(t *testing.T) {
	overCapPrefix := strings.Repeat("a", maxPendingCommentBytes-2)
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "double_spaces",
			input: "primary  firewall   node",
			want:  "primary firewall node",
		},
		{
			name:  "leading_and_trailing_spaces",
			input: "   edge gateway   ",
			want:  "edge gateway",
		},
		{
			name:  "whitespace_only_ascii",
			input: "     ",
			want:  "",
		},
		{
			name:  "unicode_nbsp",
			input: "edge\u00a0gw\u00a001",
			want:  "edge gw 01",
		},
		{
			name:  "unicode_whitespace_only",
			input: " \u00a0\u2003 ",
			want:  "",
		},
		{
			name:  "mixed_irregular_whitespace",
			input: "  alpha  \u00a0  beta\u2003gamma  ",
			want:  "alpha beta gamma",
		},
		{
			name:  "over_cap_utf8_boundary",
			input: "  " + overCapPrefix + "😀 tail",
			want:  overCapPrefix,
		},
		{
			name:  "normal_positive_control",
			input: "primary fw",
			want:  "primary fw",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 1. AnnotatePath on container + leaf.
			tree, errs := NewParser("system {\n    host-name fw1;\n}\n").Parse()
			if len(errs) > 0 {
				t.Fatalf("parse base: %v", errs)
			}
			if err := tree.AnnotatePath([]string{"system"}, tc.input); err != nil {
				t.Fatalf("AnnotatePath(system): %v", err)
			}
			if err := tree.AnnotatePath([]string{"system", "host-name"}, tc.input); err != nil {
				t.Fatalf("AnnotatePath(host-name): %v", err)
			}
			if got := tree.Children[0].Annotation; got != tc.want {
				t.Fatalf("container Annotation = %q (len=%d), want %q (len=%d)", got, len(got), tc.want, len(tc.want))
			}
			if got := tree.Children[0].Children[0].Annotation; got != tc.want {
				t.Fatalf("leaf Annotation = %q (len=%d), want %q (len=%d)", got, len(got), tc.want, len(tc.want))
			}
			if !utf8.ValidString(tree.Children[0].Annotation) {
				t.Fatal("normalized annotation is not valid UTF-8")
			}

			// 2. Hierarchical Format() -> Parse() round-trip must be node-equal and text-idempotent.
			formatted := tree.Format()
			rt, errs := NewParser(formatted).Parse()
			if len(errs) > 0 {
				t.Fatalf("reparse Format(): %v\n%s", errs, formatted)
			}
			if !treesEqual19479(tree, rt) {
				t.Fatalf("Parse(Format(t)) not node-equal:\norig container=%q leaf=%q\nrt   container=%q leaf=%q",
					tree.Children[0].Annotation, tree.Children[0].Children[0].Annotation,
					rt.Children[0].Annotation, rt.Children[0].Children[0].Annotation)
			}
			if !ConfigTreesEquivalentForSync(tree, rt) {
				t.Fatalf("ConfigTreesEquivalentForSync(t, Parse(Format(t))) = false")
			}
			if diff := FormatCompare(tree, rt); diff != "" {
				t.Fatalf("FormatCompare(t, Parse(Format(t))) non-empty:\n%s", diff)
			}
			if rtFormatted := rt.Format(); rtFormatted != formatted {
				t.Fatalf("Format(Parse(Format(t))) != Format(t):\ngot:\n%s\nwant:\n%s", rtFormatted, formatted)
			}

			// 3. Flat ApplySetLine ingress + FormatSet() replay must match identically.
			flatTree := &ConfigTree{}
			if err := ApplySetLine(flatTree, "set system host-name fw1"); err != nil {
				t.Fatalf("ApplySetLine set: %v", err)
			}
			if err := ApplySetLine(flatTree, `annotate system "`+keyEscaper.Replace(tc.input)+`"`); err != nil {
				t.Fatalf("ApplySetLine annotate container: %v", err)
			}
			if err := ApplySetLine(flatTree, `annotate system host-name "`+keyEscaper.Replace(tc.input)+`"`); err != nil {
				t.Fatalf("ApplySetLine annotate leaf: %v", err)
			}
			if !treesEqual19479(tree, flatTree) {
				t.Fatalf("ApplySetLine tree differs from AnnotatePath tree:\ngot:\n%s\nwant:\n%s",
					flatTree.Format(), tree.Format())
			}

			replayed := &ConfigTree{}
			for _, line := range strings.Split(strings.TrimSpace(tree.FormatSet()), "\n") {
				if line == "" {
					continue
				}
				if err := ApplySetLine(replayed, line); err != nil {
					t.Fatalf("replay FormatSet line %q: %v", line, err)
				}
			}
			if !treesEqual19479(tree, replayed) {
				t.Fatalf("FormatSet replay not node-equal:\ngot:\n%s\nwant:\n%s", replayed.Format(), tree.Format())
			}
			if replayed.FormatSet() != tree.FormatSet() {
				t.Fatalf("FormatSet not idempotent:\ngot:\n%s\nwant:\n%s", replayed.FormatSet(), tree.FormatSet())
			}

			// 4. Scoped formatters agree on canonical annotation (or absence for whitespace-only).
			pathOut := tree.FormatPath([]string{"system"})
			inhOut := tree.FormatPathInheritance([]string{"system"})
			if tc.want == "" {
				if strings.Contains(pathOut, "/*") || strings.Contains(inhOut, "/*") {
					t.Fatalf("whitespace-only annotation emitted block comment:\npath:\n%s\ninh:\n%s", pathOut, inhOut)
				}
			} else {
				wantComment := "/* " + tc.want + " */"
				if !strings.Contains(pathOut, wantComment) || !strings.Contains(inhOut, wantComment) {
					t.Fatalf("scoped formatters missing %q:\npath:\n%s\ninh:\n%s", wantComment, pathOut, inhOut)
				}
			}
		})
	}
}

func TestAnnotateWhitespaceClearsExistingAnnotation19479(t *testing.T) {
	base, errs := NewParser("system {\n    host-name fw1;\n}\n").Parse()
	if len(errs) > 0 {
		t.Fatalf("parse base: %v", errs)
	}
	if err := base.AnnotatePath([]string{"system", "host-name"}, "existing note"); err != nil {
		t.Fatalf("AnnotatePath existing: %v", err)
	}

	for _, blank := range []string{"   ", "\u00a0", "  \u00a0  "} {
		cleared := base.Clone()
		if err := cleared.AnnotatePath([]string{"system", "host-name"}, blank); err != nil {
			t.Fatalf("AnnotatePath(%q): %v", blank, err)
		}
		if got := cleared.Children[0].Children[0].Annotation; got != "" {
			t.Fatalf("AnnotatePath(%q) left Annotation=%q, want empty", blank, got)
		}
		diff := FormatCompare(base, cleared)
		if !strings.Contains(diff, "-    /* existing note */") {
			t.Fatalf("FormatCompare missing removed annotation for %q:\n%s", blank, diff)
		}
		rt, errs := NewParser(cleared.Format()).Parse()
		if len(errs) > 0 {
			t.Fatalf("reparse cleared: %v", errs)
		}
		if !treesEqual19479(cleared, rt) {
			t.Fatalf("cleared tree did not round-trip node-equally")
		}
	}
}

func TestAnnotateWhitespaceValidationControls19479(t *testing.T) {
	tree, errs := NewParser("system {\n    host-name fw1;\n}\n").Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}

	// Positive controls: control characters and comment delimiters remain rejected
	// before normalization on ApplySetLine / ValidateAnnotationText.
	badInputs := []struct {
		name string
		raw  string
	}{
		{"newline", "line1\nline2"},
		{"tab", "col1\tcol2"},
		{"bell", "beep\x07"},
		{"close_delim", "bad */ inject"},
		{"open_delim", "open /* comment"},
	}
	for _, tc := range badInputs {
		if err := ValidateAnnotationText(tc.raw); err == nil {
			t.Errorf("ValidateAnnotationText(%s) = nil, want rejection", tc.name)
		}
		line := `annotate system host-name "` + keyEscaper.Replace(tc.raw) + `"`
		if err := ApplySetLine(tree.Clone(), line); err == nil {
			t.Errorf("ApplySetLine(%s) = nil, want rejection", tc.name)
		}
	}

	// SanitizeTreeControlChars must leave sanitized annotations canonical so they
	// also round-trip idempotently, while emitting zero warnings for benign text.
	dirty := tree.Clone()
	dirty.Children[0].Annotation = "a\n\tb"
	dirty.Children[0].Children[0].Annotation = "  bad  */  inject  "
	warnings := SanitizeTreeControlChars(dirty)
	if len(warnings) != 2 {
		t.Fatalf("SanitizeTreeControlChars warnings = %v, want 2", warnings)
	}
	if dirty.Children[0].Annotation != "a b" {
		t.Fatalf("sanitized container Annotation = %q, want %q", dirty.Children[0].Annotation, "a b")
	}
	if dirty.Children[0].Children[0].Annotation != "bad * / inject" {
		t.Fatalf("sanitized leaf Annotation = %q, want %q", dirty.Children[0].Children[0].Annotation, "bad * / inject")
	}
	rt, errs := NewParser(dirty.Format()).Parse()
	if len(errs) > 0 {
		t.Fatalf("reparse sanitized: %v", errs)
	}
	if !treesEqual19479(dirty, rt) {
		t.Fatalf("sanitized tree did not round-trip node-equally")
	}

	// Benign irregular whitespace without control chars must not trigger control-char warnings.
	benign := tree.Clone()
	benign.Children[0].Annotation = "double  space"
	if w := SanitizeTreeControlChars(benign); len(w) != 0 {
		t.Fatalf("SanitizeTreeControlChars warned on benign whitespace: %v", w)
	}
}

func TestNormalizeTreeAnnotations19479(t *testing.T) {
	if NormalizeTreeAnnotations(nil) {
		t.Fatal("NormalizeTreeAnnotations(nil) = true, want false")
	}

	tree, errs := NewParser("system {\n    host-name fw1;\n}\n").Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	// Simulate raw annotations decoded from a pre-#19479 active.json.
	tree.Children[0].Annotation = "  sys  \u00a0  note  "
	tree.Children[0].Children[0].Annotation = "   "

	if !NormalizeTreeAnnotations(tree) {
		t.Fatal("first NormalizeTreeAnnotations = false, want true")
	}
	if NormalizeTreeAnnotations(tree) {
		t.Fatal("second NormalizeTreeAnnotations = true, want false (must be idempotent)")
	}
	if tree.Children[0].Annotation != "sys note" {
		t.Fatalf("container Annotation = %q, want %q", tree.Children[0].Annotation, "sys note")
	}
	if tree.Children[0].Children[0].Annotation != "" {
		t.Fatalf("leaf Annotation = %q, want empty", tree.Children[0].Children[0].Annotation)
	}
	rt, errs := NewParser(tree.Format()).Parse()
	if len(errs) > 0 {
		t.Fatalf("reparse normalized: %v", errs)
	}
	if !treesEqual19479(tree, rt) {
		t.Fatal("normalized tree did not round-trip node-equally")
	}
}

func TestMultilineAndSingleLineBlockCommentParsingPreserved19479(t *testing.T) {
	input := strings.Join([]string{
		"# hash comment ignored",
		"// slash comment ignored",
		"/* first line",
		"   second   line */",
		"/*   */",
		"/* third\u00a0part */",
		"system {",
		"    /* single-line   comment */",
		"    host-name fw1;",
		"}",
		"",
	}, "\n")
	tree, errs := NewParser(input).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse comments: %v", errs)
	}
	if got := tree.Children[0].Annotation; got != "first line second line third part" {
		t.Fatalf("container Annotation = %q, want %q", got, "first line second line third part")
	}
	if got := tree.Children[0].Children[0].Annotation; got != "single-line comment" {
		t.Fatalf("leaf Annotation = %q, want %q", got, "single-line comment")
	}
	rt, errs := NewParser(tree.Format()).Parse()
	if len(errs) > 0 {
		t.Fatalf("reparse: %v", errs)
	}
	if !treesEqual19479(tree, rt) || rt.Format() != tree.Format() {
		t.Fatalf("comment round-trip not idempotent:\ngot:\n%s\nwant:\n%s", rt.Format(), tree.Format())
	}
}
