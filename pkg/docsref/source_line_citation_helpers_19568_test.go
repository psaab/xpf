package docsref

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const repoDirPrefixes19568 = `(?:pkg|cmd|docs|scripts|internal|test|userspace-dp|userspace-xdp|examples|etc|bpf|proto)`

var (
	// CommonMark §4.5: fenced code block delimiter has 0..3 leading spaces.
	strictFenceOpenRe19568 = regexp.MustCompile(`^ {0,3}(` + "`{3,}" + `|~{3,})(.*)$`)

	// Matches repo-relative file:line citations anywhere inside a normalized
	// backtick span (supporting embedded prose like `see pkg/foo.go:1-2`,
	// optional `./`, and multi-range/wrapped lists).
	embeddedLineCitationRe19568 = regexp.MustCompile(`(?:^|[^A-Za-z0-9_./-])((?:\./)?` + repoDirPrefixes19568 + `/[^\s` + "`" + `()[\],;:]+?\.[A-Za-z0-9]+):([0-9\-][0-9A-Za-z\-]*(?:\s*,\s*[0-9\-][0-9A-Za-z\-]*)*(?:\s*,)?)`)

	// Matches unbackticked repo-relative file:line citations in unfenced prose
	// (including bold/italic/quoted/parenthesized forms like `**pkg/a_b.go:1-2**`).
	unbacktickedLineCitationRe19568 = regexp.MustCompile(`(?:^|[^A-Za-z0-9_./-])((?:\./)?` + repoDirPrefixes19568 + `/[^\s` + "`" + `()[\],;:*'"<>]+?\.[A-Za-z0-9]+):([0-9\-][0-9A-Za-z\-]*(?:,[0-9\-][0-9A-Za-z\-]*)*)`)

	// Matches a repo-relative .go or .conf path (no line suffix) inside a backtick span.
	repoTargetFileRe19568 = regexp.MustCompile(`^((?:\./)?` + repoDirPrefixes19568 + `/[^\s:]+?\.(?:go|conf))$`)

	// Matches a valid Go symbol token: `Ident`, `Type.Method`, `pkg.Ident`,
	// optionally with trailing `(...)` call syntax.
	goSymbolTokenRe19568 = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)(?:\.([A-Za-z_][A-Za-z0-9_]*))?(?:\([^)]*\))?$`)

	// Matches a Junos/config leaf token (contains a letter, allows hyphens/digits/underscores).
	confLeafTokenRe19568 = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)

	// Connector text allowed between symbols in a list before `in`.
	symListConnectorRe19568 = regexp.MustCompile(`^\s*(?:,|/|and|or|,\s*and|,\s*or)\s*$`)

	// Connector text between the last symbol and the file path: `in`.
	symInConnectorRe19568 = regexp.MustCompile(`^\s+in\s+$`)

	// Connector text between multiple file paths after `in`: `and` / `,` / `/`.
	fileListConnectorRe19568 = regexp.MustCompile(`^\s*(?:,|/|and|,\s*and)\s*$`)

	// Connector text for `path.go` `Sym` (whitespace only on same line).
	fileThenSymConnectorRe19568 = regexp.MustCompile(`^[ \t]+$`)
)

type inlineSpan19568 struct {
	Raw   string
	Norm  string
	Start int // byte offset of opening backtick
	End   int // byte offset right after closing backtick
	Line  int // 1-based line number of opening backtick
}

type lineRange19568 struct {
	Start int
	End   int
	Raw   string
}

type goSymRef19568 struct {
	Raw       string
	Qualifier string // optional receiver type or package name
	Name      string
}

type parsedGoFile19568 struct {
	fset *token.FileSet
	file *ast.File
}

type citationCheckCache19568 struct {
	root          string
	fileBytes     map[string][]byte
	fileErr       map[string]error
	parsedGo      map[string]*parsedGoFile19568
	parsedErr     map[string]error
	strippedLines map[string][]string
	pkgFieldTypes map[string]map[string]map[string]string // dir -> structName -> fieldName -> baseTypeName
}

func newCitationCheckCache19568(root string) *citationCheckCache19568 {
	return &citationCheckCache19568{
		root:          root,
		fileBytes:     map[string][]byte{},
		fileErr:       map[string]error{},
		parsedGo:      map[string]*parsedGoFile19568{},
		parsedErr:     map[string]error{},
		strippedLines: map[string][]string{},
		pkgFieldTypes: map[string]map[string]map[string]string{},
	}
}

func normalizeRepoRelPath19568(p string) string {
	return strings.TrimPrefix(p, "./")
}

func (c *citationCheckCache19568) readFile(rel string) ([]byte, error) {
	rel = normalizeRepoRelPath19568(rel)
	if b, ok := c.fileBytes[rel]; ok {
		return b, c.fileErr[rel]
	}
	b, err := os.ReadFile(filepath.Join(c.root, filepath.FromSlash(rel)))
	c.fileBytes[rel] = b
	c.fileErr[rel] = err
	return b, err
}

func (c *citationCheckCache19568) parseGo(rel string) (*parsedGoFile19568, error) {
	rel = normalizeRepoRelPath19568(rel)
	if p, ok := c.parsedGo[rel]; ok {
		return p, c.parsedErr[rel]
	}
	b, err := c.readFile(rel)
	if err != nil {
		c.parsedGo[rel] = nil
		c.parsedErr[rel] = err
		return nil, err
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(c.root, filepath.FromSlash(rel)), b, 0)
	if err != nil {
		c.parsedGo[rel] = nil
		c.parsedErr[rel] = err
		return nil, err
	}
	p := &parsedGoFile19568{fset: fset, file: f}
	c.parsedGo[rel] = p
	c.parsedErr[rel] = nil
	return p, nil
}

func (c *citationCheckCache19568) strippedFileLines(rel string) ([]string, error) {
	rel = normalizeRepoRelPath19568(rel)
	if lines, ok := c.strippedLines[rel]; ok {
		return lines, nil
	}
	b, err := c.readFile(rel)
	if err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(rel))
	lines := stripCommentsFromFile19568(ext, string(b))
	c.strippedLines[rel] = lines
	return lines, nil
}

// structFieldType looks up the base type name of `structName.fieldName` across
// the Go files in `pkgDir` (used to resolve chained calls like `d.vrrpMgr.SetSyncHold`
// without ever wildcarding qualifiers).
func (c *citationCheckCache19568) structFieldType(pkgDir, structName, fieldName string) string {
	fieldsByStruct, ok := c.pkgFieldTypes[pkgDir]
	if !ok {
		fieldsByStruct = map[string]map[string]string{}
		entries, err := os.ReadDir(filepath.Join(c.root, filepath.FromSlash(pkgDir)))
		if err == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
					continue
				}
				rel := pkgDir + "/" + e.Name()
				p, err := c.parseGo(rel)
				if err != nil || p == nil {
					continue
				}
				collectStructFieldTypes19568(p.file, fieldsByStruct)
			}
		}
		c.pkgFieldTypes[pkgDir] = fieldsByStruct
	}
	if fields := fieldsByStruct[structName]; fields != nil {
		return fields[fieldName]
	}
	return ""
}

func collectStructFieldTypes19568(f *ast.File, out map[string]map[string]string) {
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok || st.Fields == nil {
				continue
			}
			fm := out[ts.Name.Name]
			if fm == nil {
				fm = map[string]string{}
				out[ts.Name.Name] = fm
			}
			for _, field := range st.Fields.List {
				base := exprBaseTypeName19568(field.Type)
				if base == "" {
					continue
				}
				for _, name := range field.Names {
					fm[name.Name] = base
				}
			}
		}
	}
}

// stripFencedCodePreserveLines19568 blanks out lines inside CommonMark fenced
// code blocks (` ``` ` / `~~~`, 0..3 leading spaces) while keeping exact
// newline counts so doc line numbers stay 1-to-1. If a fence reaches EOF
// without closing, unclosedFenceLine returns the 1-based opening line number.
func stripFencedCodePreserveLines19568(md string) (string, int) {
	var (
		fenceChar byte
		fenceLen  int
		inFence   bool
		openLine  int
	)
	rawLines := strings.Split(md, "\n")
	out := make([]string, len(rawLines))
	for i, raw := range rawLines {
		line := strings.TrimSuffix(raw, "\r")
		if m := strictFenceOpenRe19568.FindStringSubmatch(line); m != nil {
			tok, rest := m[1], m[2]
			if !inFence {
				inlineDelim := (tok[0] == '`' && strings.Contains(rest, "`")) ||
					(tok[0] == '~' && strings.Contains(rest, "~"))
				if !inlineDelim {
					inFence = true
					fenceChar = tok[0]
					fenceLen = len(tok)
					openLine = i + 1
					out[i] = ""
					continue
				}
			} else if tok[0] == fenceChar && len(tok) >= fenceLen && strings.TrimSpace(rest) == "" {
				inFence = false
				openLine = 0
				out[i] = ""
				continue
			}
		}
		if inFence {
			out[i] = ""
		} else {
			out[i] = line
		}
	}
	if inFence {
		return strings.Join(out, "\n"), openLine
	}
	return strings.Join(out, "\n"), 0
}

// stripCommentsFromFile19568 performs full-file stateful comment stripping
// while preserving exact 1-to-1 line numbering.
//   - .conf: strips /* ... */ block comments, // line comments, and # line comments
//     (respecting double-quoted strings).
//   - .rs/.c/.h/.cc/.cpp/.js/.ts/.go: strips /* ... */ block comments and //
//     line comments (respecting double-quoted strings; does not treat `'` as a
//     string delimiter so Rust lifetimes like `'a` are unaffected).
//   - other (.sh/.py/.yaml/.yml/.toml/.env/.txt): strips # line comments
//     (respecting double-quoted strings).
func stripCommentsFromFile19568(ext, content string) []string {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	useBlock := false
	useSlashSlash := false
	useHash := false
	switch ext {
	case ".conf":
		useBlock = true
		useSlashSlash = true
		useHash = true
	case ".rs", ".c", ".h", ".cc", ".cpp", ".js", ".ts", ".go":
		useBlock = true
		useSlashSlash = true
	default:
		useHash = true
	}

	var b strings.Builder
	b.Grow(len(content))
	inBlock := false
	inLine := false
	inQuote := false
	escaped := false

	for i := 0; i < len(content); i++ {
		ch := content[i]
		if inLine {
			if ch == '\n' {
				inLine = false
				b.WriteByte('\n')
			}
			continue
		}
		if inBlock {
			if ch == '\n' {
				b.WriteByte('\n')
			} else if ch == '*' && i+1 < len(content) && content[i+1] == '/' {
				inBlock = false
				b.WriteByte(' ')
				i++
			}
			continue
		}
		if inQuote {
			b.WriteByte(ch)
			if ch == '\n' {
				inQuote = false
				escaped = false
				continue
			}
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inQuote = false
			}
			continue
		}
		if ch == '"' {
			inQuote = true
			b.WriteByte(ch)
			continue
		}
		if useBlock && ch == '/' && i+1 < len(content) && content[i+1] == '*' {
			inBlock = true
			b.WriteByte(' ')
			i++
			continue
		}
		if useSlashSlash && ch == '/' && i+1 < len(content) && content[i+1] == '/' {
			inLine = true
			b.WriteByte(' ')
			i++
			continue
		}
		if useHash && ch == '#' {
			inLine = true
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(ch)
	}
	return strings.Split(b.String(), "\n")
}

// extractInlineSpans19568 extracts inline backtick code spans (including spans
// wrapped across a single line break inside a paragraph, never crossing a blank
// line).
func extractInlineSpans19568(unfenced string) []inlineSpan19568 {
	var spans []inlineSpan19568
	n := len(unfenced)
	line := 1
	i := 0
	for i < n {
		if unfenced[i] == '\n' {
			line++
			i++
			continue
		}
		if unfenced[i] != '`' {
			i++
			continue
		}
		start := i
		startLine := line
		ticks := 0
		for i < n && unfenced[i] == '`' {
			ticks++
			i++
		}
		bodyStart := i
		for j := i; j < n; {
			if unfenced[j] == '\n' && j+1 < n && unfenced[j+1] == '\n' {
				break
			}
			if unfenced[j] == '`' {
				k := j
				for k < n && unfenced[k] == '`' {
					k++
				}
				if k-j == ticks {
					raw := unfenced[bodyStart:j]
					spans = append(spans, inlineSpan19568{
						Raw:   raw,
						Norm:  normalizeSpanWhitespace19568(raw),
						Start: start,
						End:   k,
						Line:  startLine,
					})
					line += strings.Count(unfenced[bodyStart:k], "\n")
					i = k
					break
				}
				j = k
				continue
			}
			j++
		}
	}
	return spans
}

// maskSpansForDelimiters19568 replaces the interior of every backtick span with
// spaces (preserving exact byte offsets and newlines) so delimiter scanning for
// `(`, `)`, `;`, `|`, and `. ` never confuses punctuation inside code tokens
// such as `Manager.Stop()`.
func maskSpansForDelimiters19568(unfenced string, spans []inlineSpan19568) string {
	buf := []byte(unfenced)
	for _, sp := range spans {
		for i := sp.Start; i < sp.End && i < len(buf); i++ {
			if buf[i] != '\n' {
				buf[i] = ' '
			}
		}
	}
	return string(buf)
}

func normalizeSpanWhitespace19568(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

func countFileLines19568(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	n := strings.Count(string(b), "\n")
	if b[len(b)-1] != '\n' {
		n++
	}
	return n
}

func parseLineRanges19568(rawRanges string) ([]lineRange19568, error) {
	compact := strings.ReplaceAll(rawRanges, " ", "")
	if compact == "" {
		return nil, fmt.Errorf("empty line range")
	}
	parts := strings.Split(compact, ",")
	ranges := make([]lineRange19568, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return nil, fmt.Errorf("empty range segment in %q", rawRanges)
		}
		if strings.Count(part, "-") > 1 {
			return nil, fmt.Errorf("malformed range %q", part)
		}
		var loStr, hiStr string
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			loStr, hiStr = lo, hi
		} else {
			loStr, hiStr = part, part
		}
		start, err := strconv.Atoi(loStr)
		if err != nil {
			return nil, fmt.Errorf("unparseable range start in %q", part)
		}
		end, err := strconv.Atoi(hiStr)
		if err != nil {
			return nil, fmt.Errorf("unparseable range end in %q", part)
		}
		if start < 1 {
			return nil, fmt.Errorf("range %q starts at %d (line numbers are 1-based)", part, start)
		}
		if start > end {
			return nil, fmt.Errorf("inverted range %q (%d > %d)", part, start, end)
		}
		ranges = append(ranges, lineRange19568{Start: start, End: end, Raw: part})
	}
	return ranges, nil
}

func parseGoSymRef19568(tok string) (goSymRef19568, bool) {
	tok = strings.TrimSpace(tok)
	m := goSymbolTokenRe19568.FindStringSubmatch(tok)
	if m == nil {
		return goSymRef19568{}, false
	}
	if m[2] == "" {
		if isIgnoredGoWord19568(m[1]) {
			return goSymRef19568{}, false
		}
		return goSymRef19568{Raw: tok, Name: m[1]}, true
	}
	return goSymRef19568{Raw: tok, Qualifier: m[1], Name: m[2]}, true
}

func isIgnoredGoWord19568(w string) bool {
	switch w {
	case "true", "false", "nil", "func", "type", "var", "const", "package", "import",
		"return", "if", "else", "for", "range", "select", "case", "default", "go",
		"defer", "struct", "interface", "map", "chan", "error", "string", "int",
		"uint", "uint32", "uint64", "int64", "bool", "byte", "any", "len", "cap",
		"make", "new", "append", "copy", "close", "delete", "panic", "recover",
		"yes", "no", "on", "off", "all", "lo", "lo0", "fxp0", "em0", "fab0", "fab1",
		"reth0", "reth1", "in", "set", "show", "commit", "node0", "node1",
		"preempt", "inet", "inet6", "tcp", "udp", "icmp", "dhcp", "dhcpv6", "ssh", "ping", "gre":
		return true
	}
	return false
}

func isIgnoredConfWord19568(w string) bool {
	switch strings.ToLower(w) {
	case "set", "delete", "show", "edit", "chassis", "cluster", "system", "security",
		"interfaces", "protocols", "routing-options", "routing-instances", "firewall",
		"groups", "unit", "family", "inet", "inet6", "true", "false", "yes", "no",
		"node", "node0", "node1", "fxp0", "em0", "fab0", "fab1", "reth0", "reth1", "lo0",
		"ms", "n", "s", "id":
		return true
	}
	return false
}

func extractConfLeaves19568(spanNorm string) []string {
	if repoTargetFileRe19568.MatchString(spanNorm) || embeddedLineCitationRe19568.MatchString(spanNorm) {
		return nil
	}
	if strings.Contains(spanNorm, "/") {
		return nil
	}
	fields := strings.Fields(spanNorm)
	var out []string
	if len(fields) == 1 {
		tok := strings.Trim(fields[0], ";,()[]{}")
		if confLeafTokenRe19568.MatchString(tok) && !isIgnoredConfWord19568(tok) {
			out = append(out, tok)
		}
		return out
	}
	for _, f := range fields {
		tok := strings.Trim(f, ";,()[]{}")
		if strings.Contains(tok, "-") && confLeafTokenRe19568.MatchString(tok) && !isIgnoredConfWord19568(tok) {
			out = append(out, tok)
		}
	}
	return out
}

func recvBaseTypeName19568(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	return exprBaseTypeName19568(recv.List[0].Type)
}

func exprBaseTypeName19568(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return exprBaseTypeName19568(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		return t.Sel.Name
	case *ast.IndexExpr:
		return exprBaseTypeName19568(t.X)
	case *ast.IndexListExpr:
		return exprBaseTypeName19568(t.X)
	}
	return ""
}

func rangesOverlap19568(aStart, aEnd int, ranges []lineRange19568) bool {
	for _, r := range ranges {
		if aStart <= r.End && r.Start <= aEnd {
			return true
		}
	}
	return false
}

func lineInRanges19568(line int, ranges []lineRange19568) bool {
	for _, r := range ranges {
		if line >= r.Start && line <= r.End {
			return true
		}
	}
	return false
}

// resolveExprBaseType19568 resolves the base type name of a call receiver
// expression (`x` or `d.vrrpMgr`) within `enclosingFn` using receiver, parameter,
// local var declarations, and package struct field declarations. Returns ""
// when unknown — never wildcards.
func resolveExprBaseType19568(
	cache *citationCheckCache19568,
	pkgDir string,
	enclosingFn *ast.FuncDecl,
	expr ast.Expr,
) string {
	switch e := expr.(type) {
	case *ast.Ident:
		if enclosingFn == nil {
			return ""
		}
		if enclosingFn.Recv != nil {
			for _, f := range enclosingFn.Recv.List {
				base := exprBaseTypeName19568(f.Type)
				for _, n := range f.Names {
					if n.Name == e.Name {
						return base
					}
				}
			}
		}
		if enclosingFn.Type != nil && enclosingFn.Type.Params != nil {
			for _, f := range enclosingFn.Type.Params.List {
				base := exprBaseTypeName19568(f.Type)
				for _, n := range f.Names {
					if n.Name == e.Name {
						return base
					}
				}
			}
		}
		if enclosingFn.Body != nil {
			var found string
			ast.Inspect(enclosingFn.Body, func(n ast.Node) bool {
				if found != "" || n == nil {
					return false
				}
				vs, ok := n.(*ast.ValueSpec)
				if !ok || vs.Type == nil {
					return true
				}
				base := exprBaseTypeName19568(vs.Type)
				for _, name := range vs.Names {
					if name.Name == e.Name {
						found = base
						return false
					}
				}
				return true
			})
			return found
		}
	case *ast.SelectorExpr:
		parentType := resolveExprBaseType19568(cache, pkgDir, enclosingFn, e.X)
		if parentType == "" {
			return ""
		}
		return cache.structFieldType(pkgDir, parentType, e.Sel.Name)
	}
	return ""
}

// goSymbolInRanges19568 reports whether `sym` is declared overlapping `ranges`
// or explicitly called (`*ast.CallExpr`) within `ranges`. Bare non-call
// `*ast.Ident` references are deliberately NOT matched, and qualifiers in `X.Y`
// are never wildcarded.
func goSymbolInRanges19568(
	cache *citationCheckCache19568,
	rel string,
	p *parsedGoFile19568,
	sym goSymRef19568,
	ranges []lineRange19568,
) bool {
	pkgName := p.file.Name.Name
	pkgDir := filepath.ToSlash(filepath.Dir(normalizeRepoRelPath19568(rel)))

	// 1. Top-level declarations with strict receiver/package qualifier matching.
	for _, decl := range p.file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			start := p.fset.Position(d.Pos()).Line
			end := p.fset.Position(d.End()).Line
			if !rangesOverlap19568(start, end, ranges) || d.Name.Name != sym.Name {
				continue
			}
			if sym.Qualifier == "" {
				return true
			}
			if d.Recv == nil {
				if sym.Qualifier == pkgName {
					return true
				}
			} else if recvBaseTypeName19568(d.Recv) == sym.Qualifier {
				return true
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.ValueSpec:
					start := p.fset.Position(s.Pos()).Line
					end := p.fset.Position(s.End()).Line
					if !rangesOverlap19568(start, end, ranges) {
						continue
					}
					if sym.Qualifier != "" && sym.Qualifier != pkgName {
						continue
					}
					for _, id := range s.Names {
						if id.Name == sym.Name {
							return true
						}
					}
				case *ast.TypeSpec:
					start := p.fset.Position(s.Pos()).Line
					end := p.fset.Position(s.End()).Line
					if !rangesOverlap19568(start, end, ranges) {
						continue
					}
					if (sym.Qualifier == "" || sym.Qualifier == pkgName) && s.Name.Name == sym.Name {
						return true
					}
					if sym.Qualifier == s.Name.Name {
						if st, ok := s.Type.(*ast.StructType); ok && st.Fields != nil {
							for _, f := range st.Fields.List {
								fStart := p.fset.Position(f.Pos()).Line
								fEnd := p.fset.Position(f.End()).Line
								if !rangesOverlap19568(fStart, fEnd, ranges) {
									continue
								}
								for _, name := range f.Names {
									if name.Name == sym.Name {
										return true
									}
								}
							}
						}
						if it, ok := s.Type.(*ast.InterfaceType); ok && it.Methods != nil {
							for _, m := range it.Methods.List {
								mStart := p.fset.Position(m.Pos()).Line
								mEnd := p.fset.Position(m.End()).Line
								if !rangesOverlap19568(mStart, mEnd, ranges) {
									continue
								}
								for _, name := range m.Names {
									if name.Name == sym.Name {
										return true
									}
								}
							}
						}
					}
				}
			}
		}
	}

	// 2. Explicit function/method call expressions inside `ranges` (no bare
	// variable/field `*ast.Ident` matching, and strict qualifier verification).
	for _, decl := range p.file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		fnStart := p.fset.Position(fn.Pos()).Line
		fnEnd := p.fset.Position(fn.End()).Line
		if !rangesOverlap19568(fnStart, fnEnd, ranges) {
			continue
		}
		foundCall := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if foundCall || n == nil {
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fun := call.Fun.(type) {
			case *ast.Ident:
				if sym.Qualifier != "" {
					return true
				}
				ln := p.fset.Position(fun.Pos()).Line
				if lineInRanges19568(ln, ranges) && fun.Name == sym.Name {
					foundCall = true
					return false
				}
			case *ast.SelectorExpr:
				ln := p.fset.Position(fun.Sel.Pos()).Line
				if !lineInRanges19568(ln, ranges) || fun.Sel.Name != sym.Name {
					return true
				}
				if sym.Qualifier == "" {
					foundCall = true
					return false
				}
				if xid, ok := fun.X.(*ast.Ident); ok && xid.Name == sym.Qualifier {
					foundCall = true
					return false
				}
				if baseType := resolveExprBaseType19568(cache, pkgDir, fn, fun.X); baseType == sym.Qualifier {
					foundCall = true
					return false
				}
			}
			return true
		})
		if foundCall {
			return true
		}
	}
	return false
}

// overlappingTopDecls19568 returns sorted names of top-level Go declarations
// overlapping `ranges` for clear drift diagnostics.
func overlappingTopDecls19568(p *parsedGoFile19568, ranges []lineRange19568) []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, decl := range p.file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			start := p.fset.Position(d.Pos()).Line
			end := p.fset.Position(d.End()).Line
			if rangesOverlap19568(start, end, ranges) {
				if recv := recvBaseTypeName19568(d.Recv); recv != "" {
					add(recv + "." + d.Name.Name)
				} else {
					add(d.Name.Name)
				}
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.ValueSpec:
					start := p.fset.Position(s.Pos()).Line
					end := p.fset.Position(s.End()).Line
					if rangesOverlap19568(start, end, ranges) {
						for _, id := range s.Names {
							add(id.Name)
						}
					}
				case *ast.TypeSpec:
					start := p.fset.Position(s.Pos()).Line
					end := p.fset.Position(s.End()).Line
					if rangesOverlap19568(start, end, ranges) {
						add(s.Name.Name)
					}
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func nonCommentTokenPresent19568(strippedLines []string, ranges []lineRange19568, tok string) bool {
	re := regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])` + regexp.QuoteMeta(tok) + `(?:$|[^A-Za-z0-9_-])`)
	for _, r := range ranges {
		for ln := r.Start; ln <= r.End && ln <= len(strippedLines); ln++ {
			if re.MatchString(strippedLines[ln-1]) {
				return true
			}
		}
	}
	return false
}

func isStructuralLineStart19568(s string) bool {
	trimmed := strings.TrimLeft(s, " \t")
	return strings.HasPrefix(trimmed, "- ") ||
		strings.HasPrefix(trimmed, "* ") ||
		strings.HasPrefix(trimmed, "+ ") ||
		strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "|")
}

func findUnmatchedOpenParen19568(masked string, limit int) int {
	depth := 0
	for i := limit - 1; i >= 0; i-- {
		switch masked[i] {
		case ')':
			depth++
		case '(':
			if depth == 0 {
				return i
			}
			depth--
		case '\n':
			if i-1 >= 0 && masked[i-1] == '\n' {
				return -1
			}
		}
	}
	return -1
}

type citationAuditResult19568 struct {
	LineCitationsChecked int
	GoSymbolsChecked     int
	ConfLeavesChecked    int
	Errors               []string
}

type citationValidator19568 struct {
	root     string
	docName  string
	unfenced string
	masked   string
	spans    []inlineSpan19568
	cache    *citationCheckCache19568
	res      citationAuditResult19568
}

func validateSourceCitations19568(root, docName, content string) citationAuditResult19568 {
	unfenced, unclosedLine := stripFencedCodePreserveLines19568(content)
	spans := extractInlineSpans19568(unfenced)
	v := &citationValidator19568{
		root:     root,
		docName:  docName,
		unfenced: unfenced,
		masked:   maskSpansForDelimiters19568(unfenced, spans),
		spans:    spans,
		cache:    newCitationCheckCache19568(root),
	}
	if unclosedLine > 0 {
		v.res.Errors = append(v.res.Errors, fmt.Sprintf(
			"#19568: %s:%d has unclosed fenced code block (reaches EOF without closing fence)",
			docName, unclosedLine))
	}
	v.checkBacktickLineCitations()
	v.checkUnbacktickedLineCitations()
	v.checkSymbolCitations()
	return v.res
}

func (v *citationValidator19568) checkBacktickLineCitations() {
	for idx, sp := range v.spans {
		matches := embeddedLineCitationRe19568.FindAllStringSubmatch(sp.Norm, -1)
		for _, m := range matches {
			file := normalizeRepoRelPath19568(m[1])
			rawRanges := strings.TrimSpace(m[2])
			v.res.LineCitationsChecked++
			v.validateOneLineCitation(sp.Line, file, rawRanges, idx)
		}
	}
}

func (v *citationValidator19568) checkUnbacktickedLineCitations() {
	for _, loc := range unbacktickedLineCitationRe19568.FindAllStringSubmatchIndex(v.unfenced, -1) {
		fStart, fEnd := loc[2], loc[3]
		rStart, rEnd := loc[4], loc[5]
		insideSpan := false
		for _, sp := range v.spans {
			if fStart >= sp.Start && rEnd <= sp.End {
				insideSpan = true
				break
			}
		}
		if insideSpan {
			continue
		}
		file := normalizeRepoRelPath19568(v.unfenced[fStart:fEnd])
		rawRanges := v.unfenced[rStart:rEnd]
		lineNo := strings.Count(v.unfenced[:fStart], "\n") + 1
		v.res.LineCitationsChecked++
		v.res.Errors = append(v.res.Errors, fmt.Sprintf(
			"#19568: %s:%d has unbackticked bare line-range citation %s:%s — cite the symbol instead of a bare line range",
			v.docName, lineNo, file, rawRanges))
	}
}

func (v *citationValidator19568) checkSymbolCitations() {
	for i := 0; i < len(v.spans); i++ {
		m := repoTargetFileRe19568.FindStringSubmatch(v.spans[i].Norm)
		if m == nil {
			continue
		}
		file := normalizeRepoRelPath19568(m[1])
		ext := strings.ToLower(filepath.Ext(file))

		// Case 2a: `Sym1`[, `/` `Sym2` [and `Sym3`]] in `file1` [and `file2`]
		if i > 0 && symInConnectorRe19568.MatchString(v.unfenced[v.spans[i-1].End:v.spans[i].Start]) {
			firstSymIdx := i - 1
			for firstSymIdx > 0 {
				between := v.unfenced[v.spans[firstSymIdx-1].End:v.spans[firstSymIdx].Start]
				if !symListConnectorRe19568.MatchString(between) {
					break
				}
				if repoTargetFileRe19568.MatchString(v.spans[firstSymIdx-1].Norm) ||
					embeddedLineCitationRe19568.MatchString(v.spans[firstSymIdx-1].Norm) {
					break
				}
				firstSymIdx--
			}
			fileIndices := []int{i}
			for j := i; j+1 < len(v.spans); j++ {
				if !fileListConnectorRe19568.MatchString(v.unfenced[v.spans[j].End:v.spans[j+1].Start]) {
					break
				}
				if !repoTargetFileRe19568.MatchString(v.spans[j+1].Norm) {
					break
				}
				fileIndices = append(fileIndices, j+1)
			}
			for _, fIdx := range fileIndices {
				targetFile := normalizeRepoRelPath19568(v.spans[fIdx].Norm)
				targetExt := strings.ToLower(filepath.Ext(targetFile))
				for sIdx := firstSymIdx; sIdx < i; sIdx++ {
					symSpan := v.spans[sIdx]
					switch targetExt {
					case ".go":
						sym, ok := parseGoSymRef19568(symSpan.Norm)
						if !ok {
							continue
						}
						v.res.GoSymbolsChecked++
						v.validateGoSymbolInFile(symSpan.Line, targetFile, sym)
					case ".conf":
						for _, leaf := range extractConfLeaves19568(symSpan.Norm) {
							v.res.ConfLeavesChecked++
							v.validateConfLeafInFile(symSpan.Line, targetFile, leaf)
						}
					}
				}
			}
			continue
		}

		// Case 2b: `path.go` `Sym`
		if ext == ".go" && i+1 < len(v.spans) && fileThenSymConnectorRe19568.MatchString(v.unfenced[v.spans[i].End:v.spans[i+1].Start]) {
			if sym, ok := parseGoSymRef19568(v.spans[i+1].Norm); ok {
				v.res.GoSymbolsChecked++
				v.validateGoSymbolInFile(v.spans[i+1].Line, file, sym)
			}
		}
	}
}

func (v *citationValidator19568) extractAdjacentAnchors(citeIdx int, isGo bool) []string {
	cite := v.spans[citeIdx]
	extFn := func(norm string) []string {
		if isGo {
			if _, ok := parseGoSymRef19568(norm); ok {
				return []string{norm}
			}
			return nil
		}
		return extractConfLeaves19568(norm)
	}

	clauseStart := cite.Start
	for clauseStart > 0 {
		ch := v.masked[clauseStart-1]
		if ch == ';' || ch == '(' || ch == ')' || ch == '|' {
			break
		}
		if ch == '\n' {
			if clauseStart-2 >= 0 && v.masked[clauseStart-2] == '\n' {
				break
			}
			if isStructuralLineStart19568(v.masked[clauseStart:cite.Start]) {
				break
			}
		}
		if clauseStart >= 2 && v.masked[clauseStart-2] == '.' && (v.masked[clauseStart-1] == ' ' || v.masked[clauseStart-1] == '\n') {
			break
		}
		clauseStart--
	}
	clauseEnd := cite.End
	for clauseEnd < len(v.masked) {
		ch := v.masked[clauseEnd]
		if ch == ';' || ch == '(' || ch == ')' || ch == '|' {
			break
		}
		if ch == '\n' {
			if clauseEnd+1 < len(v.masked) && v.masked[clauseEnd+1] == '\n' {
				break
			}
			nextLineEnd := strings.IndexByte(v.masked[clauseEnd+1:], '\n')
			var nextLine string
			if nextLineEnd < 0 {
				nextLine = v.masked[clauseEnd+1:]
			} else {
				nextLine = v.masked[clauseEnd+1 : clauseEnd+1+nextLineEnd]
			}
			if isStructuralLineStart19568(nextLine) {
				break
			}
		}
		if ch == '.' && clauseEnd+1 < len(v.masked) && (v.masked[clauseEnd+1] == ' ' || v.masked[clauseEnd+1] == '\n') {
			break
		}
		clauseEnd++
	}

	var direct []string
	seen := map[string]bool{}
	for j, sp := range v.spans {
		if j == citeIdx {
			continue
		}
		if sp.Start >= clauseStart && sp.End <= clauseEnd {
			for _, tok := range extFn(sp.Norm) {
				if !seen[tok] {
					seen[tok] = true
					direct = append(direct, tok)
				}
			}
		}
	}
	if len(direct) > 0 {
		return direct
	}

	// If the citation sits inside a parenthetical `(...)` with no symbols in its
	// own `;`-item, look at the immediately preceding sentence before the
	// unmatched `(` (ignoring parens inside backticked code spans).
	openParen := findUnmatchedOpenParen19568(v.masked, cite.Start)
	if openParen < 0 {
		return nil
	}
	searchEnd := openParen
	sentStart := searchEnd
	for sentStart > 0 {
		ch := v.masked[sentStart-1]
		if ch == '|' || ch == ';' {
			break
		}
		if ch == '\n' {
			if sentStart-2 >= 0 && v.masked[sentStart-2] == '\n' {
				break
			}
			if isStructuralLineStart19568(v.masked[sentStart:searchEnd]) {
				break
			}
		}
		if sentStart >= 2 && v.masked[sentStart-2] == '.' && (v.masked[sentStart-1] == ' ' || v.masked[sentStart-1] == '\n') {
			break
		}
		sentStart--
	}

	var fallback []string
	for j, sp := range v.spans {
		if j == citeIdx {
			continue
		}
		if sp.Start >= sentStart && sp.End <= searchEnd {
			for _, tok := range extFn(sp.Norm) {
				if !seen[tok] {
					seen[tok] = true
					fallback = append(fallback, tok)
				}
			}
		}
	}
	return fallback
}

func (v *citationValidator19568) validateOneLineCitation(docLine int, file, rawRanges string, citeIdx int) {
	b, err := v.cache.readFile(file)
	if err != nil {
		v.res.Errors = append(v.res.Errors, fmt.Sprintf("#19568: %s:%d cites missing file %s:%s", v.docName, docLine, file, rawRanges))
		return
	}
	ranges, err := parseLineRanges19568(rawRanges)
	if err != nil {
		v.res.Errors = append(v.res.Errors, fmt.Sprintf("#19568: %s:%d has invalid line range %s:%s (%v)", v.docName, docLine, file, rawRanges, err))
		return
	}
	lineCount := countFileLines19568(b)
	for _, r := range ranges {
		if r.End > lineCount {
			v.res.Errors = append(v.res.Errors, fmt.Sprintf(
				"#19568: %s:%d cites %s:%s but %s has only %d lines — cite the symbol instead of a line range",
				v.docName, docLine, file, r.Raw, file, lineCount))
			return
		}
	}

	ext := strings.ToLower(filepath.Ext(file))
	isGo := ext == ".go"
	anchors := v.extractAdjacentAnchors(citeIdx, isGo)
	if len(anchors) == 0 {
		v.res.Errors = append(v.res.Errors, fmt.Sprintf(
			"#19568: %s:%d has bare unanchored line-range citation %s:%s — cite the symbol instead of a bare line range, or anchor it with an explicit symbol/key name",
			v.docName, docLine, file, rawRanges))
		return
	}

	if isGo {
		p, err := v.cache.parseGo(file)
		if err != nil {
			v.res.Errors = append(v.res.Errors, fmt.Sprintf("#19568: %s:%d failed to parse Go file %s: %v", v.docName, docLine, file, err))
			return
		}
		var syms []goSymRef19568
		var missing []string
		for _, a := range anchors {
			sym, ok := parseGoSymRef19568(a)
			if !ok {
				continue
			}
			syms = append(syms, sym)
			if !goSymbolInRanges19568(v.cache, file, p, sym, ranges) {
				missing = append(missing, sym.Raw)
			}
		}
		if len(missing) > 0 {
			decls := overlappingTopDecls19568(p, ranges)
			actual := "<none>"
			if len(decls) > 0 {
				actual = strings.Join(decls, ", ")
			}
			v.res.Errors = append(v.res.Errors, fmt.Sprintf(
				"#19568: %s:%d cites %s:%s anchored to %q, which does not overlap/appear in that range (cited range overlaps: %s)",
				v.docName, docLine, file, rawRanges, strings.Join(missing, ", "), actual))
			return
		}
		// Validate EVERY sub-range independently so a multi-range citation
		// `file:good,drifted` cannot pass on the strength of one good range.
		for _, r := range ranges {
			single := []lineRange19568{r}
			matchedSub := false
			for _, sym := range syms {
				if goSymbolInRanges19568(v.cache, file, p, sym, single) {
					matchedSub = true
					break
				}
			}
			if !matchedSub {
				decls := overlappingTopDecls19568(p, single)
				actual := "<none>"
				if len(decls) > 0 {
					actual = strings.Join(decls, ", ")
				}
				v.res.Errors = append(v.res.Errors, fmt.Sprintf(
					"#19568: %s:%d sub-range %s:%s does not overlap/contain any anchor %q (sub-range overlaps: %s)",
					v.docName, docLine, file, r.Raw, strings.Join(anchors, ", "), actual))
			}
		}
		return
	}

	strippedLines, err := v.cache.strippedFileLines(file)
	if err != nil {
		v.res.Errors = append(v.res.Errors, fmt.Sprintf("#19568: %s:%d failed to read %s: %v", v.docName, docLine, file, err))
		return
	}
	var missing []string
	for _, a := range anchors {
		if !nonCommentTokenPresent19568(strippedLines, ranges, a) {
			missing = append(missing, a)
		}
	}
	if len(missing) > 0 {
		v.res.Errors = append(v.res.Errors, fmt.Sprintf(
			"#19568: %s:%d cites %s:%s anchored to %q, which does not appear as non-comment content in that line range",
			v.docName, docLine, file, rawRanges, strings.Join(missing, ", ")))
		return
	}
	// Independently verify every sub-range in multi-range non-Go citations.
	for _, r := range ranges {
		single := []lineRange19568{r}
		matchedSub := false
		for _, a := range anchors {
			if nonCommentTokenPresent19568(strippedLines, single, a) {
				matchedSub = true
				break
			}
		}
		if !matchedSub {
			v.res.Errors = append(v.res.Errors, fmt.Sprintf(
				"#19568: %s:%d sub-range %s:%s does not contain any non-comment anchor %q",
				v.docName, docLine, file, r.Raw, strings.Join(anchors, ", ")))
		}
	}
}

func (v *citationValidator19568) validateGoSymbolInFile(docLine int, file string, sym goSymRef19568) {
	b, err := v.cache.readFile(file)
	if err != nil {
		v.res.Errors = append(v.res.Errors, fmt.Sprintf("#19568: %s:%d cites missing Go file %s for symbol %q", v.docName, docLine, file, sym.Raw))
		return
	}
	p, err := v.cache.parseGo(file)
	if err != nil {
		v.res.Errors = append(v.res.Errors, fmt.Sprintf("#19568: %s:%d failed to parse Go file %s: %v", v.docName, docLine, file, err))
		return
	}
	full := []lineRange19568{{Start: 1, End: countFileLines19568(b)}}
	if !goSymbolInRanges19568(v.cache, file, p, sym, full) {
		v.res.Errors = append(v.res.Errors, fmt.Sprintf(
			"#19568: %s:%d cites Go symbol %q in %s, but no matching declaration/call exists in that file",
			v.docName, docLine, sym.Raw, file))
	}
}

func (v *citationValidator19568) validateConfLeafInFile(docLine int, file, leaf string) {
	strippedLines, err := v.cache.strippedFileLines(file)
	if err != nil {
		v.res.Errors = append(v.res.Errors, fmt.Sprintf("#19568: %s:%d cites missing config file %s for %q", v.docName, docLine, file, leaf))
		return
	}
	full := []lineRange19568{{Start: 1, End: len(strippedLines)}}
	if !nonCommentTokenPresent19568(strippedLines, full, leaf) {
		v.res.Errors = append(v.res.Errors, fmt.Sprintf(
			"#19568: %s:%d cites config leaf %q in %s, but it does not appear as non-comment content in that file",
			v.docName, docLine, leaf, file))
	}
}
