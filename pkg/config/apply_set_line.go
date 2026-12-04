package config

import (
	"fmt"
	"strings"
)

// ApplySetLine parses a single flat configuration edit line and applies it to
// tree using the canonical operator grouped-set channel (#17288).
//
// It is the single source of truth shared by pkg/configstore (applyEditLine for
// LoadSet, LoadMerge flat/hierarchical replay, LoadOverride, DeactivateFromInput,
// and ActivateFromInput) and the pkg/config test kit (parseSetCommands), so test
// flat-set builders cannot drift from the operator path (#6668, #6673, #9881,
// #12516, #15718, #16522).
//
// Supported verbs match configstore replay:
//   - annotate <path...> "<comment>"[;]: strict-lexed via
//     ParseAnnotateCommandStrict16522 + ValidateAnnotationText + AnnotatePath
//     (preserving quoted ';' inside path tokens or comment text while refusing
//     extra structural ';' statements).
//   - delete / deactivate / activate <path...>: parsed with
//     ParseSetVerbGroupedClosed and applied via the grouped path mutator so
//     bracket-widened container keys resolve to the same node `set` built.
//   - set <path...> (or an unprefixed bare path): parsed with
//     ParseSetVerbGroupedClosed and applied via SetPathQuotedGrouped with full
//     quote provenance, bracket grouping, and bracket-closed tracking.
//
// Flat-file verb gating (IsFlatLoadLine), blank/comment skipping, and node
// budget accounting belong to batch replay callers (e.g. configstore LoadSet).
func ApplySetLine(tree *ConfigTree, line string) error {
	if tree == nil {
		return fmt.Errorf("nil config tree")
	}
	// #15718: annotate lines carry a quoted comment ParseSetVerb would
	// fold into the path; split them with the canonical annotate parser.
	// #16522: a ';' inside a quoted path element or the quoted comment
	// is annotation text (ValidateAnnotationText permits it, and the
	// hierarchical /* ... */ form accepts it), so strip at most one
	// trailing structural ';' (the hierarchical transcript spelling) and
	// require the rest to lex cleanly end to end via the strict lexer:
	// any structural ';' (an extra statement, #15167 class) makes it
	// not-ok and the line is refused, while a quoted ';' lexes as part
	// of its string token.
	annLine := strings.TrimSpace(line)
	if strings.HasPrefix(annLine, "annotate ") || annLine == "annotate" {
		annTrim := strings.TrimSuffix(annLine, ";")
		path, comment, ok := ParseAnnotateCommandStrict16522(annTrim)
		if !ok {
			return fmt.Errorf("invalid annotate command")
		}
		if err := ValidateAnnotationText(comment); err != nil {
			return err
		}
		return tree.AnnotatePath(path, comment)
	}
	verb, path, quoted, grouped, closed, err := ParseSetVerbGroupedClosed(line)
	if err != nil {
		return err
	}
	switch verb {
	case "delete":
		return tree.DeletePathGrouped(path, grouped)
	case "deactivate":
		return tree.DeactivatePathGrouped(path, grouped)
	case "activate":
		return tree.ActivatePathGrouped(path, grouped)
	default: // "set" (or a bare, unprefixed path)
		return tree.SetPathQuotedGrouped(path, quoted, grouped, closed)
	}
}
