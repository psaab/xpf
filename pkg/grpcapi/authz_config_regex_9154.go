package grpcapi

import (
	"context"
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/cliterm"
	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #9154: THE CONFIGURATION REGEXES WERE NOT ENFORCED HERE AT ALL.
//
// `allow-configuration` / `deny-configuration` were evaluated by the on-box CLI
// and by nothing else, so a class restricted from configuring a subtree was
// restricted only at the console. The shipped `cli` binary speaks this listener,
// which makes the DOCUMENTED way to administer the box the way around the
// restriction.
//
// Measured, with the control that makes it a finding rather than an inference:
//
//	deny-configuration-only : authorizeRPCCommand(Set) -> nil       ALLOWED
//	deny-commands-only      : authorizeRPCCommand(Set) -> denied    the gate IS live
//
// The second row proves the machinery works and simply was never asked this
// question. #7172's own acceptance says both dispatch surfaces must use it and
// "neither may be gated alone".
//
// THE EDIT PATH IS EMPTY HERE ON PURPOSE. The remote CLI prepends its own
// `edit` cursor before sending (cmd/cli/shared.go), so the Input this server
// receives is the RESOLVED path -- and the resolved path is what the server
// acts on, so it is what must be gated. Passing a cursor the server does not
// track would gate a different string from the one being applied.
//
// LOAD IS A REMAINING GAP, inherited from the CLI gate and stated there: `load`
// applies arbitrary content whose paths are not known until parsed, so
// enforcing a path regex against it is a different mechanism. Recorded rather
// than quietly implied.

// commitGatePriceKey carries the #16611 priced-gate snapshot from the
// interceptor (which adjudicates the expanded candidate for Commit /
// CommitConfirmed) to the Commit handler, so the handler binds the
// commit authority to the generation that was actually priced — not
// to whatever generation exists when the handler later runs.
type commitGatePriceKey struct{}

type commitGatePrice struct {
	cfg          *config.Config
	class        string
	candidateGen uint64
	active       *config.ConfigTree
}

func commitGatePriceFrom(ctx context.Context) (commitGatePrice, bool) {
	p, ok := ctx.Value(commitGatePriceKey{}).(commitGatePrice)
	return p, ok
}

// authorizeRPCCommitGate16611 prices Commit/CommitConfirmed and, on
// success, returns the context carrying the priced snapshot for the
// handler's authority binding (#16611/#17676). Non-commit methods
// return ctx unchanged. For commit methods it samples
// (candidate, gen, active) as one atomic triple via
// CandidateGateSample, prices exactly those trees, and stashes the
// SAME generation — the verdict and the token always name one tree.
func (s *Server) authorizeRPCCommitGate16611(ctx context.Context, cfg *config.Config, class, fullMethod string, req any) (context.Context, error) {
	_, method, okM := splitFullMethod(fullMethod)
	isCommit := okM && (method == "Commit" || method == "CommitConfirmed")
	if !isCommit || s.store == nil || class == "" {
		// Non-commit path (and nil-store/class-free commit): the verdict
		// only — no token is stamped, so no atomic sample is taken.
		if err := s.authorizeRPCConfigMutation(cfg, class, fullMethod, req); err != nil {
			return ctx, err
		}
		return ctx, nil
	}
	candidate, gen, active := s.store.CandidateGateSample()
	if err := config.AuthorizeExpandedCandidate(cfg, class, candidate, active); err != nil {
		return ctx, err
	}
	// Only bind classes the expanded gate actually restricts (regex or
	// credential surcharge); unrestricted classes stay unbound.
	if _, restricted, rerr := config.ConfigurationLoginRegexesFor(cfg, class); rerr == nil && !restricted {
		if fenced, ferr := config.CredentialSurchargeCheck16080(cfg, class); ferr == nil && !fenced {
			return ctx, nil
		}
	}
	price := commitGatePrice{cfg: cfg, class: class, candidateGen: gen, active: active}
	return context.WithValue(ctx, commitGatePriceKey{}, price), nil
}
func (s *Server) authorizeRPCConfigMutation(cfg *config.Config, class, fullMethod string, req any) error {
	if class == "" {
		return nil
	}
	// #14981: Commit / CommitConfirmed carry no line, but they promote a
	// candidate whose group-inherited paths were never adjudicated as
	// literal lines. Adjudicate the expanded candidate for the committing
	// class before the handler runs. CommitCheck only compiles and writes
	// nothing, so it stays ungated here.
	if _, method, okM := splitFullMethod(fullMethod); okM && (method == "Commit" || method == "CommitConfirmed") {
		if s.store == nil {
			return nil
		}
		candidate, _, active := s.store.CandidateGateSample()
		return config.AuthorizeExpandedCandidate(cfg, class, candidate, active)
	}
	line, ok := configMutationLineFor(fullMethod, req)
	if !ok {
		// #9633: Load and Rollback write more than one line.
		return s.authorizeRPCLoadAndRollback(cfg, class, fullMethod, req)
	}
	restricted, rerr := config.ConfigClassHasMutationRestriction19259(cfg, class)
	if rerr != nil {
		return fmt.Errorf("%w", rerr)
	}
	if !restricted {
		return nil
	}
	if s.store != nil {
		// #16784: price subtree verbs against the pre-mutation candidate.
		candidate := s.store.CandidateTree()
		if err := config.AuthorizeConfigMutationOnCandidate(cfg, class, nil, line, candidate); err != nil {
			return fmt.Errorf("%w", err)
		}
		// #14981/#19259: adjudicate group- and interface-range-expanded
		// additions and removals as the candidate will stand after line.
		if err := config.AuthorizeConfigMutationExpanded(cfg, class, nil, line, candidate); err != nil {
			return err
		}
	} else if err := config.AuthorizeConfigMutation(cfg, class, nil, line); err != nil {
		return fmt.Errorf("%w", err)
	}
	return nil
}

// configMutationLineFor returns the config-mode line an RPC will apply, or
// ok=false when this RPC does not mutate configuration by path.
//
// Keyed on the REQUEST rather than on a method table, because the string that
// has to be gated is the one the handler will act on: Server.Set carries every
// mutating verb (set / delete / deactivate / activate / copy / rename / insert /
// annotate) in its Input, routed by prefix inside the handler.
func configMutationLineFor(fullMethod string, req any) (string, bool) {
	service, method, okM := splitFullMethod(fullMethod)
	if !okM || service != serviceName {
		return "", false
	}
	switch method {
	case "Set":
		// #9938 F-019: the verb is supplied HERE, exactly as `Delete` below
		// supplies its own, and the asymmetry between them was the defect.
		//
		// The production remote CLI sends `SetRequest{Input: strings.Join(
		// fullPath, " ")}` (cmd/cli/shared.go) — a BARE PATH with the verb
		// already stripped. Returned verbatim, that reached
		// AuthorizeConfigMutation as `security policies p1`, whose first token
		// is not a mutation verb, so the gate answered "not gated" and the
		// mutation was ALLOWED. Not a surface-wide gap and that is what makes
		// it a defect rather than a story: REST builds `route.verb+" "+input`,
		// the Delete RPC prepends its verb, and the CLI's deactivate / activate
		// / copy / rename arms keep theirs. `Set` over gRPC was the one hole —
		// and since #9633 exempted config-mode methods from the operational
		// command gate, it had no second net beneath it.
		//
		// A `set` line that ALREADY carries its verb (a `load set` replay, an
		// operator pasting `set …`) must not become `set set …`, so the prefix
		// is added only when it is absent.
		if r, okReq := req.(*pb.SetRequest); okReq {
			input := r.GetInput()
			// Server.Set routes these inputs by their leading verb instead of
			// sending them through SetFromInput. Keep the exact handler-routed
			// line so the configuration gate adjudicates the real path(s):
			if verb, isMutation := config.ConfigMutationVerb(input); isMutation && verb == "annotate" {
				// #15760: split with the canonical #14717 parser the
				// handler now also uses (ParseAnnotateCommand): the
				// comment is the LAST token and only when authored
				// quoted, so a quoted path element stays in the path.
				// Rebuild the gate line from those lexed values —
				// every path element quoted, comment escaped — so
				// quotes inside the comment cannot become extra path
				// tokens in the authorization lexer, and the path
				// adjudicated is the path acted on.
				if path, comment, ok := config.ParseAnnotateCommand(input); ok {
					quotedPath := make([]string, len(path))
					for i, token := range path {
						quotedPath[i] = `"` + cliterm.EscapeAnnotateComment(token) + `"`
					}
					return "annotate " + strings.Join(quotedPath, " ") +
						` "` + cliterm.EscapeAnnotateComment(comment) + `"`, true
				}
				return input, true
			}
			// copy/rename have two endpoints, while insert and
			// activate/deactivate have one. Prepending "set "
			// here turns, for example, "copy <src> to <dst>" into one unrelated
			// path and lets an anchored deny bypass the gate (#10304, #9938 F-029).
			// #14147: route on the lexed verb the handler now also uses,
			// so a tab after the verb is gated on its real endpoints too
			// instead of falling through to the "set " prepend below.
			if verb, isMutation := config.ConfigMutationVerb(input); isMutation &&
				(verb == "copy" || verb == "rename" || verb == "insert" ||
					verb == "delete" || verb == "deactivate" || verb == "activate") {
				return input, true
			}
			if line := strings.TrimSpace(input); line != "" {
				if !strings.HasPrefix(line, "set ") {
					line = "set " + line
				}
				return line, true
			}
		}
	case "Delete":
		// The Delete RPC's Input is the PATH, not a verb-led line, so the verb
		// is supplied here — AuthorizeConfigMutation gates on `<verb> <path>`.
		if r, okReq := req.(*pb.DeleteRequest); okReq {
			if line := strings.TrimSpace(r.GetInput()); line != "" {
				return "delete " + line, true
			}
		}
	}
	return "", false
}
