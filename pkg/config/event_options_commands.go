package config

import (
	"fmt"
	"strings"
)

// event_options_commands.go carries the #19459 single-source validator and
// parser for `event-options policy <p> then change-configuration commands`.
//
// Before this gate, compileEventOptions appended every authored command string
// verbatim and no commit-time gate inspected the payload, so a policy with
// more than 8 commands, a non-set/delete verb (such as Junos-idiomatic
// `deactivate` or `activate`), or unparseable `set`/`delete` syntax committed
// cleanly and was deterministically rejected every time the event fired.
//
// Both the commit-time gate (runUniformGatesIPsecEvent) and runtime planning
// (pkg/eventengine.classifyPlan) consume MaxEventThenCommands and
// ParseEventChangeConfigCommands from this file so the two layers cannot drift.

// MaxEventThenCommands bounds the number of `then change-configuration
// commands` entries per event-options policy. Shared by the commit-time
// validator and eventengine.classifyPlan (#10877, #19459) so commit checks
// and runtime planning enforce the exact same limit.
const MaxEventThenCommands = 8

// EventChangeConfigErrKind classifies why ParseEventChangeConfigCommands
// rejected an event-options policy's `then change-configuration commands`
// payload.
type EventChangeConfigErrKind int

const (
	EventChangeConfigErrTooMany EventChangeConfigErrKind = iota + 1
	EventChangeConfigErrUnsupportedVerb
	EventChangeConfigErrSetParse
	EventChangeConfigErrDeleteParse
)

// EventChangeConfigError describes why an event-options policy's
// `then change-configuration commands` payload cannot be executed by the
// event engine. RedactedCmd always holds RedactEventChangeConfigCommandForDiag
// output (fail-closed on control-char or non-clean-lex redactions) so callers
// can surface or log the error without leaking embedded credentials (#16726,
// #18998, #19459).
type EventChangeConfigError struct {
	Kind        EventChangeConfigErrKind
	Policy      string
	Count       int
	Limit       int
	RedactedCmd string
	Err         error
}

func (e *EventChangeConfigError) Error() string {
	if e == nil {
		return ""
	}
	switch e.Kind {
	case EventChangeConfigErrTooMany:
		return fmt.Sprintf(
			"event-options policy %q: change-configuration has %d commands, exceeding maximum of %d (#19459)",
			e.Policy, e.Count, e.Limit)
	case EventChangeConfigErrUnsupportedVerb:
		return fmt.Sprintf(
			"event-options policy %q: unsupported change-configuration command %q "+
				"(only \"set \" and \"delete \" commands are supported; "+
				"deactivate/activate and other verbs are not executed) (#19459)",
			e.Policy, e.RedactedCmd)
	case EventChangeConfigErrSetParse:
		return fmt.Sprintf(
			"event-options policy %q: invalid change-configuration set command %q: %v (#19459)",
			e.Policy, e.RedactedCmd, e.Err)
	case EventChangeConfigErrDeleteParse:
		return fmt.Sprintf(
			"event-options policy %q: invalid change-configuration delete command %q: %v (#19459)",
			e.Policy, e.RedactedCmd, e.Err)
	default:
		return fmt.Sprintf("event-options policy %q: invalid change-configuration commands (#19459)", e.Policy)
	}
}

func (e *EventChangeConfigError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// EventChangeConfigOp is one validated, parsed `then change-configuration
// commands` operation produced by ParseEventChangeConfigCommands.
type EventChangeConfigOp struct {
	IsDelete bool
	Input    string
	Path     []string
	Grouped  []bool
	Raw      string
}

// RedactEventChangeConfigCommandForDiag redacts embedded credentials in an
// event-options `change-configuration commands` payload before surfacing it in
// a commit error, compile warning, `show event-options` output, or runtime
// journal log (#16726, #18998, #19459).
//
// In addition to RedactEmbeddedChangeConfigCommand, it enforces two fail-closed
// guards for diagnostic and display surfaces:
//   - If cmd carries raw control characters, re-probe the sanitized form (and
//     trimmed tokens, catching quoted control-char-padded keywords such as
//     `"pre-shared-key\n"`), failing closed to SecretDataPlaceholder if any
//     view is sensitive, and scrubbing raw control bytes on non-secret output.
//   - If redaction triggered and the payload does not lex cleanly end-to-end
//     (for example, a bare URL split before '@'), fail closed to
//     SecretDataPlaceholder rather than emitting truncated prefix tokens that
//     could still carry tail bytes of the credential.
func RedactEventChangeConfigCommandForDiag(cmd string) string {
	redacted, changed := redactEmbeddedCommand(cmd, false)
	rawHasCtrl := hasControlChars(cmd)
	if rawHasCtrl {
		sanitized := sanitizeControlChars(cmd)
		if !changed {
			if _, chSan := redactEmbeddedCommand(sanitized, false); chSan {
				return SecretDataPlaceholder
			}
			// A quoted secret keyword padded with a control byte (for example,
			// `"pre-shared-key\n"`) sanitizes to `"pre-shared-key "`, keeping
			// the trailing space inside quotes. Re-check with per-token trim.
			if toks, _ := lexConfigMutationLine9938(sanitized); len(toks) > 0 {
				trimmed := make([]string, len(toks))
				for i, tok := range toks {
					trimmed[i] = strings.TrimSpace(tok)
				}
				if redactEmbeddedTokens(trimmed, false) {
					return SecretDataPlaceholder
				}
			}
			return sanitizeControlChars(redacted)
		}
		return SecretDataPlaceholder
	}
	if !changed {
		return redacted
	}
	if _, _, lexOK, _ := lexConfigMutationLineStrict15167WithComments(cmd); !lexOK {
		return SecretDataPlaceholder
	}
	return redacted
}

// ParseEventChangeConfigCommands is the single source of truth for validating
// and parsing an event-options policy's `then change-configuration commands`
// payload (#19459). Both commit-time validation
// (ValidateEventChangeConfigCommandsStrict / runUniformGatesIPsecEvent) and
// runtime planning (pkg/eventengine.classifyPlan) call this function so they
// cannot drift on the command-count cap, supported verbs, or set/delete syntax.
//
// Rules (matching eventengine execution):
//   - len(cmds) must be <= MaxEventThenCommands (8). Empty/whitespace-only
//     entries count toward the raw slice bound, matching classifyPlan.
//   - Each entry is trimmed with strings.TrimSpace; empty/whitespace-only
//     entries are skipped without producing an op (#6673 output-parity rule).
//   - Each non-empty entry must begin with literal "set " or "delete "
//     (case-sensitive, single-space separator). Verbs such as deactivate,
//     activate, rename, insert, copy, annotate, or bare "set"/"delete" are
//     rejected.
//   - Every "set " command must parse via ParseSetCommand("set " + input).
//   - Every "delete " command must parse via ParseSetCommandGrouped("set " + input).
func ParseEventChangeConfigCommands(policyName string, cmds []string) ([]EventChangeConfigOp, error) {
	if len(cmds) > MaxEventThenCommands {
		return nil, &EventChangeConfigError{
			Kind:   EventChangeConfigErrTooMany,
			Policy: policyName,
			Count:  len(cmds),
			Limit:  MaxEventThenCommands,
		}
	}
	ops := make([]EventChangeConfigOp, 0, len(cmds))
	for _, rawCmd := range cmds {
		cmd := strings.TrimSpace(rawCmd)
		if cmd == "" {
			continue
		}
		switch {
		case strings.HasPrefix(cmd, "set "):
			input := strings.TrimPrefix(cmd, "set ")
			path, err := ParseSetCommand("set " + input)
			if err != nil {
				return nil, &EventChangeConfigError{
					Kind:        EventChangeConfigErrSetParse,
					Policy:      policyName,
					RedactedCmd: RedactEventChangeConfigCommandForDiag(cmd),
					Err:         err,
				}
			}
			ops = append(ops, EventChangeConfigOp{
				Input: input,
				Path:  path,
				Raw:   cmd,
			})
		case strings.HasPrefix(cmd, "delete "):
			input := strings.TrimPrefix(cmd, "delete ")
			path, _, grouped, err := ParseSetCommandGrouped("set " + input)
			if err != nil {
				return nil, &EventChangeConfigError{
					Kind:        EventChangeConfigErrDeleteParse,
					Policy:      policyName,
					RedactedCmd: RedactEventChangeConfigCommandForDiag(cmd),
					Err:         err,
				}
			}
			ops = append(ops, EventChangeConfigOp{
				IsDelete: true,
				Input:    input,
				Path:     path,
				Grouped:  grouped,
				Raw:      cmd,
			})
		default:
			return nil, &EventChangeConfigError{
				Kind:        EventChangeConfigErrUnsupportedVerb,
				Policy:      policyName,
				RedactedCmd: RedactEventChangeConfigCommandForDiag(cmd),
			}
		}
	}
	return ops, nil
}

// ValidateEventChangeConfigCommandsStrict validates every compiled
// event-options policy's `then change-configuration commands` payload (#19459).
// Returns the first error encountered.
func ValidateEventChangeConfigCommandsStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	for _, pol := range cfg.EventOptions {
		if pol == nil {
			continue
		}
		if _, err := ParseEventChangeConfigCommands(pol.Name, pol.ThenCommands); err != nil {
			return err
		}
	}
	return nil
}

func validateEventChangeConfigCommandsLenient(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	var warnings []string
	for _, pol := range cfg.EventOptions {
		if pol == nil {
			continue
		}
		if _, err := ParseEventChangeConfigCommands(pol.Name, pol.ThenCommands); err != nil {
			warnings = append(warnings, fmt.Sprintf(
				"event-options change-configuration commands (downgraded to warning on tolerant path): %v",
				err))
		}
	}
	return warnings
}
