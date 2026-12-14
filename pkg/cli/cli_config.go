package cli

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/cliterm"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
)

// commitApply invokes the reconcile path for a freshly-committed config.
// Prefers the daemon's full applyConfig (single source of truth used by
// gRPC/HTTP) so D3 RSS indirection, cluster, VRRP, DHCP, etc. all
// re-converge. Falls back to the legacy applyToDataplane() when
// applyConfigFn is not wired. Warnings are non-fatal (match the prior
// applyToDataplane contract).
//
// #797 H2: worker-count changes and rss-indirection enable|disable
// committed through the in-process CLI must trigger D3 reapply; that
// only happens on the applyConfig path.
//
// It returns the object the commit response prints: the applied pointer
// itself when there is nothing to warn about, else a shallow copy
// carrying the just-published unconverged-MTU lines (#9841). The applied
// object is NEVER mutated — the dataplane retains it (the userspace
// snapshot keeps Config: cfg) and status/control readers observe it under
// the userspace mutex, so a post-apply Warnings write would race readers
// this goroutine holds no lock against, on BOTH paths below.

// cliConfigSessionID returns the holder identity this CLI must present to
// session-scoped store mutators (#14986, #19278): always localConfigSessionID
// (never "") so Store.ensureHolderLocked atomically refuses any concurrent
// foreign-lock takeover under s.mu while still admitting legacy un-evicted
// ownerless EnterConfigure() test fixtures.
func (c *CLI) cliConfigSessionID() string {
	return localConfigSessionID
}

func (c *CLI) commitApply(compiled *config.Config) *config.Config {
	if c.applyConfigFn != nil {
		// #9841: the daemon-backed hybrid. applyConfigFn reports no
		// error, so the generation guard alone decides: a failed apply
		// publishes nothing and projects nothing.
		before, beforeOK := dataplane.LastApplyGenerationOf(c.dp)
		c.applyConfigFn(compiled)
		return mtuWarningsResponse9841(c.dp, compiled, before, beforeOK)
	}
	if c.dp != nil {
		before, beforeOK := dataplane.LastApplyGenerationOf(c.dp)
		if err := c.applyToDataplane(compiled); err != nil {
			fmt.Fprintf(os.Stderr, "warning: dataplane apply failed: %v\n", err)
			return compiled
		}
		return mtuWarningsResponse9841(c.dp, compiled, before, beforeOK)
	}
	return compiled
}

// mtuWarningsResponse9841 projects the just-published unconverged-MTU
// records onto the object the local commit path prints
// (printConfigWarnings renders them below "commit complete"). It returns
// the applied pointer itself unless a fresh publication advanced past the
// entry snapshot, mirroring the daemon wrapper's predicate — a skipped,
// failed, or dataplane-less apply projects the input unchanged.
func mtuWarningsResponse9841(dp cliRuntime, compiled *config.Config, before uint64, beforeOK bool) *config.Config {
	after := dataplane.LastApplyResultOf(dp)
	if after == nil {
		return compiled
	}
	if beforeOK && after.Generation == before {
		return compiled
	}
	return dataplane.WithMTUWarningsForResponse9841(compiled, after.UnconvergedMTUs)
}

// handleCopyRename handles `copy|rename <src> to <dst>` from the raw
// config-mode line. #14147: it splits with the canonical lexer parser
// the authorization gate adjudicated (only a bare `to` separates,
// quotes unquoted, comments stripped) — never strings.Fields, which
// split at a different `to` and acted on unauthorized endpoints.
func (c *CLI) handleCopyRename(line string) error {
	cmd, _ := config.ConfigMutationVerb(line)
	srcPath, dstPath, ok := config.ParseCopyRenameCommand(line)
	if !ok {
		fmt.Printf("usage: %s <src-path> to <dst-path>\n", cmd)
		return nil
	}
	editPath := config.NormalizeEditPathTokens(c.store.GetEditPath())
	if len(editPath) > 0 {
		// #16825: resolve the destination via the one shared helper
		// the gate adjudicates with (cursor-prepend unless bare,
		// then bare-resolve under the source parent); CopyPath /
		// RenamePath keep the final BareDestinationParent placement.
		dstPath = config.ResolveCopyRenameDestination(editPath, srcPath, dstPath)
		srcPath = append(append([]string{}, editPath...), srcPath...)
	}
	if cmd == "rename" {
		return c.store.RenameAsPlantClass(c.cliConfigSessionID(), config.EventPlantClassForMutation(c.UserClass()), srcPath, dstPath)
	}
	return c.store.CopyAsPlantClass(c.cliConfigSessionID(), config.EventPlantClassForMutation(c.UserClass()), srcPath, dstPath)
}

// handleInsert handles:
//
//	insert <element-path> before|after <ref-identifier>
//
// The ref-identifier (e.g., "policy allow-all") is relative to the same parent
// as the element. The full reference path is constructed by replacing the
// element's trailing identifier tokens with the ref-identifier tokens.
// #14147: split with the canonical parser, as in handleCopyRename.
func (c *CLI) handleInsert(line string) error {
	elemPath, refTokens, isBefore, ok := config.ParseInsertCommandTokens(line)
	if !ok {
		fmt.Println("usage: insert <element-path> before|after <ref-identifier>")
		return nil
	}
	editPath := config.NormalizeEditPathTokens(c.store.GetEditPath())
	if len(editPath) > 0 {
		elemPath = append(append([]string{}, editPath...), elemPath...)
	}
	if len(refTokens) > len(elemPath) {
		fmt.Println("error: reference identifier is longer than element path")
		return nil
	}
	refPath := config.InsertRefPath(elemPath, refTokens)
	return c.store.InsertAsPlantClass(c.cliConfigSessionID(), config.EventPlantClassForMutation(c.UserClass()), elemPath, refPath, isBefore)
}

// readLine reads one line of terminal input, honouring the readLineFn test
// seam. Production leaves readLineFn nil and reads from the readline instance,
// so this is the same call the console always made.
//
// The seam exists because `load ... terminal` is a security-relevant read loop
// with no other observable: the difference between a committed paste and an
// ABORTED one is invisible from outside the process, and the console's copy of
// that loop applied Ctrl-C-truncated input as complete for two years after the
// remote CLI's copy was fixed (#6548). Nothing could red, because nothing
// could drive it.
func (c *CLI) readLine() (string, error) {
	if c.readLineFn != nil {
		return c.readLineFn()
	}
	return c.rl.Readline()
}

func (c *CLI) handleLoad(args []string) error {
	if len(args) == 1 && args[0] == "rescue" {
		var loadCfg *config.Config
		if c.store != nil {
			loadCfg = c.store.ActiveConfig()
		}
		if err := config.AuthorizeConfigLoad(loadCfg, c.UserClass(), "rescue", ""); err != nil {
			return err
		}
		if err := c.store.LoadRescueAsPlantClass(c.cliConfigSessionID(), config.EventPlantClassForMutation(c.UserClass())); err != nil {
			return fmt.Errorf("load rescue: %w", err)
		}
		fmt.Println("load rescue complete")
		return nil
	}
	if len(args) > 0 && args[0] == "rescue" {
		return fmt.Errorf("load rescue: no source or extra arguments are accepted")
	}
	if len(args) < 2 {
		fmt.Println("load:")
		fmt.Println("  rescue               Replace candidate with saved rescue config")
		fmt.Println("  override terminal    Replace candidate with pasted config")
		fmt.Println("  merge terminal       Merge pasted config into candidate")
		fmt.Println("  set terminal         Load set commands from terminal")
		fmt.Println("  override <file>      Replace candidate with file contents")
		fmt.Println("  merge <file>         Merge file contents into candidate")
		return nil
	}

	mode := args[0] // "override", "merge", or "set"
	if mode != "override" && mode != "merge" && mode != "set" {
		return fmt.Errorf("load: unknown mode %q (use 'rescue', 'override', 'merge', or 'set')", mode)
	}

	// #16602: Junos spells a cursor-relative load as
	// `load merge terminal relative`, but neither this path nor
	// LoadRequest carries the edit path, so a trailing token was
	// silently dropped and the snippet applied at the root. Refuse
	// every extra token — including `relative` — before reading any
	// content, rather than reporting a root load as the scoped load.
	if len(args) > 2 {
		return fmt.Errorf("load: unexpected argument %q", args[2])
	}

	source := args[1]
	if mode == "set" && source != "terminal" {
		return fmt.Errorf("load set: only 'terminal' source is supported")
	}
	var content string

	if source == "terminal" {
		// Read until Ctrl-D (io.EOF) COMMITS the paste. Ctrl-C — or any other
		// read error — ABORTS it and the partial input is discarded (#6548).
		//
		// This loop used to take the same `break` for EOF, readline's
		// ErrInterrupt, and every read error, then join whatever lines had
		// been collected and apply them, printing "load <mode> complete". An
		// operator who aborted a paste was told it had succeeded and could
		// commit a TRUNCATED configuration — and a truncated `security
		// policies` stanza is a WIDENED one, because the deny terms that would
		// have followed never arrive.
		//
		// #4883-D fixed exactly this on the REMOTE CLI and was never applied
		// here. The loop now lives in pkg/cliterm so there is one
		// implementation for both surfaces rather than two copies to keep in
		// step — the divergence is what produced this bug.
		fmt.Println("[Type or paste configuration, then press Ctrl-D on an empty line]")
		var err error
		content, err = cliterm.ReadConfig(c.readLine)
		if err != nil {
			return err
		}
	} else {
		// #14718: consult the load gate BEFORE opening the file with the
		// daemon's privileges. A class the gate refuses categorically
		// (restricted override, or deny-everything) must get that refusal
		// without the file being opened at all — otherwise distinguishable
		// read errors (not-exist vs non-regular vs empty vs parse) are a
		// filesystem oracle and the parse errors below could echo denied
		// file lines. Content-dependent verdicts still run after the read
		// via AuthorizeConfigLoad below.
		var preCfg *config.Config
		if c.store != nil {
			preCfg = c.store.ActiveConfig()
		}
		if err := config.PreflightConfigLoad(preCfg, c.UserClass(), mode); err != nil {
			return err
		}
		// Read from file
		// #6753: bound the READ, not just the post-read length. checkConfigSize
		// takes an already-materialised string, so it bounds what the store
		// ACCEPTS, never what this path ALLOCATES.
		data, err := configstore.ReadBoundedConfigFile(source)
		if err != nil {
			return fmt.Errorf("load: %w", err)
		}
		content = string(data)
	}

	if strings.TrimSpace(content) == "" {
		return fmt.Errorf("load: empty input")
	}

	// #9892: adjudicate the CONTENT against the class's deny-configuration
	// regexes, HERE and not at dispatch.
	//
	// cli_dispatch.go DOES run checkConfigRegex on every config-mode line,
	// including this one — but it delegates to configMutationPath, which
	// returns ok=false for any verb outside configMutationVerbs, and `load` is
	// not in that map. So the gate executed and declined to adjudicate, which
	// is worse than being absent: a reader auditing that path sees a gate on
	// it. And it could not have done better there, because at dispatch time
	// the content has not been read yet — `terminal` input arrives only after
	// the paste completes, several lines below.
	//
	// Same evaluator as the REST and gRPC surfaces (pkg/config), not an
	// equivalent copy: two renderings of hierarchical content as set lines
	// drift, and each looks right on its own.
	var loadCfg *config.Config
	var loadCand *config.ConfigTree
	if c.store != nil {
		loadCfg = c.store.ActiveConfig()
		if restricted, rerr := config.ConfigClassHasMutationRestriction19259(loadCfg, c.UserClass()); rerr == nil && restricted {
			loadCand = c.store.CandidateTree()
		}
	}
	if err := config.AuthorizeConfigLoadOnCandidate(loadCfg, c.UserClass(), loadCand, mode, content); err != nil {
		return err
	}

	switch mode {
	case "set":
		count, err := c.store.LoadSetAsPlantClass(c.cliConfigSessionID(), config.EventPlantClassForMutation(c.UserClass()), content)
		if err != nil {
			return fmt.Errorf("load set: %w", err)
		}
		fmt.Printf("load set complete: %d commands applied\n", count)
		return nil
	default:
		var err error
		switch mode {
		case "override":
			err = c.store.LoadOverrideAsPlantClass(c.cliConfigSessionID(), config.EventPlantClassForMutation(c.UserClass()), content)
		case "merge":
			err = c.store.LoadMergeAsPlantClass(c.cliConfigSessionID(), config.EventPlantClassForMutation(c.UserClass()), content)
		}
		if err != nil {
			return fmt.Errorf("load %s: %w", mode, err)
		}
		fmt.Printf("load %s complete\n", mode)
		return nil
	}
}

func (c *CLI) handleCommit(args []string) error {
	// #14986: commit is a PermConfig mutation; handleCommit is also
	// reachable via `run commit`-style re-entry and direct callers.
	if err := c.checkPermission([]string{"configure"}); err != nil {
		return err
	}
	if holder, locked := c.store.ConfigHolder(); locked && holder != "" && holder != localConfigSessionID {
		return configstore.ErrConfigLockedByOther
	}
	// #14981: commit promotes group-expanded paths never adjudicated as
	// literal lines. `commit check` only compiles and writes nothing, so
	// it is not gated here (mirrors the gRPC/REST CommitCheck posture).
	isCheck := len(args) > 0 && args[0] == "check"
	if !isCheck {
		if err := c.checkExpandedConfigRegex14981(); err != nil {
			return err
		}
	}
	if len(args) > 0 && args[0] == "check" {
		showImpact := false
		if len(args) == 2 && (args[1] == "impact" || args[1] == "--impact") {
			showImpact = true
		} else if len(args) > 1 {
			return fmt.Errorf("usage: commit check [impact|--impact]")
		}
		compiled, err := c.store.CommitCheck()
		if err != nil {
			return fmt.Errorf("commit check failed: %w", err)
		}
		printConfigWarnings(compiled.Warnings)
		if showImpact {
			scfg, activeTree, candTree, nodeID, _ := c.store.CompareSnapshotWithNode()
			if c.UserClass() != "" {
				if err := config.AuthorizeConfigShowCompareAtTree(scfg, c.UserClass(), activeTree, candTree); err != nil {
					return err
				}
			}
			if candTree != nil {
				fmt.Print(config.RenderImpactPlan(config.PlanConfigImpactForNode(activeTree, candTree, nodeID)))
			}
		}
		fmt.Println("configuration check succeeds")
		return nil
	}

	if len(args) > 0 && args[0] == "comment" {
		if len(args) < 2 {
			return fmt.Errorf("usage: commit comment \"description\"")
		}
		desc := commitCommentFromArgs(args[1:])

		diffSummary := c.store.CommitDiffSummary()

		compiled, err := c.runCommit(desc)
		if err != nil {
			return fmt.Errorf("commit failed: %w", err)
		}

		c.reloadSyslog(compiled)
		c.refreshPrompt()

		printConfigWarnings(compiled.Warnings)
		if diffSummary != "" {
			fmt.Printf("commit complete: %s\n", diffSummary)
		} else {
			fmt.Println("commit complete")
		}
		return nil
	}

	if len(args) > 0 && args[0] == "confirmed" {
		if len(args) > 2 {
			return fmt.Errorf("usage: commit confirmed [minutes]")
		}
		// #4868: `commit confirmed` is the operator's rollback guard, so a
		// malformed/out-of-range timeout must ERROR rather than silently arm the
		// 10-minute default (banana|0|-1) or truncate a large value. Parse into
		// the int32/Junos range and enforce [1, MaxCommitConfirmedMinutes].
		minutes := 10
		if len(args) >= 2 {
			v, err := strconv.ParseInt(args[1], 10, 32)
			if err != nil || v <= 0 {
				return fmt.Errorf("commit confirmed: invalid timeout %q "+
					"(want a positive number of minutes, 1..%d)", args[1], configstore.MaxCommitConfirmedMinutes)
			}
			if v > configstore.MaxCommitConfirmedMinutes {
				return fmt.Errorf("commit confirmed: timeout %d exceeds maximum %d minutes",
					v, configstore.MaxCommitConfirmedMinutes)
			}
			minutes = int(v)
		}

		compiled, err := c.runCommitConfirmed(minutes)
		if err != nil {
			return fmt.Errorf("commit confirmed failed: %w", err)
		}

		c.reloadSyslog(compiled)
		c.refreshPrompt()

		printConfigWarnings(compiled.Warnings)
		fmt.Printf("commit confirmed will be automatically rolled back in %d minutes unless confirmed\n", minutes)
		return nil
	}

	// #4868: an unrecognized first token (e.g. the typo `commit confimed 10`)
	// must NOT fall through to the permanent commit below — that would be a
	// management-stranding change with no rollback timer. Reject it before any
	// mutation. Valid modifiers mirror cmdtree (check / comment / confirmed).
	if len(args) > 0 {
		return fmt.Errorf("commit: unknown option %q (valid: check, comment, confirmed)", args[0])
	}

	// Bare commit during a pending commit-confirmed window (#4000). Junos
	// semantics: a `commit` here confirms the pending config AND commits any
	// new candidate edits. If the candidate is UNCHANGED since the pending
	// commit, this is a pure confirmation — cancel the rollback timer, no new
	// commit (avoids a spurious history/rollback entry). If the operator
	// staged NEW edits after `commit confirmed`, fall through to the normal
	// commit below: CommitWithDescription (#3861) applies the new candidate
	// AND clears the confirm timer, so the edits are committed rather than
	// silently dropped (the pre-#4000 intercept confirmed-and-discarded).
	if c.store.ConfirmOnly() {
		confirmSession := localConfigSessionID
		if holder, locked := c.store.ConfigHolder(); locked && holder == "" && !c.configOwnedNow() {
			confirmSession = ""
		}
		if err := c.store.ConfirmCommitPrincipalAs(confirmSession, c.journalPrincipal()); err != nil {
			return fmt.Errorf("confirm commit: %w", err)
		}
		fmt.Println("commit confirmed")
		return nil
	}

	// Capture diff summary before commit (active will change)
	diffSummary := c.store.CommitDiffSummary()

	compiled, err := c.runCommit("")
	if err != nil {
		return fmt.Errorf("commit failed: %w", err)
	}

	// Hot-reload syslog clients
	c.reloadSyslog(compiled)
	c.refreshPrompt()

	printConfigWarnings(compiled.Warnings)
	if diffSummary != "" {
		fmt.Printf("commit complete: %s\n", diffSummary)
	} else {
		fmt.Println("commit complete")
	}
	return nil
}

func printConfigWarnings(warnings []string) {
	for _, warning := range warnings {
		fmt.Printf("warning: %s\n", warning)
	}
}

// runCommit dispatches to the daemon's atomic commit+apply when
// wired (#846); otherwise falls back to store.Commit followed by
// commitApply (the legacy path used by standalone CLI without a
// daemon). The atomic path serializes against HTTP/gRPC/event-engine
// commits via d.applySem.
//
// Uses a cancellable context registered with the CLI's Ctrl-C
// handler so an operator can interrupt a commit that's hung
// waiting for the apply lock (e.g. a long-running peer-sync apply
// holding it).
func (c *CLI) runCommit(comment string) (*config.Config, error) {
	principal := c.journalPrincipal()
	if c.commitFn != nil {
		ctx, done := c.commitCtx()
		defer done()
		return c.commitFn(configstore.WithJournalPrincipal(ctx, principal), comment)
	}
	var compiled *config.Config
	var err error
	if comment != "" {
		compiled, err = c.store.CommitWithDescriptionAs(principal, comment)
	} else {
		compiled, err = c.store.CommitWithDescriptionAs(principal, "")
	}
	if err != nil {
		return nil, err
	}
	return c.commitApply(compiled), nil
}

// runCommitConfirmed is the commit-confirmed analogue of runCommit.
func (c *CLI) runCommitConfirmed(minutes int) (*config.Config, error) {
	principal := c.journalPrincipal()
	if c.commitConfirmedFn != nil {
		ctx, done := c.commitCtx()
		defer done()
		return c.commitConfirmedFn(configstore.WithJournalPrincipal(ctx, principal), minutes)
	}
	compiled, err := c.store.CommitConfirmedAs(principal, minutes)
	if err != nil {
		return nil, err
	}
	return c.commitApply(compiled), nil
}

func (c *CLI) journalPrincipal() string {
	if c == nil {
		return configstore.UnknownPrincipal
	}
	return configstore.FormatJournalPrincipal("local-shell", uint32(c.uid), c.username, c.UserClass(), "")
}

// commitCtx returns a cancellable context registered with the CLI's
// Ctrl-C handler via the dedicated commitCancel slot (separate from
// cmdCancel which is used by external commands). Single-writer per
// call site means the cleanup can clear unconditionally — the slot
// is only ever set/cleared by a runCommit pair. The returned `done`
// MUST be deferred by the caller.
func (c *CLI) commitCtx() (context.Context, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	c.cmdMu.Lock()
	c.commitCancel = cancel
	c.cmdMu.Unlock()
	return ctx, func() {
		c.cmdMu.Lock()
		c.commitCancel = nil
		c.cmdMu.Unlock()
		cancel()
	}
}

// #1044c Phase 1: handleConfigShow relocated from cli.go (no behavior change).
func (c *CLI) handleConfigShow(args []string) error {
	// Secret redaction (#4099): route config-mode display through the #4051
	// *Redacted store methods whenever showConfigRedacted() flags. Custom
	// `permissions all` classes can enter configure mode, but that grant does
	// not imply cleartext access: the predicate keys on the exact built-in
	// `super-user` class, so custom classes remain redacted. The redacted
	// candidate variants take the path directly (nil/empty == whole tree) and
	// mirror the cleartext siblings' nil-source defaults.
	redact := c.showConfigRedacted()

	// #14715: parse the pipe token-exactly. Split at the first bare `|`;
	// only `| compare`, `| compare rollback <N>`, and
	// `| display <json|set|xml|inheritance>` (no trailing tokens) are
	// accepted. Substring selection silently discarded trailing tokens, so
	// `show | display set interfaces` rendered the whole candidate.
	path, format, pipeRest, piped, pipeErr := splitConfigShowPipe(args)
	if pipeErr != nil {
		fmt.Println(pipeErr.Error())
		return nil
	}
	if piped {
		switch {
		case len(pipeRest) > 0 && pipeRest[0] == "compare":
			// #15272 B24-03: a path-scoped compare filters to the subtree
			// at editPath+typed path, like every other display format.
			// Previously this branch returned before displayPath was
			// built and printed the global diff.
			var comparePath []string
			comparePath = append(comparePath, c.store.GetEditPath()...)
			comparePath = append(comparePath, path...)
			// Fold 3 PATH-TOCTOU: the gate folded the cursor at
			// pricing time; render the priced path, not a re-read.
			if c.snapshotsCaptured15995() && c.renderComparePath15995 != nil {
				comparePath = c.renderComparePath15995
			}
			if len(pipeRest) == 1 {
				activeSnap := c.renderSnapshot15995("active")
				candSnap := c.renderSnapshot15995("candidate")
				switch {
				case c.snapshotsCaptured15995():
					if redact {
						fmt.Print(configstore.RenderCompareRedacted(activeSnap, candSnap, comparePath, candSnap != nil))
					} else {
						fmt.Print(configstore.RenderCompareCleartext(activeSnap, candSnap, comparePath, candSnap != nil))
					}
				case redact:
					fmt.Print(c.store.ShowCompareRedactedAtPath(comparePath))
				default:
					fmt.Print(c.store.ShowCompareAtPath(comparePath))
				}
				return nil
			}
			if len(pipeRest) == 2 && pipeRest[1] == "impact" {
				var activeTree, candTree *config.ConfigTree
				nodeID := c.store.NodeID()
				if c.snapshotsCaptured15995() {
					activeTree = c.renderSnapshot15995("active")
					candTree = c.renderSnapshot15995("candidate")
					if c.renderNodeIDSet15995 {
						nodeID = c.renderNodeID15995
					}
				} else {
					_, activeTree, candTree, nodeID, _ = c.store.CompareSnapshotWithNode()
				}
				if candTree == nil {
					fmt.Print("No candidate configuration (not in configuration mode)\n")
					return nil
				}
				fmt.Print(config.RenderImpactPlan(config.PlanConfigImpactAtPathForNode(activeTree, candTree, comparePath, nodeID)))
				return nil
			}
			if len(pipeRest) == 3 && pipeRest[1] == "rollback" {
				// #15657 V45-03: rollback 0 is the active config,
				// so `show | compare rollback 0` == `show | compare`.
				n, err := strconv.Atoi(pipeRest[2])
				if err != nil || n < 0 {
					return fmt.Errorf("usage: show | compare rollback <N> (0 = active configuration)")
				}
				var diff string
				slotSnap := c.renderSnapshot15995("slot")
				switch {
				case c.snapshotsCaptured15995():
					if slotErr := c.renderSlotErr(); slotErr != nil {
						return slotErr
					}
					// Gate stashed (slot, candidate) via
					// setRenderSnapshots15995: slot in "slot",
					// candidate in "other".
					other := c.renderSnapshot15995("other")
					if redact {
						diff = configstore.RenderCompareRedacted(slotSnap, other, comparePath, other != nil)
					} else {
						diff = configstore.RenderCompareCleartext(slotSnap, other, comparePath, other != nil)
					}
				case redact:
					diff, err = c.store.ShowCompareRollbackRedactedAtPath(n, comparePath)
				default:
					diff, err = c.store.ShowCompareRollbackAtPath(n, comparePath)
				}
				if err != nil {
					return err
				}
				fmt.Print(diff)
				return nil
			}
			return fmt.Errorf("usage: show | compare [impact | rollback <N>]")
		case format != displayPipeNone:
			// handled below with displayPath
		default:
			fmt.Printf("syntax error: unknown pipe command '%s'\n", pipeRest[0])
			return nil
		}
	}

	// Build path from editPath + args before the pipe (used by all formats).
	// Fold 3 PATH-TOCTOU: when the gate ran, render its priced path
	// (cursor folded at gate time), not a second GetEditPath read.
	var displayPath []string
	if c.snapshotsCaptured15995() && c.renderPath15995 != nil {
		displayPath = append(displayPath, c.renderPath15995...)
	} else {
		editPath := c.store.GetEditPath()
		displayPath = append(displayPath, editPath...)
		for _, a := range args {
			if a == "|" {
				break
			}
			displayPath = append(displayPath, a)
		}
	}

	candSnap := c.renderSnapshot15995("candidate")
	captured := c.snapshotsCaptured15995()
	formatName := ""
	switch format {
	case displayPipeJSON:
		formatName = "json"
	case displayPipeSet:
		formatName = "set"
	case displayPipeXML:
		formatName = "xml"
	}
	var output string
	switch format {
	case displayPipeJSON, displayPipeSet, displayPipeXML:
		switch {
		case captured && redact:
			output = configstore.RenderShowRedacted(candSnap, displayPath, formatName)
		case captured:
			output = configstore.RenderShowCleartext(candSnap, displayPath, formatName)
		case redact && format == displayPipeJSON:
			output = c.store.ShowCandidateJSONRedacted(displayPath)
		case redact && format == displayPipeSet:
			output = c.store.ShowCandidateSetRedacted(displayPath)
		case redact:
			output = c.store.ShowCandidateXMLRedacted(displayPath)
		case len(displayPath) > 0 && format == displayPipeJSON:
			output = c.store.ShowCandidatePathJSON(displayPath)
		case len(displayPath) > 0 && format == displayPipeSet:
			output = c.store.ShowCandidatePathSet(displayPath)
		case len(displayPath) > 0:
			output = c.store.ShowCandidatePathXML(displayPath)
		case format == displayPipeJSON:
			output = c.store.ShowCandidateJSON()
		case format == displayPipeSet:
			output = c.store.ShowCandidateSet()
		default:
			output = c.store.ShowCandidateXML()
		}
	case displayPipeInheritance:
		var inhErr error
		switch {
		case captured && redact:
			output, inhErr = configstore.RenderShowInheritanceRedacted(candSnap, displayPath, c.store.NodeID())
		case captured:
			output, inhErr = configstore.RenderShowInheritanceCleartext(candSnap, displayPath, c.store.NodeID())
		case redact:
			output, inhErr = c.store.ShowCandidateInheritanceRedacted(displayPath)
		case len(displayPath) > 0:
			output, inhErr = c.store.ShowCandidatePathInheritance(displayPath)
		default:
			output, inhErr = c.store.ShowCandidateInheritance()
		}
		if inhErr != nil {
			fmt.Printf("%% display inheritance failed: %v\n", inhErr)
			return nil
		}
	default:
		// Show scoped to path (editPath + args), or the whole candidate.
		switch {
		case captured && redact:
			output = configstore.RenderShowRedacted(candSnap, displayPath, "text")
		case captured:
			output = configstore.RenderShowCleartext(candSnap, displayPath, "text")
		case redact:
			output = c.store.ShowCandidateRedacted(displayPath)
		case len(displayPath) > 0:
			output = c.store.ShowCandidatePath(displayPath)
		default:
			output = c.store.ShowCandidate()
		}
	}
	if len(displayPath) > 0 && output == "" {
		fmt.Printf("configuration path not found: %s\n", strings.Join(displayPath, " "))
	} else {
		fmt.Print(output)
	}
	return nil
}
