package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

// restConfigReadSnapshotsKey carries the deep-copy trees the REST
// config-read gate priced, from authorizeRESTRead to the handler, so
// the handler renders the exact generation that was authorized
// (#15995 fold). Absent on ungated (superuser) calls.
type restConfigReadSnapshotsKey struct{}

type restConfigReadSnapshots struct {
	Primary   *config.ConfigTree
	Other     *config.ConfigTree
	ActiveCfg *config.Config
	NodeID    int
	// Present: gate captured a snapshot; nil Primary = priced absence.
	Present bool
	// Renders records that the gated route's handler renders FROM
	// these snapshots (compare arms). Distinct from Present so a
	// captured-but-not-rendered snapshot cannot be mistaken for
	// the render source.
	Renders bool
	// SlotErr is the rollback slot error carried inside the gate's
	// RollbackCapture (#17215); the compare and show-rollback
	// handlers surface it before rendering.
	SlotErr error
	// NoCandidate records a resolved rollback compare with no
	// candidate arm (#17215): the handler answers the store's
	// "not in configuration mode" error instead of 200 "".
	NoCandidate bool
}

type restConfigReadSlotError struct {
	err error
}

func (e restConfigReadSlotError) Error() string { return e.err.Error() }

func restConfigReadSnapshotsFrom(r *http.Request) (restConfigReadSnapshots, bool) {
	s, ok := r.Context().Value(restConfigReadSnapshotsKey{}).(restConfigReadSnapshots)
	return s, ok
}

func withRESTConfigReadSnapshots(r *http.Request, s restConfigReadSnapshots) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), restConfigReadSnapshotsKey{}, s))
}

// #14707 (REST twin): the config-show routes rendered the whole
// secret-redacted tree with only the coarse permission bits and the
// bare "show configuration" operational command (restRouteCommand).
// deny-configuration "^security" and path/format-scoped deny-commands
// never fired, exactly as on gRPC. The decision is shared with gRPC in
// pkg/config (AuthorizeConfigShow*); this file decodes each route's
// selectors into that call. It runs inside authorizeRESTRead, after the
// coarse bits and the operational gate, so every config read — including
// SSE re-authorization — reaches it.

// authorizeRESTConfigRead adjudicates the config-render routes against
// the class's *-configuration and path/format-scoped *-commands rules,
// returning the priced snapshots for the handler to render.
func (s *Server) authorizeRESTConfigRead(r *http.Request, cfg *config.Config, p authz.Principal) (restConfigReadSnapshots, error) {
	class := p.Class
	if class == "" || p.Superuser {
		return restConfigReadSnapshots{}, nil
	}
	format := r.URL.Query().Get("format")
	// Fold 3: canonicalize the safe method exactly as readPermissionFor
	// does (#9134): HEAD reaches the GET handler through the mux, so
	// HEAD must price as GET or it skips *-configuration concealment.
	method := r.Method
	if method != http.MethodGet && isSafeHTTPMethod(method) {
		method = http.MethodGet
	}
	route := method + " " + r.URL.Path
	switch route {
	case "GET /api/v1/config/show":
		// #15657 V48-02: ?path= selects the subtree (the gRPC
		// ShowConfigRequest.Path twin); absent = whole-tree render.
		if path := strings.Fields(r.URL.Query().Get("path")); len(path) > 0 {
			// #15995: price every rendered descendant of the target tree.
			// format=inheritance renders the expanded tree: price it.
			target := "candidate"
			if t := strings.TrimSpace(r.URL.Query().Get("target")); t == "" || strings.EqualFold(t, "active") {
				target = "active"
			}
			var trees []*config.ConfigTree
			nodeID := -1
			priceCfg := cfg
			if s.store != nil {
				scfg, tree, nid, _ := s.store.ShowConfigSnapshot(target)
				if scfg != nil {
					priceCfg = scfg
				}
				nodeID = nid
				// #19053: preserve captured absence as [nil] so requireRenderedTreeSlice17158
				// distinguishes an absent snapshot from an uncaptured read (s.store == nil
				// keeps trees empty and fails closed per #17158).
				trees = []*config.ConfigTree{tree}
			}
			snaps := restConfigReadSnapshots{NodeID: nodeID, Present: true}
			if len(trees) > 0 {
				snaps.Primary = trees[0]
			}
			if restShowFormat(format) == "inheritance" {
				return snaps, config.AuthorizeExpandedConfigShowPathRendered(priceCfg, class, path,
					config.ConfigShowDisplaySuffix(restShowFormat(format)), nodeID, trees)
			}
			return snaps, config.AuthorizeConfigShowPathRendered(priceCfg, class, path,
				config.ConfigShowDisplaySuffix(restShowFormat(format)), trees)
		}
		// Fold 5: whole-tree show is refused for restricted classes
		// (AuthorizeConfigShowWhole), but an UNRESTRICTED class's
		// request must still render the generation priced here —
		// attach the atomic active snapshot so a commit between
		// gate and handler cannot swap the rendered generation.
		{
			target := "candidate"
			if t := strings.TrimSpace(r.URL.Query().Get("target")); t == "" || strings.EqualFold(t, "active") {
				target = "active"
			}
			snaps := restConfigReadSnapshots{Present: true, NodeID: -1}
			priceCfg := cfg
			if s.store != nil {
				// Fold 6: authorize with the snapshot's OWN cfg —
				// a commit between authorizeInputs and this capture
				// must not pair new tree with stale (earlier) rules.
				scfg, tree, nid, _ := s.store.ShowConfigSnapshot(target)
				if scfg != nil {
					priceCfg = scfg
				}
				snaps.NodeID = nid
				snaps.Primary = tree
			}
			return snaps, config.AuthorizeConfigShowWholeAtTree(priceCfg, class,
				config.ConfigShowDisplaySuffix(restShowFormat(format)), []*config.ConfigTree{snaps.Primary})
		}
	case "GET /api/v1/config":
		// Typed compiled-config render; whole tree, no display format.
		// The handler renders ActiveConfig regardless of ?target=, so
		// always price the ACTIVE tree (#15994 fold 4).
		snaps, priceCfg := s.activeWholeSnap15994(cfg)
		return snaps, config.AuthorizeConfigShowWholeAtTree(priceCfg, class, "", []*config.ConfigTree{snaps.Primary})
	case "GET /api/v1/config/export":
		if format == "" {
			format = "set" // configExportHandler's default
		}
		snaps, priceCfg := s.activeWholeSnap15994(cfg)
		return snaps, config.AuthorizeConfigShowWholeAtTree(priceCfg, class,
			config.ConfigShowDisplaySuffix(restShowFormat(format)), []*config.ConfigTree{snaps.Primary})
	case "GET /api/v1/config/search":
		// Line search over the whole active render (active only,
		// regardless of ?target= — see /config above).
		snaps, priceCfg := s.activeWholeSnap15994(cfg)
		return snaps, config.AuthorizeConfigShowWholeAtTree(priceCfg, class, "", []*config.ConfigTree{snaps.Primary})
	case "GET /api/v1/config/compare", "GET /api/v1/config/diff":
		// REST compare: ?rollback?N selects the rollback baseline
		// (configCompareHandler): rollback>0 diffs slot vs candidate,
		// rollback=0 (absent) diffs candidate vs active. Price the
		// REQUESTED arms — never a different baseline — and attach
		// the priced arms for the handler to render (#15994 fold2-1).
		rollbackN, okRollback := queryIntStrict(r, "rollback", 0)
		if !okRollback || s == nil || s.store == nil {
			return restConfigReadSnapshots{}, config.AuthorizeConfigShowCompare(cfg, class)
		}
		snaps := restConfigReadSnapshots{Present: true, NodeID: -1}
		priceCfg := cfg
		if rollbackN > 0 {
			cap := s.store.CaptureRollback(rollbackN, false)
			if cap.Cfg != nil {
				priceCfg = cap.Cfg
			}
			snaps.NodeID = cap.NodeID
			snaps.Primary, snaps.Other = cap.Slot, cap.Other
			snaps.Renders = snaps.Other != nil
			snaps.SlotErr = cap.Err
			// Candidate-baseline compare requires a candidate exactly as
			// the ungated store helper does (#17215): a resolved slot
			// with no candidate arms the handler's mode error.
			if cap.Err == nil && snaps.Other == nil {
				snaps.NoCandidate = true
			}
			if cap.Err != nil {
				// The compare handler ignores ?path=; keep the missing-slot
				// pre-check aligned with its full-arm render.
				if err := config.AuthorizeConfigShowCompareCommand(priceCfg, class, nil); err != nil {
					return snaps, err
				}
				return snaps, restConfigReadSlotError{err: cap.Err}
			}
			return snaps, config.AuthorizeConfigShowCompareAtTree(priceCfg, class, cap.Slot, cap.Other)
		}
		scfg, active, candidate, nid, _ := s.store.CompareSnapshotWithNode()
		if scfg != nil {
			priceCfg = scfg
		}
		snaps.NodeID = nid
		snaps.Primary, snaps.Other = active, candidate
		snaps.Renders = candidate != nil
		return snaps, config.AuthorizeConfigShowCompareAtTree(priceCfg, class, active, candidate)
	case "GET /api/v1/config/show-rollback":
		// #15942 H2-04: ?path= scopes the render (the handler honours
		// it), so the gate prices that subtree, not the whole tree.
		// #15995: price the slot's rendered descendants too.
		// queryIntStrict mirrors the handler: absent n defaults to
		// slot 1; an unparseable n yields slot 0 here and the handler
		// 400s before rendering, so that stand-in is never disclosed.
		// format=inheritance prices the expanded slot tree.
		n, _ := queryIntStrict(r, "n", 1)
		var trees []*config.ConfigTree
		nodeID := -1
		priceCfg := cfg
		var slotErr error
		if s.store != nil {
			cap := s.store.CaptureRollbackSlot(n)
			slotErr = cap.Err
			if cap.Cfg != nil {
				priceCfg = cap.Cfg
			}
			nodeID = cap.NodeID
			trees = []*config.ConfigTree{cap.Slot}
		}
		snaps := restConfigReadSnapshots{NodeID: nodeID, Present: true, SlotErr: slotErr}
		if len(trees) > 0 {
			snaps.Primary = trees[0]
		}
		if slotErr != nil {
			if err := config.AuthorizeConfigShowRollbackCommand(priceCfg, class,
				strings.Fields(r.URL.Query().Get("path")),
				config.ConfigShowDisplaySuffix(restShowFormat(format))); err != nil {
				return snaps, err
			}
			return snaps, restConfigReadSlotError{err: slotErr}
		}
		if restShowFormat(format) == "inheritance" {
			return snaps, config.AuthorizeExpandedConfigShowRollbackAtPathRendered(priceCfg, class,
				strings.Fields(r.URL.Query().Get("path")),
				config.ConfigShowDisplaySuffix(restShowFormat(format)), nodeID, trees)
		}
		return snaps, config.AuthorizeConfigShowRollbackAtPathRendered(priceCfg, class,
			strings.Fields(r.URL.Query().Get("path")),
			config.ConfigShowDisplaySuffix(restShowFormat(format)), trees)
	}
	return restConfigReadSnapshots{}, nil
}

// authorizeRESTConfigDiffPost adjudicates POST /api/v1/config/diff against the
// class's *-configuration and show-compare *-commands rules (#14707, #19589),
// mirroring GET /api/v1/config/diff and attaching the priced snapshots so the
// handler renders the exact authorized generation.
func (s *Server) authorizeRESTConfigDiffPost(r *http.Request, cfg *config.Config, p authz.Principal) (restConfigReadSnapshots, error) {
	class := p.Class
	if class == "" || p.Superuser {
		return restConfigReadSnapshots{}, nil
	}
	var req ConfigDiffRequest
	if err := decodeRESTConfigBody(r, &req); err != nil {
		// Malformed or missing body: fail closed across BOTH *-configuration
		// and *-commands rules before letting the handler return 400 (#10306).
		return restConfigReadSnapshots{}, config.AuthorizeConfigShowCompare(cfg, class)
	}
	if req.Rollback < 0 || s == nil || s.store == nil {
		return restConfigReadSnapshots{}, config.AuthorizeConfigShowCompare(cfg, class)
	}
	if req.Candidate != "" {
		snaps, priceCfg := s.activeWholeSnap15994(cfg)
		if len(req.Candidate) > configstore.MaxConfigSize {
			if err := config.AuthorizeConfigShowWholeAtTree(priceCfg, class, "", []*config.ConfigTree{snaps.Primary}); err != nil {
				return snaps, err
			}
			return restConfigReadSnapshots{}, nil
		}
		parsed, errs := config.NewParser(req.Candidate).Parse()
		if len(errs) > 0 {
			if err := config.AuthorizeConfigShowWholeAtTree(priceCfg, class, "", []*config.ConfigTree{snaps.Primary}); err != nil {
				return snaps, err
			}
			return restConfigReadSnapshots{}, nil
		}
		snaps.Other = parsed
		snaps.Renders = true
		return snaps, config.AuthorizeConfigShowCompareAtTree(priceCfg, class, snaps.Primary, parsed)
	}
	snaps := restConfigReadSnapshots{Present: true, NodeID: -1}
	priceCfg := cfg
	if req.Rollback > 0 {
		cap := s.store.CaptureRollback(req.Rollback, false)
		if cap.Cfg != nil {
			priceCfg = cap.Cfg
		}
		snaps.NodeID = cap.NodeID
		snaps.Primary, snaps.Other = cap.Slot, cap.Other
		snaps.Renders = snaps.Other != nil
		snaps.SlotErr = cap.Err
		if cap.Err == nil && snaps.Other == nil {
			snaps.NoCandidate = true
		}
		if cap.Err != nil {
			if err := config.AuthorizeConfigShowCompareCommand(priceCfg, class, nil); err != nil {
				return snaps, err
			}
			return snaps, restConfigReadSlotError{err: cap.Err}
		}
		return snaps, config.AuthorizeConfigShowCompareAtTree(priceCfg, class, cap.Slot, cap.Other)
	}
	scfg, active, candidate, nid, _ := s.store.CompareSnapshotWithNode()
	if scfg != nil {
		priceCfg = scfg
	}
	snaps.NodeID = nid
	snaps.Primary, snaps.Other = active, candidate
	snaps.Renders = candidate != nil
	return snaps, config.AuthorizeConfigShowCompareAtTree(priceCfg, class, active, candidate)
}

// activeWholeSnap15994 captures the ACTIVE tree + its own cfg for
// the active-only whole-render routes (#15994 fold 4): handlers for
// /config, /config/export and /config/search always render active,
// so a ?target=candidate selector must never price the candidate.
func (s *Server) activeWholeSnap15994(cfg *config.Config) (restConfigReadSnapshots, *config.Config) {
	snaps := restConfigReadSnapshots{Present: true, NodeID: -1}
	priceCfg := cfg
	if s != nil && s.store != nil {
		scfg, tree, nid, _ := s.store.ShowConfigSnapshot("active")
		if scfg != nil {
			priceCfg = scfg
		}
		snaps.NodeID = nid
		snaps.Primary = tree
		snaps.ActiveCfg = scfg
	}
	return snaps, priceCfg
}

// _ = config (import guard for tooling).
var _ = config.ConfigShowDisplaySuffix

// restShowFormat maps a REST ?format= spelling to the shared gate's
// display spelling. REST uses "text" for the hierarchical form; the
// handler's own validation rejects unknown spellings, and an unknown
// spelling here yields "" (no suffix) rather than an invented form.
// #15657 V48-02: "inheritance" maps through so a deny-commands rule on
// `display inheritance` fires instead of being bypassed.
func restShowFormat(format string) string {
	switch format {
	case "set", "json", "xml", "inheritance":
		return format
	}
	return ""
}
