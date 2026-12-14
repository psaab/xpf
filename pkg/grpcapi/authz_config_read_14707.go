package grpcapi

import (
	"context"
	"fmt"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// configReadSnapshotsKey carries the deep-copy trees the config-read
// gate priced, from authorizeRPCContext to the Show* handler, so the
// handler renders the exact generation that was authorized (#15995
// fold). Absent on ungated (superuser) calls, where the handler keeps
// the store renderers.
type configReadSnapshotsKey struct{}

// configReadSnapshots is the snapshot set for one config-read RPC.
// Primary is the ShowConfig target / rollback slot tree; Other is the
// second compare arm. Present records that the gate DID capture a
// snapshot (fold 3): a captured snapshot whose Primary is nil means
// the target/slot was ABSENT at pricing — the handler must render
// that absence (empty / slot error), never re-resolve the live store,
// where a later candidate/slot could carry unpriced content. Absent
// Present (ungated/superuser) keeps the store renderers.
type configReadSnapshots struct {
	Primary *config.ConfigTree
	Other   *config.ConfigTree
	// ActiveCfg is the compiled active config captured atomically with
	// Primary by ShowConfigSnapshot("active") for compiled-config system
	// views (ShowText login / root-authentication / internet-options and
	// GetSystemInfo users), so handlers render the priced generation
	// rather than re-reading live ActiveConfig (#19274).
	ActiveCfg *config.Config
	NodeID    int
	Present   bool
	// SlotErr is the rollback slot error carried inside the gate's
	// RollbackCapture (#17215); ShowRollback surfaces it before
	// rendering a nil Primary, with no second live-store read.
	SlotErr error
}

type grpcConfigReadSlotError struct {
	err error
}

func (e grpcConfigReadSlotError) Error() string { return e.err.Error() }

func configReadSnapshotsFrom(ctx context.Context) (configReadSnapshots, bool) {
	s, ok := ctx.Value(configReadSnapshotsKey{}).(configReadSnapshots)
	return s, ok
}

// #14707: ShowConfig, ShowCompare and ShowRollback bypassed the
// *-configuration subtree restrictions and path/format-scoped
// deny-commands rules.
//
// The handlers discard ctx and render the full secret-redacted tree.
// authorizeRPCCommand flattened them to the bare "show configuration"
// (authz_command_table.go), so deny-commands "^show configuration
// security" and "display set" never fired; authorizeRPCConfigMutation
// adjudicates only Set/Delete/Load/Rollback and returned nil. A class
// with deny-configuration "^security" — which denies `set security …`
// on every surface — still received the security subtree via
// ShowConfig{Path:["security"]}, the whole tree, ShowCompare and
// ShowRollback. Redaction (#4051) masks secret values only; topology,
// zones, policies, address books and class names were disclosed. That
// contradicts the codebase's own invariant: #14144 conceals completion
// candidates for "exactly the subtree those gates conceal from
// ShowConfig/Set".
//
// The decision lives in pkg/config (AuthorizeConfigShow*) so REST
// reaches the same verdict; this file only decodes the request into
// (path, format) and calls it. It runs in authorizeRPCContext after
// the coarse permission bits and the candidate price, beside the
// mutation gate, and only for a non-superuser with a class — the same
// posture as the sibling gates. Fail closed throughout: an undecodable
// request for a restricted class denies rather than rendering blind.

// authorizeRPCConfigRead adjudicates the five config-read RPC surfaces
// (ShowConfig, ShowCompare, ShowRollback, plus config-reading arms of
// GetSystemInfo and ShowText) against the class's configuration and
// operational regexes, returning the priced tree/config snapshots for
// the handler to render. Direct unit tests call this wrapper; production
// unary dispatch enters authorizeRPCConfigReadWithContext so cross-
// generation policy changes re-resolve the caller's principal (#19274).
func (s *Server) authorizeRPCConfigRead(cfg *config.Config, class, fullMethod string, req any) (configReadSnapshots, error) {
	return s.authorizeRPCConfigReadWithContext(context.Background(), cfg, class, config.PermView, fullMethod, req)
}

func (s *Server) authorizeRPCConfigReadWithContext(ctx context.Context, cfg *config.Config, class string, required config.LoginClassPermission, fullMethod string, req any) (configReadSnapshots, error) {
	if class == "" {
		return configReadSnapshots{}, nil
	}
	service, method, ok := splitFullMethod(fullMethod)
	if !ok || service != serviceName {
		return configReadSnapshots{}, nil
	}
	switch method {
	case "ShowConfig":
		r, okReq := req.(*pb.ShowConfigRequest)
		if !okReq || r == nil {
			// Cannot tell which subtree/format would render; for a
			// restricted class that is a denial, mirroring
			// configTargetReadPermission's unreadable-request arm.
			if restricted, err := configReadRestricted(cfg, class); err != nil {
				return configReadSnapshots{}, err
			} else if restricted {
				return configReadSnapshots{}, fmt.Errorf("permission denied: login class %q restricts configuration or command paths and this ShowConfig request cannot be adjudicated (#14707)", class)
			}
			return configReadSnapshots{}, nil
		}
		suffix := config.ConfigShowDisplaySuffix(showFormatName(r.GetFormat()))
		if len(r.GetPath()) == 0 {
			// Fold 5: attach the priced generation for the handler
			// (restricted classes are refused by ShowWhole below;
			// admitted ones render this snapshot, not live).
			snaps := configReadSnapshots{Present: true, NodeID: -1}
			priceCfg := cfg
			if s.store != nil {
				target := "candidate"
				if r.GetTarget() == pb.ConfigTarget_ACTIVE {
					target = "active"
				}
				// Fold 6: authorize with the snapshot's OWN cfg.
				scfg, tree, nid, _ := s.store.ShowConfigSnapshot(target)
				if scfg != nil {
					priceCfg = scfg
				}
				snaps.NodeID = nid
				snaps.Primary = tree
			}
			return snaps, config.AuthorizeConfigShowWholeAtTree(priceCfg, class, suffix, []*config.ConfigTree{snaps.Primary})
		}
		// #15995: price every rendered descendant, not just the
		// requested path — the handler renders the whole subtree.
		// For display inheritance the rendered subtree is the
		// apply-groups-expanded tree, so price that expansion.
		// Fold 3: capture policy+tree atomically (ShowConfigSnapshot)
		// and price with THAT cfg, so a commit between the authz
		// cfg read and the tree read cannot pair old rules with new
		// data. Present marks the capture even when the tree is
		// absent (nil): the handler renders the absence.
		target := "candidate"
		if r.GetTarget() == pb.ConfigTarget_ACTIVE {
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
			// #19053: a captured absent snapshot (tree == nil) must arrive as a
			// non-empty slice holding nil — matching the whole-tree arm and the
			// requireRenderedTreeSlice17158 contract ("Nil entries inside a
			// non-empty slice still mean 'that arm renders nothing'"). When
			// s.store == nil, trees stays empty so uncaptured reads still fail
			// closed (#17158).
			trees = []*config.ConfigTree{tree}
		}
		snaps := configReadSnapshots{NodeID: nodeID, Present: true}
		if len(trees) > 0 {
			snaps.Primary = trees[0]
		}
		if r.GetFormat() == pb.ConfigFormat_INHERITANCE {
			return snaps, config.AuthorizeExpandedConfigShowPathRendered(priceCfg, class, r.GetPath(), suffix, nodeID, trees)
		}
		return snaps, config.AuthorizeConfigShowPathRendered(priceCfg, class, r.GetPath(), suffix, trees)
	case "ShowCompare":
		r, okReq := req.(*pb.ShowCompareRequest)
		if !okReq || r == nil {
			return configReadSnapshots{}, config.AuthorizeConfigShowCompare(cfg, class)
		}
		// #15995: a scoped compare discloses descendants on BOTH arms.
		// Fold 3: atomic policy+arms capture; Present distinguishes a
		// captured absent candidate (Other nil) from no capture.
		var trees []*config.ConfigTree
		snaps := configReadSnapshots{Present: true, NodeID: -1}
		priceCfg := cfg
		if len(r.GetPath()) == 0 && s.store != nil {
			// Unscoped: substitute contained+expanded pricing over
			// both actual arms; op verdict carried by the helper.
			if r.GetActiveBaseline() || r.GetRollbackN() > 0 {
				cap := s.store.CaptureRollback(int(r.GetRollbackN()), r.GetActiveBaseline())
				if cap.Cfg != nil {
					priceCfg = cap.Cfg
				}
				snaps.NodeID = cap.NodeID
				snaps.Primary, snaps.Other = cap.Slot, cap.Other
				snaps.SlotErr = cap.Err
				if cap.Err != nil {
					if err := config.AuthorizeConfigShowCompareCommand(priceCfg, class, nil); err != nil {
						return snaps, err
					}
					return snaps, grpcConfigReadSlotError{err: cap.Err}
				}
				return snaps, config.AuthorizeConfigShowCompareAtTree(priceCfg, class, cap.Slot, cap.Other)
			}
			scfg, active, candidate, nid, _ := s.store.CompareSnapshotWithNode()
			if scfg != nil {
				priceCfg = scfg
			}
			snaps.NodeID = nid
			snaps.Primary, snaps.Other = active, candidate
			return snaps, config.AuthorizeConfigShowCompareAtTree(priceCfg, class, active, candidate)
		}
		if s.store != nil {
			if r.GetActiveBaseline() || r.GetRollbackN() > 0 {
				cap := s.store.CaptureRollback(int(r.GetRollbackN()), r.GetActiveBaseline())
				if cap.Cfg != nil {
					priceCfg = cap.Cfg
				}
				snaps.NodeID = cap.NodeID
				trees = []*config.ConfigTree{cap.Slot, cap.Other}
				snaps.Primary, snaps.Other = cap.Slot, cap.Other
				snaps.SlotErr = cap.Err
				if cap.Err != nil {
					if err := config.AuthorizeConfigShowCompareCommand(priceCfg, class, r.GetPath()); err != nil {
						return snaps, err
					}
					return snaps, grpcConfigReadSlotError{err: cap.Err}
				}
			} else {
				scfg, active, candidate, nid, _ := s.store.CompareSnapshotWithNode()
				if scfg != nil {
					priceCfg = scfg
				}
				snaps.NodeID = nid
				trees = []*config.ConfigTree{active, candidate}
				snaps.Primary, snaps.Other = active, candidate
			}
		}
		if r.GetImpact() && len(r.GetPath()) > 0 {
			return snaps, config.AuthorizeExpandedConfigShowPathRendered(priceCfg, class, r.GetPath(), "", snaps.NodeID, trees)
		}
		return snaps, config.AuthorizeConfigShowCompareAtPathRendered(priceCfg, class, r.GetPath(), trees)
	case "ShowRollback":
		r, okReq := req.(*pb.ShowRollbackRequest)
		if !okReq || r == nil {
			if restricted, err := configReadRestricted(cfg, class); err != nil {
				return configReadSnapshots{}, err
			} else if restricted {
				return configReadSnapshots{}, fmt.Errorf("permission denied: login class %q restricts configuration or command paths and this ShowRollback request cannot be adjudicated (#14707)", class)
			}
			return configReadSnapshots{}, nil
		}
		// #15995: price the rollback slot's rendered descendants.
		// Display inheritance prices the expanded slot tree.
		// Fold 3: atomic capture; an unresolved slot prices as
		// absent (Primary nil, Present) and the handler surfaces
		// the captured SlotErr (#17215) without rendering it.
		var trees []*config.ConfigTree
		nodeID := -1
		priceCfg := cfg
		var slotErr error
		if s.store != nil {
			cap := s.store.CaptureRollbackSlot(int(r.GetN()))
			slotErr = cap.Err
			if cap.Cfg != nil {
				priceCfg = cap.Cfg
			}
			nodeID = cap.NodeID
			trees = []*config.ConfigTree{cap.Slot}
		}
		snaps := configReadSnapshots{NodeID: nodeID, Present: true, SlotErr: slotErr}
		if len(trees) > 0 {
			snaps.Primary = trees[0]
		}
		if slotErr != nil {
			if err := config.AuthorizeConfigShowRollbackCommand(priceCfg, class, r.GetPath(),
				config.ConfigShowDisplaySuffix(showFormatName(r.GetFormat()))); err != nil {
				return snaps, err
			}
			return snaps, grpcConfigReadSlotError{err: slotErr}
		}
		if r.GetFormat() == pb.ConfigFormat_INHERITANCE {
			return snaps, config.AuthorizeExpandedConfigShowRollbackAtPathRendered(priceCfg, class, r.GetPath(),
				config.ConfigShowDisplaySuffix(showFormatName(r.GetFormat())), nodeID, trees)
		}
		return snaps, config.AuthorizeConfigShowRollbackAtPathRendered(priceCfg, class, r.GetPath(),
			config.ConfigShowDisplaySuffix(showFormatName(r.GetFormat())), trees)
	case "GetSystemInfo":
		// #19274: parity with on-box CLI checkShowSystemConfigRead (#14987).
		// rescue-configuration renders the full saved active config text, and
		// users renders the system login user table from ActiveConfig.
		r, okReq := req.(*pb.GetSystemInfoRequest)
		if !okReq || r == nil {
			if restricted, err := configReadRestricted(cfg, class); err != nil {
				return configReadSnapshots{}, err
			} else if restricted {
				return configReadSnapshots{}, fmt.Errorf("permission denied: login class %q restricts configuration or command paths and this GetSystemInfo request cannot be adjudicated (#14707)", class)
			}
			return configReadSnapshots{}, nil
		}
		switch r.GetType() {
		case "rescue-configuration":
			// Rescue text is read in the handler (LoadRescueConfigRedacted)
			// rather than inside the authz interceptor so malformed/unreadable
			// rescue files keep codes.Internal and authz avoids disk I/O;
			// AuthorizeConfigShowRescue is content-independent (refuses any
			// *-configuration-restricted class outright).
			priceCfg := cfg
			var scfg *config.Config
			if s.store != nil {
				scfg = s.store.ActiveConfig()
				if scfg != nil {
					priceCfg = scfg
				}
			}
			effClass, superuser, err := resolveConfigReadClass(ctx, cfg, scfg, class, required)
			if err != nil {
				return configReadSnapshots{}, err
			}
			if superuser {
				return configReadSnapshots{}, nil
			}
			return configReadSnapshots{}, config.AuthorizeConfigShowRescue(priceCfg, effClass)
		case "users":
			return s.authorizeSystemConfigPathRead(ctx, cfg, class, required, []string{"system", "login"}, "show system users")
		}
	case "ShowText":
		// #19274: parity with on-box CLI checkShowSystemConfigRead (#14987).
		// login, internet-options, and root-authentication render explicit
		// system configuration subtrees from ActiveConfig.
		r, okReq := req.(*pb.ShowTextRequest)
		if !okReq || r == nil {
			if restricted, err := configReadRestricted(cfg, class); err != nil {
				return configReadSnapshots{}, err
			} else if restricted {
				return configReadSnapshots{}, fmt.Errorf("permission denied: login class %q restricts configuration or command paths and this ShowText request cannot be adjudicated (#14707)", class)
			}
			return configReadSnapshots{}, nil
		}
		switch r.GetTopic() {
		case "login":
			return s.authorizeSystemConfigPathRead(ctx, cfg, class, required, []string{"system", "login"}, "show system login")
		case "internet-options":
			return s.authorizeSystemConfigPathRead(ctx, cfg, class, required, []string{"system", "internet-options"}, "show system internet-options")
		case "root-authentication":
			return s.authorizeSystemConfigPathRead(ctx, cfg, class, required, []string{"system", "root-authentication"}, "show system root-authentication")
		}
	}
	return configReadSnapshots{}, nil
}

// resolveConfigReadClass prevents a cross-generation class/policy split when
// a snapshot read observes a newer active config (snapCfg != prevCfg):
// pairing prevClass from prevCfg with snapCfg would fail open if prevClass
// was deleted/renamed or the caller was re-classed in snapCfg (#19274).
func resolveConfigReadClass(ctx context.Context, prevCfg, snapCfg *config.Config, prevClass string, required config.LoginClassPermission) (string, bool, error) {
	if snapCfg == nil || snapCfg == prevCfg {
		return prevClass, false, nil
	}
	if ctx != nil {
		if cp, ok := ctx.Value(connPeerKey{}).(*connPeer); ok && cp != nil {
			p := principalForPeer(snapCfg, cp.id)
			if err := authz.Authorize(snapCfg, p, required); err != nil {
				return "", false, err
			}
			if p.Superuser {
				return "", true, nil
			}
			return p.Class, false, nil
		}
	}
	// Direct call without connection peer identity (unit tests): fail closed
	// if prevClass no longer resolves or no longer holds required in snapCfg.
	if _, ok := config.ResolveClassPermissions(snapCfg, prevClass); !ok || !config.ClassHasPermission(snapCfg, prevClass, required) {
		return "", false, fmt.Errorf("permission denied: login class %q is not authorized in the active configuration generation (#19274)", prevClass)
	}
	return prevClass, false, nil
}

// authorizeSystemConfigPathRead prices a compiled-config system view
// (ShowText login / internet-options / root-authentication, GetSystemInfo
// users) against the class's *-configuration and *-commands rules, including
// apply-groups-expanded descendants, and pins ActiveCfg so the handler
// renders the exact generation priced (#19274).
//
// Performance & invariants:
//   - Fast path: when the resolved class carries NO *-configuration regexes,
//     avoid taking a full-AST deep clone under s.mu.RLock(); price
//     *-commands against the live ActiveConfig snapshot and pin it directly.
//   - Slow path (*-configuration restricted): atomically capture
//     (scfg, tree, nodeID) via ShowConfigSnapshot("active") and re-resolve
//     the caller's class against scfg. If scfg != nil && tree == nil (active
//     compiled config without a priceable AST tree), leave trees empty so
//     #17158 fails closed and clear ActiveCfg so an unpriced compiled config
//     can never reach the handler.
func (s *Server) authorizeSystemConfigPathRead(ctx context.Context, cfg *config.Config, class string, required config.LoginClassPermission, path []string, command string) (configReadSnapshots, error) {
	if s.store != nil {
		scfg := s.store.ActiveConfig()
		priceCfg := cfg
		if scfg != nil {
			priceCfg = scfg
		}
		effClass, superuser, err := resolveConfigReadClass(ctx, cfg, scfg, class, required)
		if err != nil {
			return configReadSnapshots{}, err
		}
		if superuser {
			return configReadSnapshots{}, nil
		}
		_, cfgRestricted, err := config.ConfigurationLoginRegexesFor(priceCfg, effClass)
		if err != nil {
			return configReadSnapshots{}, fmt.Errorf("permission denied: login class %q has an invalid configuration regex: %w", effClass, err)
		}
		if !cfgRestricted {
			if err := config.AuthorizeConfigShowSystemPath(priceCfg, effClass, path, command); err != nil {
				return configReadSnapshots{}, err
			}
			return configReadSnapshots{ActiveCfg: scfg, NodeID: -1, Present: true}, nil
		}
		// Slow path: class carries *-configuration regexes; take an atomic
		// policy+tree snapshot and re-resolve class against the captured cfg.
		scfg2, tree, nid, _ := s.store.ShowConfigSnapshot("active")
		priceCfg2 := cfg
		if scfg2 != nil {
			priceCfg2 = scfg2
		}
		effClass2, superuser2, err := resolveConfigReadClass(ctx, cfg, scfg2, class, required)
		if err != nil {
			return configReadSnapshots{}, err
		}
		if superuser2 {
			return configReadSnapshots{}, nil
		}
		var trees []*config.ConfigTree
		snapCfg := scfg2
		if tree == nil && scfg2 != nil {
			// Active compiled config exists without an AST tree to price
			// descendants: leave trees empty so #17158 fails closed and
			// never hand an unpriced compiled config to the handler.
			snapCfg = nil
		} else {
			// #19053: preserve genuine absence (tree == nil && scfg2 == nil)
			// as [nil] so allowed paths render absent and denied paths refuse.
			trees = []*config.ConfigTree{tree}
		}
		snaps := configReadSnapshots{Primary: tree, ActiveCfg: snapCfg, NodeID: nid, Present: true}
		return snaps, config.AuthorizeExpandedConfigShowSystemPathRendered(priceCfg2, effClass2, path, command, nid, trees)
	}
	// s.store == nil: uncaptured read fails closed for config-restricted
	// classes via requireRenderedTreeSlice17158 (#17158).
	return configReadSnapshots{NodeID: -1, Present: true},
		config.AuthorizeExpandedConfigShowSystemPathRendered(cfg, class, path, command, -1, nil)
}

func configReadRestricted(cfg *config.Config, class string) (bool, error) {
	if _, ok, err := config.ConfigurationLoginRegexesFor(cfg, class); err != nil {
		return false, fmt.Errorf("permission denied: login class %q has an invalid configuration regex: %w", class, err)
	} else if ok {
		return true, nil
	}
	if _, ok, err := config.OperationalLoginRegexesFor(cfg, class); err != nil {
		return false, fmt.Errorf("permission denied: login class %q has an invalid command regex: %w", class, err)
	} else if ok {
		return true, nil
	}
	return false, nil
}

// showFormatName maps the wire format to the CLI display spelling the
// shared gate consumes. HIERARCHICAL (and any unknown value, which the
// handler renders as hierarchical text) carries no suffix.
func showFormatName(f pb.ConfigFormat) string {
	switch f {
	case pb.ConfigFormat_SET:
		return "set"
	case pb.ConfigFormat_JSON:
		return "json"
	case pb.ConfigFormat_XML:
		return "xml"
	case pb.ConfigFormat_INHERITANCE:
		return "inheritance"
	}
	return ""
}
