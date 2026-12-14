package api

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

// PreconditionFailedData is returned inside Response.Data on HTTP 412
// Precondition Failed responses so REST clients can inspect the current ETag
// without parsing prose.
type PreconditionFailedData struct {
	Expected string `json:"expected"`
	Current  string `json:"current"`
}

// ConfigDiffRequest is the JSON request body for POST /api/v1/config/diff.
type ConfigDiffRequest struct {
	// Candidate is optional Junos/xpf configuration text to diff against the
	// active configuration. When empty, the current store candidate is diffed
	// against the active configuration (or rollback slot N when Rollback > 0).
	Candidate string `json:"candidate,omitempty"`
	// Rollback selects rollback slot N as the baseline when Candidate is empty.
	Rollback int `json:"rollback,omitempty"`
}

// ConfigDiffResponse is returned by GET /api/v1/config/diff and
// POST /api/v1/config/diff.
type ConfigDiffResponse struct {
	Diff   string             `json:"diff"`
	Impact *config.ImpactPlan `json:"impact"`
	ETag   string             `json:"etag"`
}

// setConfigETag stamps the RFC 9110 strong ETag header on w.
func setConfigETag(w http.ResponseWriter, etag string) {
	if etag != "" {
		w.Header().Set("ETag", etag)
	}
}

// writePreconditionFailed writes an RFC 9110 412 Precondition Failed response
// carrying the current strong ETag observed atomically under Store.mu.
func writePreconditionFailed(w http.ResponseWriter, pfe *configstore.PreconditionFailedError) {
	if pfe == nil {
		writeError(w, http.StatusPreconditionFailed, "precondition failed")
		return
	}
	setConfigETag(w, pfe.Current)
	writeJSON(w, http.StatusPreconditionFailed, Response{
		Success: false,
		Error:   pfe.Error(),
		Data: PreconditionFailedData{
			Expected: pfe.Expected,
			Current:  pfe.Current,
		},
	})
}

// checkIfNoneMatch implements RFC 9110 If-None-Match on safe config GET
// endpoints across all If-None-Match header lines. Returns true if it wrote
// 304 Not Modified and the caller should return immediately.
func checkIfNoneMatch(w http.ResponseWriter, r *http.Request, currentETag string) bool {
	if r == nil || currentETag == "" {
		return false
	}
	present, matched, _ := configstore.MatchETagHeaderValues(r.Header.Values("If-None-Match"), currentETag, false)
	if present && matched {
		setConfigETag(w, currentETag)
		w.WriteHeader(http.StatusNotModified)
		return true
	}
	return false
}

func (s *Server) activeETag() string {
	if s == nil || s.store == nil {
		return configstore.ConfigTreeETag(nil)
	}
	return s.store.ActiveETag()
}

func (s *Server) candidateETag() string {
	if s == nil || s.store == nil {
		return configstore.ConfigTreeETag(nil)
	}
	return s.store.CandidateETag()
}

func (s *Server) activeETagVariant(variant string) string {
	if s == nil || s.store == nil {
		return configstore.ConfigTreeETagVariant(nil, variant)
	}
	_, tree, _, _ := s.store.ShowConfigSnapshot("active")
	return configstore.ConfigTreeETagVariant(tree, variant)
}

func (s *Server) candidateETagVariant(variant string) string {
	if s == nil || s.store == nil {
		return configstore.ConfigTreeETagVariant(nil, variant)
	}
	_, tree, _, _ := s.store.ShowConfigSnapshot("candidate")
	if tree == nil {
		_, tree, _, _ = s.store.ShowConfigSnapshot("active")
	}
	return configstore.ConfigTreeETagVariant(tree, variant)
}

// configDiffGetHandler handles GET /api/v1/config/diff, returning both the
// redacted config diff and the structured restart-impact plan comparing active
// (or ?rollback=N) against the current candidate.
func (s *Server) configDiffGetHandler(w http.ResponseWriter, r *http.Request) {
	rollbackN, ok := queryIntStrict(r, "rollback", 0)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid rollback parameter: must be a non-negative integer")
		return
	}

	var base, target *config.ConfigTree
	var diffText string
	nodeID := -1

	if snaps, has := restConfigReadSnapshotsFrom(r); has && snaps.Present {
		if snaps.SlotErr != nil {
			writeError(w, http.StatusBadRequest, snaps.SlotErr.Error())
			return
		}
		if rollbackN > 0 && snaps.NoCandidate {
			writeError(w, http.StatusBadRequest, "not in configuration mode")
			return
		}
		base, target = snaps.Primary, snaps.Other
		nodeID = snaps.NodeID
		if snaps.Renders {
			diffText = configstore.RenderCompareRedacted(base, target, nil, true)
		}
	} else {
		if rollbackN > 0 {
			cap := s.store.CaptureRollback(rollbackN, false)
			if cap.Err != nil {
				writeError(w, http.StatusBadRequest, cap.Err.Error())
				return
			}
			if cap.Other == nil {
				writeError(w, http.StatusBadRequest, "not in configuration mode")
				return
			}
			base, target = cap.Slot, cap.Other
			nodeID = cap.NodeID
			diffText = configstore.RenderCompareRedacted(base, target, nil, true)
		} else {
			_, base, target, nodeID, _ = s.store.CompareSnapshotWithNode()
			if target != nil {
				diffText = configstore.RenderCompareRedacted(base, target, nil, true)
			}
		}
	}

	if target == nil {
		target = base
	}
	etag := configstore.ConfigTreeETagDiff(base, target)
	setConfigETag(w, etag)
	if checkIfNoneMatch(w, r, etag) {
		return
	}
	plan := config.PlanConfigImpactForNode(base, target, nodeID)
	writeOK(w, ConfigDiffResponse{
		Diff:   diffText,
		Impact: plan,
		ETag:   etag,
	})
}

// configDiffPostHandler handles POST /api/v1/config/diff. Callers may supply an
// arbitrary candidate config text in the JSON body to preview its restart
// impact against the active config without mutating store state, or pass `{}`
// to plan the current store candidate against active (or rollback slot N).
func (s *Server) configDiffPostHandler(w http.ResponseWriter, r *http.Request) {
	var req ConfigDiffRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.Rollback < 0 {
		writeError(w, http.StatusBadRequest, "invalid rollback parameter: must be a non-negative integer")
		return
	}

	var base, target *config.ConfigTree
	var diffText string
	nodeID := s.store.NodeID()
	snaps, hasSnaps := restConfigReadSnapshotsFrom(r)
	if req.Candidate != "" {
		if len(req.Candidate) > configstore.MaxConfigSize {
			writeError(w, http.StatusRequestEntityTooLarge, "candidate configuration exceeds maximum size")
			return
		}
		if hasSnaps && snaps.Present && snaps.Other != nil {
			base, target = snaps.Primary, snaps.Other
			nodeID = snaps.NodeID
		} else {
			parsed, errs := config.NewParser(req.Candidate).Parse()
			if len(errs) > 0 {
				msgs := make([]string, len(errs))
				for i, e := range errs {
					msgs[i] = e.Error()
				}
				writeError(w, http.StatusBadRequest, fmt.Sprintf("candidate parse error: %s", strings.Join(msgs, "; ")))
				return
			}
			_, base, nodeID, _ = s.store.ShowConfigSnapshot("active")
			target = parsed
		}
		if err := config.SchemaValidate(target); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("candidate schema validation failed: %v", err))
			return
		}
		diffText = config.FormatCompareRedacted(base, target)
	} else if hasSnaps && snaps.Present {
		if snaps.SlotErr != nil {
			writeError(w, http.StatusBadRequest, snaps.SlotErr.Error())
			return
		}
		if req.Rollback > 0 && snaps.NoCandidate {
			writeError(w, http.StatusBadRequest, "not in configuration mode")
			return
		}
		base, target = snaps.Primary, snaps.Other
		nodeID = snaps.NodeID
		if snaps.Renders {
			diffText = configstore.RenderCompareRedacted(base, target, nil, true)
		}
	} else if req.Rollback > 0 {
		cap := s.store.CaptureRollback(req.Rollback, false)
		if cap.Err != nil {
			writeError(w, http.StatusBadRequest, cap.Err.Error())
			return
		}
		if cap.Other == nil {
			writeError(w, http.StatusBadRequest, "not in configuration mode")
			return
		}
		base, target = cap.Slot, cap.Other
		nodeID = cap.NodeID
		diffText = configstore.RenderCompareRedacted(base, target, nil, true)
	} else {
		_, base, target, nodeID, _ = s.store.CompareSnapshotWithNode()
		if target != nil {
			diffText = configstore.RenderCompareRedacted(base, target, nil, true)
		}
	}

	if target == nil {
		target = base
	}
	etag := configstore.ConfigTreeETagDiff(base, target)
	plan := config.PlanConfigImpactForNode(base, target, nodeID)
	setConfigETag(w, etag)
	writeOK(w, ConfigDiffResponse{
		Diff:   diffText,
		Impact: plan,
		ETag:   etag,
	})
}
