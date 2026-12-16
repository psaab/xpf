package forwarding

// Dry-run explainability for intent-based weighted forwarding groups (#19579).

import (
	"fmt"
	"net/netip"
	"strings"
)

// ExplainRequest specifies the 5-tuple (plus optional DPI application) to dry-run.
type ExplainRequest struct {
	Interface   string
	Src         netip.Addr
	Dst         netip.Addr
	Proto       uint8
	SrcPort     uint16
	DstPort     uint16
	SrcPortSet  bool
	Application string
}

// ExplainMember describes one member's candidacy in a dry-run explain result.
type ExplainMember struct {
	Name       string `json:"name"`
	ID         uint16 `json:"id"`
	NextHop    string `json:"next_hop,omitempty"`
	Interface  string `json:"interface,omitempty"`
	State      string `json:"state"`
	Weight     uint16 `json:"weight"`
	SharePct   int    `json:"share_pct"`
	Candidate  bool   `json:"candidate"`
	Chosen     bool   `json:"chosen"`
	EligBound  bool   `json:"elig_bound"`
	EligReason string `json:"elig_reason,omitempty"`
	Why        string `json:"why,omitempty"`
}

// ExplainResult is the dry-run answer to "where would this 5-tuple go and why".
type ExplainResult struct {
	Interface string          `json:"interface"`
	Policy    string          `json:"policy,omitempty"`
	Term      string          `json:"term,omitempty"`
	Group     string          `json:"group,omitempty"`
	Decision  string          `json:"decision"` // "member" | "fib" | "drop"
	Member    string          `json:"member,omitempty"`
	MemberID  uint16          `json:"member_id,omitempty"`
	NextHop   string          `json:"next_hop,omitempty"`
	EgressIf  string          `json:"egress_interface,omitempty"`
	Definite  bool            `json:"definite"`
	EligState string          `json:"elig_state,omitempty"`
	FlowHash  uint32          `json:"flow_hash"`
	Note      string          `json:"note,omitempty"`
	Members   []ExplainMember `json:"members,omitempty"`
}

// Explain evaluates the forwarding policy attached to req.Interface for the
// given 5-tuple without mutating counters or flow state. Performs a single
// eligibility trie lookup per destination.
func (m *Manager) Explain(req ExplainRequest) (ExplainResult, error) {
	if req.Interface == "" {
		return ExplainResult{}, fmt.Errorf("interface is required")
	}
	if !req.Src.IsValid() || !req.Dst.IsValid() {
		return ExplainResult{}, fmt.Errorf("src and dst must be valid IP addresses")
	}
	src := req.Src.Unmap()
	dst := req.Dst.Unmap()
	if src.Is4() != dst.Is4() {
		return ExplainResult{}, fmt.Errorf("src and dst must be the same address family")
	}
	v6 := src.Is6()
	hasL4 := req.Proto == 6 || req.Proto == 17
	definite := !hasL4 || req.SrcPortSet

	sport := req.SrcPort
	if hasL4 && !req.SrcPortSet {
		sport = 12345
	}
	var flowHash uint32
	if v6 {
		flowHash = FlowHash6(src.As16(), dst.As16(), req.Proto, hasL4, sport, req.DstPort)
	} else {
		flowHash = FlowHash4(BE32Addr(src), BE32Addr(dst), req.Proto, hasL4, sport, req.DstPort)
	}

	out := ExplainResult{
		Interface: req.Interface,
		Decision:  "fib",
		Definite:  definite,
		FlowHash:  flowHash,
	}

	prog := m.program.Load()
	if prog == nil {
		return ExplainResult{}, fmt.Errorf("unknown interface %q", req.Interface)
	}
	canon, known := prog.KnownIfaces[req.Interface]
	if !known {
		return ExplainResult{}, fmt.Errorf("unknown interface %q", req.Interface)
	}
	out.Interface = canon
	pol := prog.PolicyByIf[req.Interface]
	if pol == nil {
		pol = prog.PolicyByIf[canon]
	}
	if pol == nil {
		out.Note = "no forwarding policy is attached to this interface: traffic is routed normally"
		return out, nil
	}
	out.Policy = pol.Name

	matchedIdx := -1
	for i := range pol.Terms {
		if pol.Terms[i].matches(src, dst, req.Proto, hasL4, sport, req.DstPort, req.Application) {
			matchedIdx = i
			break
		}
	}
	if matchedIdx < 0 {
		out.Note = "no term matched: traffic is routed normally"
		return out, nil
	}
	term := &pol.Terms[matchedIdx]
	out.Term = term.Name
	if term.GroupIndex < 0 || term.GroupIndex >= len(prog.Groups) {
		out.Note = "matched explicit fib term: traffic is routed normally"
		return out, nil
	}
	g := &prog.Groups[term.GroupIndex]
	out.Group = g.Name

	m.mu.RLock()
	eligView := m.eligViews[g.Table]
	m.mu.RUnlock()

	if g.Gated {
		if eligView != nil {
			out.EligState = eligView.State.String()
		} else {
			out.EligState = EligPending.String()
		}
	}

	// Single trie lookup per table for the queried destination.
	dstMask := eligView.LookupMask(dst)

	var chosen uint16
	shares := make(map[uint16]int)
	totalShare := 0

	if g.Gated {
		sel, selW := g.Sel4, g.SelW4
		if v6 {
			sel, selW = g.Sel6, g.SelW6
		}
		for i, id := range sel {
			cm := prog.MemberByID[id]
			if cm == nil || (cm.EligBound && (dstMask&cm.EligBit) == 0) {
				continue
			}
			w := int(selW[i])
			if w <= 0 {
				w = 1
			}
			shares[id] += w
			totalShare += w
		}
		if totalShare > 0 {
			pick := int(flowHash % uint32(totalShare))
			for i, id := range sel {
				cm := prog.MemberByID[id]
				if cm == nil || (cm.EligBound && (dstMask&cm.EligBit) == 0) {
					continue
				}
				w := int(selW[i])
				if w <= 0 {
					w = 1
				}
				if pick < w {
					chosen = id
					break
				}
				pick -= w
			}
		}
	} else {
		buckets := g.Buckets4
		if v6 {
			buckets = g.Buckets6
		}
		totalShare = len(buckets)
		for _, id := range buckets {
			shares[id]++
		}
		if len(buckets) > 0 {
			chosen = buckets[flowHash%uint32(len(buckets))]
		}
	}

	var candidates []string
	for i := range g.Members {
		cm := &g.Members[i]
		canFamily := cm.CanV4
		if v6 {
			canFamily = cm.CanV6
		}
		reason := explainMemberEligMask(cm, eligView, dstMask)
		cand := shares[cm.ID] > 0 && canFamily
		sharePct := 0
		if totalShare > 0 && shares[cm.ID] > 0 {
			sharePct = (shares[cm.ID] * 100) / totalShare
		}
		why := ""
		if !canFamily {
			why = "cannot carry this address family"
		} else if cm.State != StateActive && cm.State != StateDegraded {
			if cm.HealthReason != "" {
				why = cm.HealthReason
			} else if cm.AdminReason != "" {
				why = cm.AdminReason
			} else {
				why = cm.State.String()
			}
		} else if cm.EligBound && !reason.Eligible() {
			why = eligWhyText(reason)
		}

		em := ExplainMember{
			Name:       cm.Name,
			ID:         cm.ID,
			Interface:  cm.Interface,
			State:      cm.State.String(),
			Weight:     cm.EffWeight,
			SharePct:   sharePct,
			Candidate:  cand,
			Chosen:     definite && chosen != 0 && cm.ID == chosen,
			EligBound:  cm.EligBound,
			EligReason: reason.String(),
			Why:        why,
		}
		if cm.NextHop.IsValid() {
			em.NextHop = cm.NextHop.String()
		}
		if cand {
			candidates = append(candidates, cm.Name)
		}
		out.Members = append(out.Members, em)
	}

	switch {
	case chosen != 0:
		out.Decision = "member"
		if !definite && len(candidates) == 1 {
			out.Definite = true
			for i := range out.Members {
				if out.Members[i].Candidate {
					out.Members[i].Chosen = true
					chosen = out.Members[i].ID
				}
			}
		}
		if out.Definite {
			if cm := prog.MemberByID[chosen]; cm != nil {
				out.Member = cm.Name
				out.MemberID = cm.ID
				out.EgressIf = cm.Interface
				if cm.NextHop.IsValid() {
					out.NextHop = cm.NextHop.String()
				}
			}
		} else {
			out.Note = fmt.Sprintf("source port omitted; flow hashes across [%s] by share_pct",
				strings.Join(candidates, ", "))
		}
	case g.FallbackDrop:
		out.Decision = "drop"
		out.Note = "no eligible members: group fallback is drop"
	default:
		out.Decision = "fib"
		out.Note = "no eligible members: group fallback is fib"
	}

	return out, nil
}

func explainMemberEligMask(cm *compiledMember, v *EligView, dstMask uint32) EligReason {
	if !cm.EligBound {
		return EligReasonNotGated
	}
	if dstMask&cm.EligBit != 0 {
		return EligReasonHasPath
	}
	if v == nil || v.State == EligPending || v.State == EligOff {
		return EligReasonNoData
	}
	if v.State == EligExpired {
		return EligReasonExpired
	}
	return EligReasonNoPath
}

func eligWhyText(r EligReason) string {
	switch r {
	case EligReasonNoPath:
		return "no accepted BGP/BMP path to this destination from this member"
	case EligReasonNoData:
		return "no eligibility data yet for this routing table"
	case EligReasonExpired:
		return "eligibility data expired: route provenance feed lost"
	default:
		return ""
	}
}
