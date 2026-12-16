package config

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	// EtherType8021Q is the standard IEEE 802.1Q C-TAG TPID.
	EtherType8021Q uint16 = 0x8100
	// EtherType8021ad is the standard IEEE 802.1ad S-TAG TPID.
	EtherType8021ad uint16 = 0x88a8
	// EtherTypeQinQLegacy is the legacy 0x9100 S-TAG TPID.
	EtherTypeQinQLegacy uint16 = 0x9100
)

// parseTPIDVlanToken parses either `<vid>` or `<tpid>.<vid>` (for example,
// `100`, `0x88a8.100`, `0x8100.200`, `0x9100.100`).
// Does NOT trim whitespace (#9899 canonical numeric tokens) and requires an
// explicit `0x`/`0X` hex TPID prefix when a dot separator is present.
// When no TPID prefix is supplied, tpid is returned as 0 (caller defaults).
func parseTPIDVlanToken(raw string, isInner bool) (tpid uint16, vid int, err error) {
	if raw == "" {
		return 0, 0, fmt.Errorf("missing VLAN ID value")
	}
	vidStr := raw
	if dot := strings.IndexByte(raw, '.'); dot >= 0 {
		tpidStr := raw[:dot]
		vidStr = raw[dot+1:]
		if len(tpidStr) < 3 || (tpidStr[:2] != "0x" && tpidStr[:2] != "0X") {
			return 0, 0, fmt.Errorf("invalid TPID %q in %q (must be 0x-prefixed hex)", tpidStr, raw)
		}
		hexPart := tpidStr[2:]
		for i := 0; i < len(hexPart); i++ {
			c := hexPart[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return 0, 0, fmt.Errorf("invalid TPID %q in %q (non-hex character)", tpidStr, raw)
			}
		}
		parsedTPID, perr := strconv.ParseUint(hexPart, 16, 16)
		if perr != nil {
			return 0, 0, fmt.Errorf("invalid TPID %q in %q", tpidStr, raw)
		}
		tpid = uint16(parsedTPID)
		if isInner {
			if tpid != EtherType8021Q {
				return 0, 0, fmt.Errorf("unsupported inner TPID 0x%04x in %q (only 0x8100 is supported)", tpid, raw)
			}
		} else {
			if tpid != EtherType8021ad && tpid != EtherType8021Q && tpid != EtherTypeQinQLegacy {
				return 0, 0, fmt.Errorf("unsupported outer TPID 0x%04x in %q (want 0x88a8, 0x8100, or 0x9100)", tpid, raw)
			}
		}
	}
	n, perr := parseInterfaceNumeric9899(vidStr, 0, 4094)
	if perr != nil {
		return 0, 0, perr
	}
	return tpid, int(n), nil
}

// vlanTagsNodeParts extracts the raw `outer` and `inner` value tokens from one
// `vlan-tags` AST node (packed `vlan-tags outer X inner Y`, hierarchical
// `vlan-tags { outer X; inner Y; }`, or single-sided `vlan-tags outer X` /
// `vlan-tags inner Y`). ok is false if any unsupported keyword (`inner-list`,
// `inner-range`, `inner-vlan-id-range`, or unknown trailing tokens) is present.
func vlanTagsNodeParts(n *Node) (outerRaw string, hasOuter bool, innerRaw string, hasInner bool, ok bool) {
	if n == nil {
		return "", false, "", false, false
	}
	// Packed flat / one-line shape: Keys = ["vlan-tags", "outer", <v>, ...]
	if len(n.Keys) >= 2 {
		if len(n.Children) > 0 {
			return "", false, "", false, false
		}
		i := 1
		for i < len(n.Keys) {
			switch n.Keys[i] {
			case "outer":
				if hasOuter || i+1 >= len(n.Keys) {
					return "", false, "", false, false
				}
				outerRaw = n.Keys[i+1]
				hasOuter = true
				i += 2
			case "inner":
				if hasInner || i+1 >= len(n.Keys) {
					return "", false, "", false, false
				}
				innerRaw = n.Keys[i+1]
				hasInner = true
				i += 2
			default:
				return "", false, "", false, false
			}
		}
		return outerRaw, hasOuter, innerRaw, hasInner, hasOuter || hasInner
	}
	// Hierarchical shape: Children = [outer <v>, inner <v>]
	if len(n.Children) == 0 {
		return "", false, "", false, false
	}
	extractChildVal := func(c *Node) (string, bool) {
		if len(c.Keys) == 2 && len(c.Children) == 0 {
			return c.Keys[1], true
		}
		if len(c.Keys) == 1 && len(c.Children) == 1 && len(c.Children[0].Keys) == 1 && len(c.Children[0].Children) == 0 {
			return c.Children[0].Keys[0], true
		}
		return "", false
	}
	for _, c := range n.Children {
		if len(c.Keys) == 0 {
			return "", false, "", false, false
		}
		switch c.Keys[0] {
		case "outer":
			v, valid := extractChildVal(c)
			if hasOuter || !valid {
				return "", false, "", false, false
			}
			outerRaw = v
			hasOuter = true
		case "inner":
			v, valid := extractChildVal(c)
			if hasInner || !valid {
				return "", false, "", false, false
			}
			innerRaw = v
			hasInner = true
		default:
			return "", false, "", false, false
		}
	}
	return outerRaw, hasOuter, innerRaw, hasInner, hasOuter || hasInner
}

// applyUnitVlanTags19587 compiles `vlan-tags outer [tpid.]<vid> [inner [tpid.]<vid>]`
// statements on a unit into unit.VlanID, unit.InnerVlanID, and unit.OuterTPID.
// Duplicate outer/inner tag statements are rejected in strict mode by
// validateQinQVLANStackAST (#20121); in lenient mode, later valid `vlan-tags`
// statements supersede earlier `vlan-tags` statements (last-wins) so a re-set
// `vlan-tags` does not leave the superseded tag active.
func applyUnitVlanTags19587(
	unit *InterfaceUnit,
	unitNode *Node,
	ifName string,
	unitNum int,
	opts compileOpts,
	warnings *[]string,
) (skipUnit bool, err error) {
	hasVlanID := unitNode.FindChild("vlan-id") != nil
	hasInnerVlanID := unitNode.FindChild("inner-vlan-id") != nil
	for _, vtNode := range unitNode.FindChildren("vlan-tags") {
		outerRaw, hasOuter, innerRaw, hasInner, ok := vlanTagsNodeParts(vtNode)
		if !ok {
			continue
		}
		if hasOuter {
			tpid, vid, perr := parseTPIDVlanToken(outerRaw, false)
			if perr != nil {
				msg := fmt.Sprintf("interfaces %s unit %d: vlan-tags outer %s", ifName, unitNum, perr.Error())
				if opts.lenientInterfaceNumericBounds {
					if warnings != nil {
						*warnings = append(*warnings, msg+fmt.Sprintf("; skipping unit %d", unitNum))
					}
					return true, nil
				}
				return false, fmt.Errorf("%s", msg)
			}
			if !hasVlanID {
				unit.VlanID = vid
				unit.OuterTPID = tpid
			} else if tpid != 0 && unit.OuterTPID == 0 {
				unit.OuterTPID = tpid
			}
		}
		if hasInner {
			_, vid, perr := parseTPIDVlanToken(innerRaw, true)
			if perr != nil {
				msg := fmt.Sprintf("interfaces %s unit %d: vlan-tags inner %s", ifName, unitNum, perr.Error())
				if opts.lenientInterfaceNumericBounds {
					if warnings != nil {
						*warnings = append(*warnings, msg+fmt.Sprintf("; skipping unit %d", unitNum))
					}
					return true, nil
				}
				return false, fmt.Errorf("%s", msg)
			}
			if !hasInnerVlanID {
				unit.InnerVlanID = vid
			}
		}
	}
	if unit.InnerVlanID > 0 && unit.OuterTPID == 0 {
		unit.OuterTPID = EtherType8021ad
	}
	return false, nil
}
