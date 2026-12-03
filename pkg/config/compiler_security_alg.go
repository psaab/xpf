package config

import "fmt"

// validateALGPackedTokens validates modeled class statement heads, not inert
// bodies. A packed inert head owns the remaining tokens AND children; they
// must not be interpreted as class-level statements (especially `disable`).
// parent is supplied by the schema walker, avoiding an initialization cycle.
func validateALGPackedTokens(node *Node, parent *schemaNode) error {
	if node == nil || len(node.Keys) == 0 {
		return nil
	}
	schema := parent.children[node.Name()]
	if len(node.Keys) > 1 {
		proto := node.Keys[1]
		if ps := schema.children[proto]; ps != nil {
			return validateALGBody16814(proto, node.Keys[2:], node.Children, ps)
		}
		return nil // Unmodeled classes retain their opaque admission policy.
	}
	for _, child := range node.Children {
		if ps := schema.children[child.Name()]; ps != nil {
			if err := validateALGBody16814(child.Name(), child.Keys[1:], child.Children, ps); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateALGBody16814(proto string, tail []string, children []*Node, schema *schemaNode) error {
	v := algBodyVisit19190{proto: proto, schema: schema, strict: true}
	return walkALGBody19190(tail, children, 0, len(tail) == 0, &v)
}

// algInertArity19190 is an inert statement's value arity: 0 for a bodiless
// flag, 1 for a valued statement, -1 for one that owns the rest of its line
// and body (a container, or a statement whose arity is not recorded).
func algInertArity19190(statement string) int {
	switch {
	case algInertFlags19190[statement]:
		return 0
	case algInertValued19190[statement]:
		return 1
	}
	return -1
}

type algBodyVisit19190 struct {
	proto   string
	schema  *schemaNode
	strict  bool
	disable bool
	onInert func(keyword string)
}

// walkALGTokens19190 walks one token slice of an ALG class body starting with
// `pending` remaining value slots from a preceding valued inert statement.
// It enforces one unified ownership rule for strict validation, disable
// detection, and inert advisory recording (#19190):
//   - a valued statement consumes its value tokens, except a literal `disable`
//     is never consumed as a value (no Junos valued ALG statement takes it);
//   - a container (arity < 0) or an apply statement (`apply-groups`,
//     `apply-groups-except`, `apply-macro`) owns the rest of its line and any
//     children under the current node;
//   - a bodiless flag (arity 0) or a valued statement after its value leaves
//     subsequent tokens and child branches at class level.
//
// In lenient (non-strict) mode, unknown tokens are skipped so legacy tolerant
// loads still honor a trailing `disable` (#16814).
func walkALGTokens19190(tokens []string, pending int, v *algBodyVisit19190) (nextPending int, owned bool, err error) {
	for _, token := range tokens {
		if pending > 0 {
			if token != "disable" {
				pending--
				continue
			}
			pending = 0
		}
		if token == "disable" {
			v.disable = true
			continue
		}
		if isApplyStatementKeyword(token) {
			return 0, true, nil
		}
		if v.schema != nil {
			if statement := v.schema.children[token]; statement != nil && statement.closedWorldOpaque {
				if v.onInert != nil {
					v.onInert(token)
				}
				arity := algInertArity19190(token)
				if arity < 0 {
					return 0, true, nil
				}
				pending = arity
				continue
			}
		}
		if v.strict {
			return 0, false, fmt.Errorf("unknown configuration keyword %q under ALG %q", token, v.proto)
		}
	}
	return pending, false, nil
}

// walkALGBody19190 walks an ALG node's own tokens followed by each child
// branch independently. Walking per child branch (rather than flattening all
// siblings together) preserves branch isolation for repeated `set` values and
// sibling statements under a shared flat-set head, while still supporting
// mixed packed+braced forms (`alg dns maximum-message-length { 1024; }`,
// `alg ftp allow-mismatch-ip-address { disable; ftps-extension; }`) (#19190).
func walkALGBody19190(tokens []string, children []*Node, pending int, directProtoChildren bool, v *algBodyVisit19190) error {
	nextPending, owned, err := walkALGTokens19190(tokens, pending, v)
	if err != nil || owned {
		return err
	}
	for _, child := range children {
		if child == nil {
			continue
		}
		if v.strict && child.Name() == "disable" && ((directProtoChildren && len(child.Keys) != 1) || len(child.Children) != 0) {
			return fmt.Errorf("ALG %q disable does not take arguments or children", v.proto)
		}
		if err := walkALGBody19190(child.Keys, child.Children, nextPending, false, v); err != nil {
			return err
		}
	}
	return nil
}

func compileALG(node *Node, sec *SecurityConfig) error {
	if len(node.Keys) > 1 {
		compileALGProto16814(node.Keys[1], node.Keys[2:], node.Children, &sec.ALG)
		return nil
	}
	for _, child := range node.Children {
		compileALGProto16814(child.Name(), child.Keys[1:], child.Children, &sec.ALG)
	}
	return nil
}

func compileALGProto16814(proto string, tail []string, children []*Node, alg *ALGConfig) {
	var control *bool
	switch proto {
	case "dns":
		control = &alg.DNSDisable
	case "ftp":
		control = &alg.FTPDisable
	case "sip":
		control = &alg.SIPDisable
	case "tftp":
		control = &alg.TFTPDisable
	case "pptp":
		control = &alg.PPTPDisable
	default:
		alg.UnsupportedProtos = append(alg.UnsupportedProtos, proto)
		return
	}
	v := algBodyVisit19190{
		proto:  proto,
		schema: schemaForPath("security", "alg", proto),
		onInert: func(keyword string) {
			alg.InertSubstatements = append(alg.InertSubstatements, proto+" "+keyword)
		},
	}
	_ = walkALGBody19190(tail, children, 0, len(tail) == 0, &v)
	*control = *control || v.disable
}
