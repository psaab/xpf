package config

// compilePKI captures `security pki` (#15752, G18-01). xpf has no
// SCEP/CMPv2 enrollment, CSR generation or CRL refresh runtime, so the
// stanza is accepted-only: captured here so ValidateConfig can warn
// (compiler_validate_warn.go) instead of the gateway local-certificate
// rendering a certs = reference to an object no subsystem can define.
// Certificate/key files are operator-provisioned under the swanctl
// x509 directories; strongSwan resolves certs = by filename there.
func compilePKI(node *Node, sec *SecurityConfig) {
	if sec.PKI == nil {
		sec.PKI = &PKIConfig{CAProfiles: make(map[string]*PKICAProfile)}
	}
	if sec.PKI.CAProfiles == nil {
		sec.PKI.CAProfiles = make(map[string]*PKICAProfile)
	}
	for _, inst := range namedInstances(node.FindChildren("ca-profile")) {
		prof := sec.PKI.CAProfiles[inst.name]
		if prof == nil {
			prof = &PKICAProfile{Name: inst.name}
		}
		for _, c := range inst.node.Children {
			switch c.Name() {
			case "ca-identity":
				prof.CAIDentity = nodeVal(c)
			case "enrollment":
				// #19200: expand lenient-path packed/nested leaf runs (`retry -> retry-interval`).
				// #18771: also expand a one-level packed tail (`enrollment url|retry|retry-interval <v>;`)
				// produced when `ca-profile <p> enrollment ...;` folds.
				enrollChildren := c.Children
				if len(c.Keys) >= 2 {
					enrollChildren = append([]*Node{{Keys: c.Keys[1:]}}, enrollChildren...)
				}
				for _, e := range expandResolvingRuns9792(enrollChildren, pkiCAProfileEnrollmentSchema9792()) {
					switch e.Name() {
					case "url":
						prof.EnrollmentURL = nodeVal(e)
					case "retry":
						prof.EnrollmentRetry = nodeVal(e)
					case "retry-interval":
						prof.EnrollmentRetryInterval = nodeVal(e)
					}
				}
			case "revocation-check":
				for _, r := range expandFlatRun(c.Children, refPKICAProfileRevocationCheck.resolve()) {
					switch r.Name() {
					case "crl":
						prof.RevocationCheck = "crl"
						// #19200: expand lenient-path packed/nested leaf runs (`refresh-interval -> url`).
						// #18771: also expand a one-level packed tail (`crl url <u>;`)
						// produced when `revocation-check crl url <u>;` folds.
						crlChildren := r.Children
						if len(r.Keys) >= 2 {
							crlChildren = append([]*Node{{Keys: r.Keys[1:]}}, crlChildren...)
						}
						for _, cr := range expandResolvingRuns9792(crlChildren, pkiCAProfileRevocationCRLSchema9792()) {
							if cr.Name() == "url" {
								prof.CRLURL = nodeVal(cr)
							}
						}
					case "use-ocsp":
						prof.RevocationCheck = "use-ocsp"
					case "disable":
						prof.RevocationCheck = "disable"
					}
				}
				// Flat leaf form: revocation-check crl (leaf with child crl,
				// or Keys carrying the mode token). Always last-wins so folded
				// sibling overrides (`revocation-check crl; revocation-check
				// disable;`) match braced semantics.
				if len(c.Keys) >= 2 {
					switch c.Keys[1] {
					case "crl", "use-ocsp", "disable":
						prof.RevocationCheck = c.Keys[1]
					}
				}
			}
		}
		sec.PKI.CAProfiles[prof.Name] = prof
	}
}
