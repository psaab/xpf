package configstore

// wrapEnvelope builds the legacy pre-#9898 envelope shape (magic header line
// without a body-sha256 field) for fixture tests that pin backward-compatible
// parsing and downgrade handling. Production writers emit the current envelope
// shape via writeTreeMarked / fillBodySHA256.
func wrapEnvelope(body []byte, writer string, committed bool, minReader int) []byte {
	header := buildEnvelopeHeaderLine(writer, committed, minReader)
	out := make([]byte, 0, len(header)+len(body))
	out = append(out, header...)
	out = append(out, body...)
	return out
}
