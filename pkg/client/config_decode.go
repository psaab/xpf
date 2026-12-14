package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// ActiveConfig is the read-only typed projection returned by Client.GetConfig
// for GET /api/v1/config (#19602).
//
// The REST server redacts every populated config.Secret field to
// config.SecretRedacted ("<redacted>") on the wire, and config.Secret's own
// UnmarshalJSON deliberately fails closed on that sentinel so a redacted
// payload can never be silently ingested back as a credential. ActiveConfig
// preserves that ingest guard intact: non-secret compiled fields decode into
// the embedded *config.Config, while populated redacted Secret fields remain
// zero-valued in Config and are reported explicitly in RedactedSecrets by
// canonical field path so callers can distinguish redacted-present credentials
// from unset ones without revealing or ingesting secret material.
//
// SNMPv1/v2c communities and trap-groups are serialized by
// config.SNMPConfig.MarshalJSON as sorted JSON arrays (not maps) so community
// strings never leak as JSON object keys; those read-only slices are exposed
// on SNMPCommunities and SNMPTrapGroups with their redacted Name cleared to ""
// and recorded in RedactedSecrets.
type ActiveConfig struct {
	*config.Config
	// SNMPCommunities holds the read-only projection of System.SNMP.Communities
	// emitted as a JSON array by SNMPConfig.MarshalJSON (#19602).
	SNMPCommunities []*config.SNMPCommunity
	// SNMPTrapGroups holds the read-only projection of System.SNMP.TrapGroups
	// emitted as a JSON array by SNMPConfig.MarshalJSON (#19602).
	SNMPTrapGroups []*config.SNMPTrapGroup
	// RedactedSecrets lists sorted canonical field paths (for example
	// "System.RootAuthentication.EncryptedPassword",
	// "System.Services.WebManagement.APIAuth.APIKeys[0]", or
	// "System.SNMP.Communities[0].Name") whose wire value was
	// config.SecretRedacted ("<redacted>").
	RedactedSecrets []string
}

// HasRedactedSecrets reports whether the decoded configuration contained one
// or more populated credentials redacted by the server.
func (a *ActiveConfig) HasRedactedSecrets() bool {
	return a != nil && len(a.RedactedSecrets) > 0
}

// IsSecretRedacted reports whether canonical path is listed in RedactedSecrets.
func (a *ActiveConfig) IsSecretRedacted(path string) bool {
	if a == nil || len(a.RedactedSecrets) == 0 {
		return false
	}
	idx := sort.SearchStrings(a.RedactedSecrets, path)
	return idx < len(a.RedactedSecrets) && a.RedactedSecrets[idx] == path
}

var (
	configSecretType = reflect.TypeOf(config.Secret{})
	snmpConfigType   = reflect.TypeOf(config.SNMPConfig{})
)

type activeConfigDecodeState struct {
	redacted        []string
	snmpCommunities []*config.SNMPCommunity
	snmpTrapGroups  []*config.SNMPTrapGroup
	err             error
}

func decodeActiveConfig(raw []byte) (*ActiveConfig, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return &ActiveConfig{Config: &config.Config{}}, nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}

	var state activeConfigDecodeState
	doc = stripRedactedSecretsForRead(doc, reflect.TypeOf(config.Config{}), "", &state)
	if state.err != nil {
		return nil, state.err
	}

	sanitized, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var cfg config.Config
	if err := json.Unmarshal(sanitized, &cfg); err != nil {
		return nil, err
	}
	sort.Strings(state.redacted)
	return &ActiveConfig{
		Config:          &cfg,
		SNMPCommunities: state.snmpCommunities,
		SNMPTrapGroups:  state.snmpTrapGroups,
		RedactedSecrets: state.redacted,
	}, nil
}

func stripRedactedSecretsForRead(val any, t reflect.Type, path string, state *activeConfigDecodeState) any {
	if val == nil || t == nil || state.err != nil {
		return val
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == configSecretType {
		if s, ok := val.(string); ok && s == config.SecretRedacted {
			state.redacted = append(state.redacted, path)
			return ""
		}
		return val
	}

	switch t.Kind() {
	case reflect.Struct:
		m, ok := val.(map[string]any)
		if !ok {
			return val
		}
		fields := structJSONFields(t)
		for k, elem := range m {
			spec, found := matchStructJSONField(fields, k)
			if !found {
				continue
			}
			// Always build paths from canonical struct field name (spec.name),
			// not raw wire key k, so case-folded JSON keys still resolve to
			// deterministic RedactedSecrets paths.
			childPath := spec.name
			if path != "" {
				childPath = path + "." + spec.name
			}
			// SNMPConfig.MarshalJSON serializes Communities and TrapGroups maps
			// as sorted JSON arrays with redacted Name so secret community
			// strings never leak as map keys (#2053/#16728). Project those
			// arrays onto ActiveConfig and remove the array keys before
			// unmarshaling into config.Config's map fields.
			if t == snmpConfigType {
				if arr, isArr := elem.([]any); isArr {
					switch spec.name {
					case "Communities":
						stripRedactedNameInSlice(arr, childPath, state)
						if err := decodeJSONSlice(arr, &state.snmpCommunities); err != nil {
							state.err = fmt.Errorf("decode %s: %w", childPath, err)
							return m
						}
						delete(m, k)
						continue
					case "TrapGroups":
						stripRedactedNameInSlice(arr, childPath, state)
						if err := decodeJSONSlice(arr, &state.snmpTrapGroups); err != nil {
							state.err = fmt.Errorf("decode %s: %w", childPath, err)
							return m
						}
						delete(m, k)
						continue
					}
				}
			}
			m[k] = stripRedactedSecretsForRead(elem, spec.typ, childPath, state)
			if state.err != nil {
				return m
			}
		}
		return m
	case reflect.Slice, reflect.Array:
		arr, ok := val.([]any)
		if !ok {
			return val
		}
		elemType := t.Elem()
		for i, elem := range arr {
			arr[i] = stripRedactedSecretsForRead(elem, elemType, fmt.Sprintf("%s[%d]", path, i), state)
			if state.err != nil {
				return arr
			}
		}
		return arr
	case reflect.Map:
		m, ok := val.(map[string]any)
		if !ok {
			return val
		}
		elemType := t.Elem()
		for k, elem := range m {
			m[k] = stripRedactedSecretsForRead(elem, elemType, fmt.Sprintf("%s[%s]", path, k), state)
			if state.err != nil {
				return m
			}
		}
		return m
	default:
		return val
	}
}

func stripRedactedNameInSlice(arr []any, basePath string, state *activeConfigDecodeState) {
	for i, item := range arr {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for k, v := range obj {
			if strings.EqualFold(k, "Name") {
				if s, ok := v.(string); ok && s == config.SecretRedacted {
					state.redacted = append(state.redacted, fmt.Sprintf("%s[%d].Name", basePath, i))
					obj[k] = ""
				}
			}
		}
	}
}

func decodeJSONSlice(arr []any, dst any) error {
	raw, err := json.Marshal(arr)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

type jsonFieldSpec struct {
	name string
	typ  reflect.Type
}

func structJSONFields(t reflect.Type) []jsonFieldSpec {
	var out []jsonFieldSpec
	collectStructJSONFields(t, &out)
	return out
}

func collectStructJSONFields(t reflect.Type, out *[]jsonFieldSpec) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct && ft != configSecretType {
				collectStructJSONFields(ft, out)
				continue
			}
		}
		if f.PkgPath != "" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		*out = append(*out, jsonFieldSpec{name: name, typ: f.Type})
	}
}

func matchStructJSONField(fields []jsonFieldSpec, key string) (jsonFieldSpec, bool) {
	for _, f := range fields {
		if f.name == key {
			return f, true
		}
	}
	for _, f := range fields {
		if strings.EqualFold(f.name, key) {
			return f, true
		}
	}
	return jsonFieldSpec{}, false
}
