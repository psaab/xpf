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
// field path so callers can distinguish redacted-present credentials from
// unset ones without revealing or ingesting secret material.
type ActiveConfig struct {
	*config.Config
	// RedactedSecrets lists sorted field paths (for example
	// "System.RootAuthentication.EncryptedPassword" or
	// "System.Services.WebManagement.APIAuth.APIKeys[0]") whose wire value was
	// config.SecretRedacted ("<redacted>").
	RedactedSecrets []string
}

// HasRedactedSecrets reports whether the decoded configuration contained one
// or more populated credentials redacted by the server.
func (a *ActiveConfig) HasRedactedSecrets() bool {
	return a != nil && len(a.RedactedSecrets) > 0
}

// IsSecretRedacted reports whether path is listed in RedactedSecrets.
func (a *ActiveConfig) IsSecretRedacted(path string) bool {
	if a == nil || len(a.RedactedSecrets) == 0 {
		return false
	}
	idx := sort.SearchStrings(a.RedactedSecrets, path)
	return idx < len(a.RedactedSecrets) && a.RedactedSecrets[idx] == path
}

var configSecretType = reflect.TypeOf(config.Secret{})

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

	var redacted []string
	doc = stripRedactedSecretsForRead(doc, reflect.TypeOf(config.Config{}), "", &redacted)

	sanitized, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var cfg config.Config
	if err := json.Unmarshal(sanitized, &cfg); err != nil {
		return nil, err
	}
	sort.Strings(redacted)
	return &ActiveConfig{
		Config:          &cfg,
		RedactedSecrets: redacted,
	}, nil
}

func stripRedactedSecretsForRead(val any, t reflect.Type, path string, redacted *[]string) any {
	if val == nil || t == nil {
		return val
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == configSecretType {
		if s, ok := val.(string); ok && s == config.SecretRedacted {
			*redacted = append(*redacted, path)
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
			ft, found := matchStructJSONField(fields, k)
			if !found {
				continue
			}
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			m[k] = stripRedactedSecretsForRead(elem, ft, childPath, redacted)
		}
		return m
	case reflect.Slice, reflect.Array:
		arr, ok := val.([]any)
		if !ok {
			return val
		}
		elemType := t.Elem()
		for i, elem := range arr {
			arr[i] = stripRedactedSecretsForRead(elem, elemType, fmt.Sprintf("%s[%d]", path, i), redacted)
		}
		return arr
	case reflect.Map:
		m, ok := val.(map[string]any)
		if !ok {
			return val
		}
		elemType := t.Elem()
		for k, elem := range m {
			m[k] = stripRedactedSecretsForRead(elem, elemType, fmt.Sprintf("%s[%s]", path, k), redacted)
		}
		return m
	default:
		return val
	}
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

func matchStructJSONField(fields []jsonFieldSpec, key string) (reflect.Type, bool) {
	for _, f := range fields {
		if f.name == key {
			return f.typ, true
		}
	}
	for _, f := range fields {
		if strings.EqualFold(f.name, key) {
			return f.typ, true
		}
	}
	return nil, false
}
