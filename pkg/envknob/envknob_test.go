package envknob

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func resetWarningsForTest(t *testing.T) {
	t.Helper()
	warnedOnce.Range(func(k, _ any) bool {
		warnedOnce.Delete(k)
		return true
	})
	t.Cleanup(func() {
		warnedOnce.Range(func(k, _ any) bool {
			warnedOnce.Delete(k)
			return true
		})
	})
}

func TestPositiveIntValidation(t *testing.T) {
	const envName = "XPF_TEST_ENVKNOB_POSITIVE_INT"
	const defVal = 600
	const maxVal = 3600

	cases := []struct {
		raw  string
		want int
	}{
		{"900", 900},
		{"1", 1},
		{"3600", 3600},
		{"3601", defVal},
		{"15m", defVal},
		{"900s", defVal},
		{"10 minutes", defVal},
		{"4294967297", defVal},
		{"2147483648", defVal},
		{"-1", defVal},
		{"0", defVal},
		{"", defVal},
		{" 900", defVal},
		{"900 ", defVal},
		{"+900", 900},
	}

	for _, tc := range cases {
		t.Run("raw="+tc.raw, func(t *testing.T) {
			resetWarningsForTest(t)
			t.Setenv(envName, tc.raw)
			if got := PositiveInt(envName, defVal, maxVal); got != tc.want {
				t.Fatalf("PositiveInt(%q=%q, %d, %d) = %d, want %d", envName, tc.raw, defVal, maxVal, got, tc.want)
			}
		})
	}
}

func TestPositiveIntWithAliasPrecedenceAndDeprecationWarning(t *testing.T) {
	const (
		canonical = "XPF_TEST_ENVKNOB_CANONICAL"
		alias     = "BPFRX_TEST_ENVKNOB_ALIAS"
		defVal    = 256
		maxVal    = 65536
	)

	t.Run("canonical wins over alias", func(t *testing.T) {
		resetWarningsForTest(t)
		var buf bytes.Buffer
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(orig) })

		t.Setenv(canonical, "512")
		t.Setenv(alias, "1024")
		if got := PositiveIntWithAlias(canonical, alias, defVal, maxVal); got != 512 {
			t.Fatalf("got %d, want 512", got)
		}
		if buf.Len() != 0 {
			t.Fatalf("unexpected warning when canonical is set: %s", buf.String())
		}
	})

	t.Run("malformed canonical does not fall back to alias", func(t *testing.T) {
		resetWarningsForTest(t)
		t.Setenv(canonical, "15m")
		t.Setenv(alias, "1024")
		if got := PositiveIntWithAlias(canonical, alias, defVal, maxVal); got != defVal {
			t.Fatalf("got %d, want default %d", got, defVal)
		}
	})

	t.Run("alias works with one-time deprecation warning", func(t *testing.T) {
		resetWarningsForTest(t)
		var buf bytes.Buffer
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(orig) })

		t.Setenv(canonical, "")
		t.Setenv(alias, "900")
		if got := PositiveIntWithAlias(canonical, alias, defVal, maxVal); got != 900 {
			t.Fatalf("first read got %d, want 900", got)
		}
		if got := PositiveIntWithAlias(canonical, alias, defVal, maxVal); got != 900 {
			t.Fatalf("second read got %d, want 900", got)
		}
		lines := strings.Count(buf.String(), "deprecated environment variable set")
		if lines != 1 {
			t.Fatalf("deprecation warning count = %d, want 1 (output: %q)", lines, buf.String())
		}
	})

	t.Run("invalid value warns once", func(t *testing.T) {
		resetWarningsForTest(t)
		var buf bytes.Buffer
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(orig) })

		t.Setenv(canonical, "15m")
		t.Setenv(alias, "")
		if got := PositiveIntWithAlias(canonical, alias, defVal, maxVal); got != defVal {
			t.Fatalf("first read got %d, want %d", got, defVal)
		}
		if got := PositiveIntWithAlias(canonical, alias, defVal, maxVal); got != defVal {
			t.Fatalf("second read got %d, want %d", got, defVal)
		}
		lines := strings.Count(buf.String(), "invalid environment variable value")
		if lines != 1 {
			t.Fatalf("invalid warning count = %d, want 1 (output: %q)", lines, buf.String())
		}
	})
}
