package envknob

import (
	"bytes"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// resetWarningsForTest clears the package-global one-time warning cache.
// Sequential-only: callers must NOT invoke t.Parallel() while using this helper.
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

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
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
		{strconv.Itoa(math.MaxInt), defVal},
		{strconv.Itoa(math.MinInt), defVal},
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

func TestPositiveIntContractPanicsAndUnboundedMax(t *testing.T) {
	const envName = "XPF_TEST_ENVKNOB_CONTRACT"

	for _, tc := range []struct {
		name string
		def  int
		max  int
	}{
		{"zero default", 0, 100},
		{"negative default", -5, 100},
		{"default exceeds max", 10, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r == nil {
					t.Fatalf("PositiveInt(%q, %d, %d) did not panic", envName, tc.def, tc.max)
				}
			}()
			_ = PositiveInt(envName, tc.def, tc.max)
		})
	}

	t.Run("unbounded max<=0 accepts large int and omits max from warning", func(t *testing.T) {
		resetWarningsForTest(t)
		var buf bytes.Buffer
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(orig) })

		t.Setenv(envName, strconv.Itoa(math.MaxInt))
		if got := PositiveInt(envName, 10, 0); got != math.MaxInt {
			t.Fatalf("got %d, want math.MaxInt", got)
		}

		t.Setenv(envName, "bad")
		if got := PositiveInt(envName, 10, 0); got != 10 {
			t.Fatalf("got %d, want 10", got)
		}
		if strings.Contains(buf.String(), "max=") {
			t.Fatalf("warning for max<=0 unexpectedly included max attr: %q", buf.String())
		}
	})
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

	t.Run("malformed canonical does not fall back to alias and does not warn deprecation", func(t *testing.T) {
		resetWarningsForTest(t)
		var buf bytes.Buffer
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(orig) })

		t.Setenv(canonical, "15m")
		t.Setenv(alias, "1024")
		if got := PositiveIntWithAlias(canonical, alias, defVal, maxVal); got != defVal {
			t.Fatalf("got %d, want default %d", got, defVal)
		}
		if strings.Contains(buf.String(), "deprecated environment variable set") {
			t.Fatalf("unexpected deprecation warning when canonical is set (even malformed): %q", buf.String())
		}
		if !strings.Contains(buf.String(), "invalid environment variable value") {
			t.Fatalf("expected invalid-value warning for malformed canonical, got %q", buf.String())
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

func TestPositiveIntWithAliasConcurrentWarnOnce(t *testing.T) {
	resetWarningsForTest(t)
	var buf syncBuffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })

	const (
		canonical = "XPF_TEST_ENVKNOB_CONCURRENT_CANONICAL"
		alias     = "BPFRX_TEST_ENVKNOB_CONCURRENT_ALIAS"
		defVal    = 256
		maxVal    = 65536
		workers   = 16
	)
	t.Setenv(canonical, "")
	t.Setenv(alias, "bad-value")

	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			<-start
			if got := PositiveIntWithAlias(canonical, alias, defVal, maxVal); got != defVal {
				t.Errorf("got %d, want %d", got, defVal)
			}
		}()
	}
	close(start)
	wg.Wait()

	out := buf.String()
	if got := strings.Count(out, "deprecated environment variable set"); got != 1 {
		t.Fatalf("concurrent deprecation warning count = %d, want 1 (output: %q)", got, out)
	}
	if got := strings.Count(out, "invalid environment variable value"); got != 1 {
		t.Fatalf("concurrent invalid warning count = %d, want 1 (output: %q)", got, out)
	}
}
