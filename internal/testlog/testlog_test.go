package testlog

import (
	"context"
	"log"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

type resolvedValuer string

func (v resolvedValuer) LogValue() slog.Value {
	return slog.StringValue("resolved:" + string(v))
}

func TestCaptureRecordsAndRestoresDefault(t *testing.T) {
	orig := slog.Default()

	t.Run("subtest", func(t *testing.T) {
		rec := Capture(t, slog.LevelInfo)
		slog.Debug("filtered-out")
		slog.Info("kept-info", "zone", "trust")
		slog.With("component", "test").Warn("kept-warn", "count", 2)

		recs := rec.Records()
		if len(recs) != 2 {
			t.Fatalf("Records() len = %d, want 2: %+v", len(recs), recs)
		}
		if recs[0].Level != slog.LevelInfo || recs[0].Message != "kept-info" || recs[0].Attrs["zone"] != "trust" {
			t.Fatalf("recs[0] = %+v, want Info kept-info zone=trust", recs[0])
		}
		if recs[1].Level != slog.LevelWarn || recs[1].Message != "kept-warn" ||
			recs[1].Attrs["component"] != "test" || recs[1].Attrs["count"] != "2" {
			t.Fatalf("recs[1] = %+v, want Warn kept-warn component=test count=2", recs[1])
		}

		// Returned Records() must be a deep copy: mutating it must not affect
		// subsequent snapshots.
		recs[0].Attrs["zone"] = "mutated"
		recs[0].Message = "mutated"
		again := rec.Records()
		if again[0].Message != "kept-info" || again[0].Attrs["zone"] != "trust" {
			t.Fatalf("Records() aliased internal state: %+v", again[0])
		}

		msgs := rec.Messages()
		if len(msgs) != 2 || msgs[0] != "kept-info" || msgs[1] != "kept-warn" {
			t.Fatalf("Messages() = %v, want [kept-info kept-warn]", msgs)
		}

		rec.Reset()
		if got := rec.Records(); len(got) != 0 {
			t.Fatalf("Records() after Reset = %+v, want empty", got)
		}
	})

	if slog.Default() != orig {
		t.Fatal("Capture did not restore previous slog.Default via t.Cleanup")
	}
}

func TestCaptureTextAndSyncBufferIsolation(t *testing.T) {
	orig := slog.Default()

	t.Run("subtest", func(t *testing.T) {
		buf := CaptureText(t, slog.LevelWarn)
		slog.Info("ignored")
		slog.Warn("visible", "key", "val")

		got := buf.String()
		if strings.Contains(got, "ignored") {
			t.Fatalf("Info record leaked into Warn capture:\n%s", got)
		}
		if !strings.Contains(got, "visible") || !strings.Contains(got, "key=val") {
			t.Fatalf("Warn record missing from capture:\n%s", got)
		}

		raw := buf.Bytes()
		if len(raw) != buf.Len() {
			t.Fatalf("len(Bytes())=%d != Len()=%d", len(raw), buf.Len())
		}
		raw[0] = 'X'
		if buf.String() != got {
			t.Fatal("Bytes() aliased internal SyncBuffer storage")
		}

		buf.Reset()
		if buf.Len() != 0 || buf.String() != "" {
			t.Fatalf("Reset did not clear SyncBuffer: len=%d str=%q", buf.Len(), buf.String())
		}
	})

	if slog.Default() != orig {
		t.Fatal("CaptureText did not restore previous slog.Default via t.Cleanup")
	}
}

func TestCaptureConcurrentRaceFree(t *testing.T) {
	rec := Capture(t, slog.LevelDebug)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				slog.Warn("concurrent-record", "worker", id, "iter", i)
				_ = rec.Records()
				_ = rec.Messages()
			}
		}(g)
	}
	wg.Wait()
	if got := len(rec.Records()); got != 200 {
		t.Fatalf("captured %d records, want 200", got)
	}
}

func TestSyncBufferConcurrentRaceFree(t *testing.T) {
	buf := CaptureText(t, slog.LevelDebug)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				slog.Warn("concurrent-text", "worker", id, "iter", i)
				_ = buf.String()
				_ = buf.Bytes()
				_ = buf.Len()
			}
		}(g)
	}
	wg.Wait()
	if got := strings.Count(buf.String(), "concurrent-text"); got != 200 {
		t.Fatalf("captured %d lines, want 200", got)
	}
}

func TestRecorderWithGroupAndStandaloneNewRecorder(t *testing.T) {
	orig := slog.Default()

	rec := NewRecorder(slog.LevelInfo)
	if slog.Default() != orig {
		t.Fatal("NewRecorder must not mutate slog.Default")
	}
	base := slog.New(rec.Handler())

	// Single group, nested groups, empty group no-op, and pre/post-group attrs.
	base.WithGroup("g").Info("single-group", "k", "v")
	base.WithGroup("a").WithGroup("b").Info("nested-group", "k", "v2")
	base.WithGroup("").Info("empty-group", "k", "v3")
	base.With("pre", "1").WithGroup("g").With("in", "2").Info("mixed", "leaf", "3", "lazy", resolvedValuer("ok"))

	// Direct Handle invocation below minLevel must be ignored even if Enabled was bypassed.
	below := slog.NewRecord(time.Now(), slog.LevelDebug, "below-level", 0)
	if err := rec.Handler().Handle(context.Background(), below); err != nil {
		t.Fatalf("Handle(below): %v", err)
	}

	if slog.Default() != orig {
		t.Fatal("logging through standalone NewRecorder mutated slog.Default")
	}

	recs := rec.Records()
	if len(recs) != 4 {
		t.Fatalf("Records() len = %d, want 4: %+v", len(recs), recs)
	}
	if recs[0].Attrs["g.k"] != "v" {
		t.Fatalf("single-group attrs = %+v, want g.k=v", recs[0].Attrs)
	}
	if recs[1].Attrs["a.b.k"] != "v2" {
		t.Fatalf("nested-group attrs = %+v, want a.b.k=v2", recs[1].Attrs)
	}
	if recs[2].Attrs["k"] != "v3" {
		t.Fatalf("empty-group attrs = %+v, want k=v3 (no-op)", recs[2].Attrs)
	}
	if recs[3].Attrs["pre"] != "1" || recs[3].Attrs["g.in"] != "2" ||
		recs[3].Attrs["g.leaf"] != "3" || recs[3].Attrs["g.lazy"] != "resolved:ok" {
		t.Fatalf("mixed attrs = %+v, want pre=1 g.in=2 g.leaf=3 g.lazy=resolved:ok", recs[3].Attrs)
	}
	if _, leaked := recs[3].Attrs["g.pre"]; leaked {
		t.Fatalf("pre-group attr unexpectedly prefixed under g: %+v", recs[3].Attrs)
	}
}

func TestRecorderConcurrentWithAttrsBranching(t *testing.T) {
	rec := NewRecorder(slog.LevelDebug)
	parent := slog.New(rec.Handler()).With("shared", "root")

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			child := parent.With("branch", id).WithGroup("sub").With("tag", id)
			for i := 0; i < 25; i++ {
				child.Info("branched", "iter", i)
				_ = rec.Records()
			}
		}(g)
	}
	wg.Wait()

	recs := rec.Records()
	if len(recs) != 200 {
		t.Fatalf("captured %d records, want 200", len(recs))
	}
	for _, r := range recs {
		if r.Attrs["shared"] != "root" {
			t.Fatalf("missing shared attr: %+v", r.Attrs)
		}
		if r.Attrs["branch"] != r.Attrs["sub.tag"] {
			t.Fatalf("branch/sub.tag cross-contamination across concurrent WithAttrs: %+v", r.Attrs)
		}
	}
}

func TestCaptureRestoresLogOutputAndFlags20479(t *testing.T) {
	origLogger := slog.Default()
	origWriter := log.Writer()
	origFlags := log.Flags()
	origPrefix := log.Prefix()
	t.Cleanup(func() {
		slog.SetDefault(origLogger)
		log.SetOutput(origWriter)
		log.SetFlags(origFlags)
		log.SetPrefix(origPrefix)
	})

	sink := &SyncBuffer{}
	const wantFlags = log.Ldate | log.Ltime | log.Lmicroseconds
	const wantPrefix = "orig-prefix: "
	log.SetOutput(sink)
	log.SetFlags(wantFlags)
	log.SetPrefix(wantPrefix)

	var expiredRec *Recorder
	var expiredBuf *SyncBuffer

	t.Run("capture-structured", func(t *testing.T) {
		expiredRec = Capture(t, slog.LevelInfo)
		slog.Info("inside-capture")
		log.Print("inside-log-capture")
		if got := len(expiredRec.Records()); got != 2 {
			t.Fatalf("inside capture records = %d, want 2: %+v", got, expiredRec.Records())
		}
	})

	if slog.Default() != origLogger {
		t.Fatal("Capture did not restore slog.Default")
	}
	if log.Writer() != sink {
		t.Fatalf("Capture did not restore log.Writer: got %T, want original SyncBuffer", log.Writer())
	}
	if log.Flags() != wantFlags {
		t.Fatalf("Capture did not restore log.Flags: got %d, want %d", log.Flags(), wantFlags)
	}
	if log.Prefix() != wantPrefix {
		t.Fatalf("Capture did not restore log.Prefix: got %q, want %q", log.Prefix(), wantPrefix)
	}

	recCountAfterCleanup := len(expiredRec.Records())
	log.Print("after-capture-log")
	slog.Info("after-capture-slog")
	if got := len(expiredRec.Records()); got != recCountAfterCleanup {
		t.Fatalf("expired Recorder kept growing after cleanup: got %d, want %d", got, recCountAfterCleanup)
	}
	if got := sink.String(); !strings.Contains(got, "orig-prefix: ") || !strings.Contains(got, "after-capture-log") || !strings.Contains(got, "after-capture-slog") {
		t.Fatalf("post-Capture output did not reach original log sink:\n%s", got)
	}

	sink.Reset()
	t.Run("nested-capture-text-and-structured", func(t *testing.T) {
		expiredBuf = CaptureText(t, slog.LevelInfo)
		slog.Info("outer-before-inner")

		var innerRec *Recorder
		t.Run("inner", func(t *testing.T) {
			innerRec = Capture(t, slog.LevelInfo)
			slog.Info("inner-slog")
			log.Print("inner-log")
		})

		innerCount := len(innerRec.Records())
		if innerCount != 2 {
			t.Fatalf("inner capture records = %d, want 2", innerCount)
		}
		slog.Info("outer-after-inner-slog")
		log.Print("outer-after-inner-log")
		if got := len(innerRec.Records()); got != innerCount {
			t.Fatalf("inner expired Recorder grew after cleanup: got %d, want %d", got, innerCount)
		}
		if got := expiredBuf.String(); !strings.Contains(got, "outer-after-inner-slog") || !strings.Contains(got, "outer-after-inner-log") {
			t.Fatalf("outer CaptureText did not regain log/slog routing after inner cleanup:\n%s", got)
		}
	})

	if slog.Default() != origLogger {
		t.Fatal("CaptureText did not restore slog.Default")
	}
	if log.Writer() != sink {
		t.Fatalf("CaptureText did not restore log.Writer: got %T, want original SyncBuffer", log.Writer())
	}
	if log.Flags() != wantFlags {
		t.Fatalf("CaptureText did not restore log.Flags: got %d, want %d", log.Flags(), wantFlags)
	}
	if log.Prefix() != wantPrefix {
		t.Fatalf("CaptureText did not restore log.Prefix: got %q, want %q", log.Prefix(), wantPrefix)
	}

	bufLenAfterCleanup := expiredBuf.Len()
	log.Print("after-nested-log")
	slog.Info("after-nested-slog")
	if got := expiredBuf.Len(); got != bufLenAfterCleanup {
		t.Fatalf("expired SyncBuffer kept growing after cleanup: got %d, want %d", got, bufLenAfterCleanup)
	}
	if got := sink.String(); !strings.Contains(got, "orig-prefix: ") || !strings.Contains(got, "after-nested-log") || !strings.Contains(got, "after-nested-slog") {
		t.Fatalf("post-CaptureText output did not reach original log sink:\n%s", got)
	}
}
