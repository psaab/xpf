#!/usr/bin/env python3
"""#9177 mutation matrix. Bounded, occurrence-counted, JSON-scored.

Same discipline as scripts/mutate-9452.py:
  a) a mutant that does not BUILD is VOID, not survived.
  b) APPLIED is confirmed by occurrence count, in BOTH directions — a removal
     reads 0 whether it was applied or never attempted, so the replacement's
     count must also be seen to rise.
  c) every run is bounded, so a hang scores VOID.
  d) scoring reads `go test -json` Action=="fail" and compares the NAME.
  e) a run that collected nothing is VOID: >= MIN_TESTS must have run.
  f) a log containing "no space left on device" is VOID.
"""
import json, os, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mutate_score_lib import score_go_test_json

REPO = "/var/tmp/wt-9177"
PKG = "./pkg/cluster/"
MIN_TESTS = 50
TIMEOUT = 600
READER = os.path.join(REPO, "pkg/cluster/sync_conn_read.go")

STATS = '''		s.stats.BulkSyncStartTime.Store(time.Now().UnixNano())
		s.stats.BulkSyncEndTime.Store(0)
		s.stats.BulkSyncSessions.Store(0)
'''

MUTANTS = [
    ("N1 V052 reverted: the three stat stores move back ABOVE the accept", [
        (READER, STATS, '', 1, 0),
        (READER,
         '''		// #2198 F2: the peer is re-priming its authoritative live set. Reset''',
         STATS + '''		// #2198 F2: the peer is re-priming its authoritative live set. Reset''', 1, 1),
    ]),
    ("N2 V052 over-correction: the stat stores DELETED rather than moved", [
        (READER, STATS, '', 1, 0),
    ]),
    ("N3 V053 reverted: the ack comparator back to `<`", [
        (READER, '''		if pending == 0 || epoch != pending {''',
         '''		if pending == 0 || epoch < pending {''', 1, 0),
    ]),
    ("N4 V053 over-correction: the ack comparator refuses EVERY epoch", [
        (READER, '''		if pending == 0 || epoch != pending {''',
         '''		if true {''', 1, 0),
    ]),
]


def run_tests(target=r"9177"):
    env = dict(os.environ)
    env.pop("TMPDIR", None)
    env.pop("GOTMPDIR", None)
    try:
        p = subprocess.run(
            ["go", "test", "-json", "-count=1", f"-timeout={TIMEOUT-60}s", PKG],
            cwd=REPO, capture_output=True, text=True, timeout=TIMEOUT, env=env)
    except subprocess.TimeoutExpired:
        return "VOID(hang)", [], []
    return score_go_test_json(p.stdout, p.stderr, p.returncode, target, min_tests=MIN_TESTS)


def main():
    files = {READER}
    backup = {f: open(f).read() for f in files}

    print("=== BASELINE ===")
    verdict, killers, others = run_tests()
    print(f"baseline: {verdict} killers={killers} others={others}")
    if verdict != "ESCAPED":
        print(f"BASELINE VOID: {verdict}")
        return 2

    results = []
    for name, edits in MUTANTS:
        print(f"\n=== {name} ===")
        ok = True
        for f, find, repl, before, after in edits:
            s = open(f).read()
            n = s.count(find)
            if n != before:
                print(f"  APPLY FAILED: target count {n}, want {before}")
                ok = False
                break
            s2 = s.replace(find, repl)
            n2 = s2.count(find)
            if n2 != after:
                print(f"  APPLY FAILED: post-count {n2}, want {after}")
                ok = False
                break
            rb, ra = s.count(repl), s2.count(repl)
            if repl.strip() and ra <= rb:
                print(f"  APPLY FAILED: replacement count {rb} -> {ra}, expected an increase")
                ok = False
                break
            open(f, "w").write(s2)
            print(f"  applied: target {n} -> {n2}, replacement {rb} -> {ra}")
        if not ok:
            for f, orig in backup.items():
                open(f, "w").write(orig)
            results.append((name, "VOID(not applied)", []))
            continue
        try:
            verdict, killers, others = run_tests()
        finally:
            for f, orig in backup.items():
                open(f, "w").write(orig)
        print(f"  {verdict}; #9177 cells: {killers}")
        if others:
            print(f"  collateral failures: {others}")
        results.append((name, verdict, killers or others))

    print("\n=== MATRIX ===")
    for name, verdict, killers in results:
        print(f"{verdict:36s} {name}")
        for k in killers:
            print(f"{'':36s}   {k}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
