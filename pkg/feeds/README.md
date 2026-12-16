# pkg/feeds

Dynamic-address feed fetcher. Periodically pulls CIDR prefixes from HTTP
feed servers and triggers config recompile when the resolved set changes
**by content** (not merely by count).

## Entry points

- `Manager` — `feeds.go`. Feed-body parsing lives in `parse.go`
  (`parseFeed`, `fetchResult`, `canonicalize`, `hashPrefixes` and the
  parse caps/guards); the HTTP fetch path lives in `fetch.go`
  (`fetchFeed`/`readFeed`, SSRF destination validation, pinned dial,
  redirect policy and feed-URL construction). The split is mechanical
  and same-package (#16182): no symbol, signature or behaviour changed.
- `New(updateFn)` — `feeds.go`. `updateFn` is `func() error`: it applies the
  fetched content to the dataplane and RETURNS the apply result. A rejected
  apply (non-nil error) is retried on the next identical refetch (#5646, below).
- `Apply(ctx context.Context, daCfg *config.DynamicAddressConfig)` — `feeds.go`. Reconciles the per-feed refresh goroutines; carries a persisted feed's last-good snapshot forward across the reconfigure (#5282, see below).
- `GetPrefixes(name)` — `feeds.go`. Returns the current enforced (last-good) snapshot.
- `StopAll()`, `FeedInfo`, `AllFeeds()` — surfaced to `show security dynamic-address`. `StopAll` is the shutdown path (cancels every producer, empties the map); `Apply` no longer routes through it (#5282).

## Drastic-shrink protection (#11059)

`installSnapshot` guards both prefix counts and the canonical set contents.
For each feed, its epoch high-water baseline is the largest successfully
installed set in the current epoch. A candidate is refused when it falls below
the configured minimum retained percentage of that high-water count and meets
the absolute-drop threshold, even if the immediately previous snapshot was
already reduced. An acknowledged shrink installs only the reviewed candidate
and starts a new epoch at its count; growth raises the high-water mark.
An identical refetch of an already installed set (including a sub-high-water
or rotated set carried across shrink-guard threshold tightening, #19380) is
accepted without rebasing the epoch; only a changed candidate (or a
no-snapshot first fetch against a remembered baseline) is compared with the
retained epoch baselines.

For feeds meeting the minimum-old-count threshold, the guard also compares
exact-prefix overlap with the epoch content baseline (#14395): the exact set
installed at the last acknowledged epoch (bootstrap or an acknowledged
install). A candidate that retains less than the configured retained
percentage of that epoch set is refused, including an equal-count
wholly-disjoint swap. An ordinary unacknowledged install never moves the
epoch, so successive 51%-retained rotations cannot cumulatively replace
the set: the rotation that drops epoch retention below the floor is
refused and names epoch content overlap. The same exact-candidate
acknowledgement workflow applies to either refusal; acknowledging an
epoch-churn candidate installs it and rebases the epoch (and the count
high-water) to the acknowledged set. A true bootstrap (no remembered
baseline) remains installable. A feed with no live snapshot but a remembered
baseline — cold restart, same-manager remove/re-add, or post-hold-drop
(#14994, D39-01) — is not a true bootstrap: its first candidate is compared
with the remembered high-water count/hash and, when restored, the remembered
epoch content set, and a candidate that trips those guards is refused
awaiting the exact acknowledgement (nothing installs, nothing publishes; the
binding stays omitted so referencing policy fails closed). Only a candidate
at or above those floors installs on that path, with a warning that records
both hashes and counts when it differs from the remembered high-water.
Comparing a growing candidate against the remembered epoch does not rebase
it: the epoch and high-water hash stay anchored to the acknowledged epoch
until an acknowledged install rebases them (#14395 non-rebase on growth,
preserved).

Refusal does not replace the installed set, stamp success, or publish to the
dataplane. `LastError`, `StaleSince`, `show security dynamic-address`, and the
per-feed refusal metrics identify the held candidate. The zero-prefix,
truncation, and whole-address-space guards remain independent and unchanged.
High-water history survives same-name reconfiguration and removal/recreation,
and the daemon durably stores each feed's count, hash, epoch prefix set, and
the epoch set's own digest (`epoch_hash`, #15075) in
`/var/lib/xpf/feed-shrink-history.json`. A cold boot restores that epoch before
starting producers, so its first fetch is guarded against it (above), and the
restored epoch set anchors subsequent content-churn refusals. On restore the
epoch set is validated against its persisted `epoch_hash` when one is present,
never against the count high-water hash: an ordinary non-rebasing rotation
advances the high-water hash past the epoch set, so keying the epoch restore
on the high-water hash dropped every such epoch across the restart and left
churn unanchored (the first post-restart fetch then rebased it unchecked).
Records written before `epoch_hash` existed carry no epoch digest to validate
against, so any canonical set within the cap restores as the epoch (#14994,
#16427) — their `prefixes` field was the epoch set, and requiring its digest
to equal the possibly-rotated count hash would drop exactly the rotated
epochs. A set whose digest mismatches a present `epoch_hash` (or a
non-canonical set) is dropped fail-closed; the count epoch still restores.
Records written before the epoch set was persisted restore the count epoch
only; when the record passes every guard, including the restored count
high-water, its content epoch is re-established and persisted (#16651).
The same guarded re-bootstrap applies when a record's epoch set was dropped
on restore (digest mismatch or non-canonical set). It is authorized only for
these restored epoch-less records: an ordinary unacknowledged install does
not rebase another empty epoch (#17690, preserving #14395).
Factory reset erases this file and any crash-leaked `.<base>.tmp-*` snapshots
after fencing and draining the daemon's in-flight persistence callback, so a
re-tenanted device does not inherit a prior tenant's same-named feed baseline.

Thresholds are runtime `feed-server` configuration, not build-time variables:

```
set security dynamic-address feed-server <server> shrink-guard-min-old-count <count>
set security dynamic-address feed-server <server> shrink-guard-min-retain-percent <percent>
set security dynamic-address feed-server <server> shrink-guard-min-drop <count>
```

Omitted values use defaults: minimum old count 32, retained ratio 50%, minimum
drop 16. Commits reject out-of-range values; lenient persisted/peer config also
falls back to those defaults at runtime. A committed tuning change restarts the
feed producer with the new policy; no daemon rebuild is required.

Tuning guidance:

- `shrink-guard-min-old-count` defines the small-feed exemption. Lower it to
  protect smaller high-impact feeds; raising it exempts more small feeds and
  therefore increases the number of decreases that can install without this
  guard.
- `shrink-guard-min-retain-percent` controls relative strictness for both the
  cumulative count baseline and retained content overlap. Raise it to refuse
  more decreases and set churn thresholds more strictly; 100 requires a
  full-prefix-set match for protected feeds. Lower it only when documented
  provider churn requires allowing larger changes.
- `shrink-guard-min-drop` filters small cumulative count decreases. It does not
  exempt a content swap below the retained-overlap floor.

Malformed-line loss is guarded separately, at any size (#16085): a degraded
candidate (its body skipped malformed lines, `invalidLines > 0`) that drops
a previously-enforced installed prefix is refused even when every floor
above is inert — e.g. a 10-entry deny feed losing 3 entries to origin
corruption (retained 70%, drop 3) previously installed the 7-entry subset
and silently stopped enforcing the corrupted prefixes. Malformed lines are
not evidence of an intended withdrawal, so there is no minimum-old-count,
minimum-drop, or retained-percent exemption for them. To avoid permanently
freezing a persistently-degraded feed that carries an unchanged constant
stray line (such as a CSV header or banner, #19378), `parseFeed` computes a
deterministic SHA-256 digest over the skipped invalid lines (order-independent
multiset up to 4,096 lines; streaming SHA-256 fallback above that cap in
O(1) memory) and `installSnapshot` exempts only a candidate whose
`invalidLines` count AND invalid-line digest match the currently installed
snapshot's non-zero baseline (carried across `Manager.Apply` and established
when `AcknowledgeFeedShrink` installs a newly-degraded candidate). Under an
unchanged constant stray line, normal prefix rotations and new deny entries
install cleanly — still reported `DEGRADED` (`#2993`) and still subject to
the `#11059`/`#14395` count-shrink and epoch-churn guards unconditionally —
whereas any new malformed line (count change) or substituted malformed line
(same count, different digest) refuses fail-closed. The refusal binds
the installed set as its baseline (`guard_reason` "malformed lines dropped
previously-enforced prefixes") and uses the same exact-candidate
acknowledgement below; the `xpf_feed_shrink_refused` /
`xpf_feed_shrink_refusals_total` metrics cover it. A degraded candidate
that drops no installed prefix (pure growth beside a garbage line) installs
normally, still marked `DEGRADED`; a clean below-floor shrink is a
provider-authored reduction and also installs unchanged. First fetches and
remembered-baseline bootstraps have no installed set to drop, so they keep
the behaviour above (degraded first bodies bootstrap their valid subset,
marked degraded).

An operator can review the refused candidate ID, candidate SHA-256, and
last-good baseline SHA-256 in `show security dynamic-address`, alongside the
installed snapshot hash, then run from the authenticated local console or
remote CLI:

```
request security dynamic-address acknowledge-shrink <feed> candidate-id <id> candidate-hash <sha256> baseline-hash <sha256> old-count <count> new-count <count> reason "<why this exact candidate is legitimate>"
```

This requires configuration privilege on either CLI surface. The remote
daemon derives the actor from the authenticated gRPC principal; the local
console records its kernel-resolved UID/account and RBAC login class. Both
require a non-empty bounded reason and record the full candidate and baseline
tuple, actor, and reason in the audit journal. The acknowledgement is bound to
the currently refused candidate's ID, content hash, last-good baseline hash,
and old/new counts; another candidate or baseline requires a new review.
Because `installSnapshot` retains the validated refused candidate body in
memory (bounded by `parseFeed`'s caps), `AcknowledgeFeedShrink` installs,
rebases, persists, and publishes that exact reviewed candidate immediately
instead of waiting for the provider to re-serve a byte-identical set at the
next scheduled fetch (#19379). A feed that rotates on every `update-interval`
therefore converges at the next tick against the newly rebased epoch rather
than discarding a pending acknowledgement and staying frozen, while any
subsequent unreviewed candidate that violates the new epoch is still refused.
If `onUpdate` rejects the immediate publish, publication debt (#5646) is
recorded and retried on the next refresh. A normal successful install clears
any active refusal and releases its retained candidate; `Manager.Apply` drops
it when producer config is replaced. An explicit positive
`hold-interval` also applies to a refusal: once it expires, the shared hold
policy drops the last-good set and publishes the configured hold-expiry
result — but the drop does NOT release the refusal (#12882). Clearing it
turned the expiry into a laundering step: the exact refused candidate came
back with no live snapshot, skipped the guards, and installed the refused
relaxation unacknowledged. The refusal and its acknowledgeable tuple survive
the drop, so the exact refused candidate re-served afterwards is refused
again (previous-good enforcement persists through the omitted-binding
preflight) until its exact acknowledgement lands; the acknowledgement is
accepted without a live installed baseline to compare against, and the
acknowledged candidate installs and rebases the epoch. A DIFFERENT fetch
after the drop follows the #14994 remembered-baseline rule: if it trips the
remembered shrink/churn guards it is refused as a fresh candidate; only a
candidate at or above those floors installs with the audit warning,
clearing the refusal.

The guard logs an initial Warn and re-Warns at most hourly for a persistent
refusal. Prometheus exposes an active gauge and a per-feed counter for refused
shrink or content-churn candidates. Alert on the active refusal and on any
refusal observed during the last hour so a later install cannot
erase evidence before it is scraped:

```yaml
groups:
  - name: xpf-dynamic-address
    rules:
      - alert: DynamicAddressFeedShrinkRefused
        expr: xpf_feed_shrink_refused == 1
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "Dynamic-address feed {{ $labels.feed }} shrink is held"
          description: "Review the refused candidate ID/hash and acknowledge only this candidate."
      - alert: DynamicAddressFeedShrinkObserved
        expr: increase(xpf_feed_shrink_refusals_total[1h]) > 0
        labels:
          severity: warning
        annotations:
          summary: "Dynamic-address feed {{ $labels.feed }} had a refused shrink"
          description: "Inspect feed status and audit logs for the candidate and outcome."
```

The #11489 bypasses are now guarded: cumulative under-floor shrinkage is
compared with the epoch high-water baseline, and low-overlap content changes
are refused. The #14395 multi-step rotation bypass is guarded the same way:
content overlap is compared with the epoch content set, not the immediate
predecessor, so three successive 51%-retained rotations cannot fully replace
a feed with zero refusals. The #14994 (D39-01) no-snapshot bypass is guarded
the same way: cold-restart, recreated, and post-hold-drop candidates are
compared with the remembered baseline and refused when they trip it, instead
of installing with only an audit warning; the restored epoch set is accepted
with its own digest even when a later rotation advanced the count high-water
hash past it. The #15075 (A50-01) persistence key is guarded the same way: the
epoch set's digest is persisted separately as `epoch_hash` and, when present,
the restore validates the set against it, so a restart after an ordinary
non-rebasing install keeps the full epoch (a restart bootstrapping a disjoint
set against the restored epoch is refused pending the exact-candidate
acknowledgement, never rebased unchecked). Pre-`epoch_hash` records restore
any canonical epoch set within the cap (#16427), so a legacy epoch whose
high-water had already rotated still anchors the first post-upgrade fetch.
The daemon persists that per-feed count, hash, epoch set, and epoch hash across process restarts. Keep the source feed's own
integrity/monitoring controls in place.

## Day-2 reconcile (#5036)

`Manager.Apply` is driven by the daemon, not called once at boot. The daemon
constructs the manager **unconditionally** at startup (`ensureFeedManager`, even
with no feed servers) and calls `reconcileFeeds` on every applied config
generation (wired into `applyConfigLocked`, before the feed-overlay push).
`reconcileFeeds` is gated on a hash of the feed-**server** configuration
(`feedsConfigHash`, which excludes address bindings), so `Apply` re-runs only
when the server set actually changes — a feed **content** refresh (which
re-enters `applyConfig` via the `onUpdate` callback) leaves the hash unchanged
and does not restart the fetchers. Before #5036 the manager was built only if
boot-time feed servers existed and `Apply` was never re-invoked, so a feed
server added/removed/edited after boot was silently ignored until restart (a
deny policy bound to a day-2-added feed armed with zero prefixes — fail-open).

## Apply-time snapshot handoff — no fail-open window on reconfigure (#5282)

`Apply` reconciles the running producer set **without** dropping a persisted
feed's enforced prefixes. Before #5282 it called `StopAll` as its FIRST step,
which cancelled every producer and replaced `m.feeds` with an **empty** map;
the replacement `feedState`s started empty and fetched **asynchronously**. So
editing a deny feed's URL/interval instantly dropped its installed snapshot —
the overlay (`SnapshotForBindings`, joined into the dataplane address book)
compiled **match-none** from that instant until the new fetch landed. Worse, if
the new endpoint was down, `retainForever` (the #2050 default) pinned the
**empty** set indefinitely: a **fail-open denylist window** where traffic that
should be DENIED was ALLOWED — directly contradicting #2050's "never fail-open a
stale denylist" promise.

`Apply` now builds the desired plan first, then swaps the producer set under one
lock: it cancels every old producer (each captured its old URL/interval, so even
a persisted feed with an edited URL/interval needs a fresh refresh loop) but, for
each feed that **persists** (same name), carries its last-good enforced snapshot
forward into the replacement `feedState` (`carryForwardSnapshot`). The persisted
feed keeps enforcing its last-good prefixes until its NEW fetch **atomically**
replaces them (`installSnapshot`). Distinctions:

- **persisted feed** (same name, possibly new URL/interval) → last-good retained
  until the new fetch lands; if the new fetch FAILS, `retainForever` keeps the
  carried set installed indefinitely (never reverts to empty — #2050 preserved),
- **removed feed** (deleted from config) → no plan entry, no replacement, its
  snapshot is dropped (correct — the operator removed it),
- **brand-new feed** → no prior snapshot to carry; until its first successful
  fetch its binding is **omitted** from the enforcement overlay (#5645, below),
  so a referencing policy fails **closed**, not a match-none fail-open.

The atomic swap on a successful new fetch is unchanged, so the overlay compiler
never sees a torn prefix set. Retained transient FAILURE markers
(`LastError`/`StaleSince`) are intentionally NOT carried: the new endpoint gets
a clean slate and the first post-Apply fetch re-derives stale state, which also
gives an opt-in `hold-interval` a fresh window on the new endpoint rather than
a partially-elapsed one (strictly more conservative for the fail-open guard).
The distinct `HOLD-DROPPED` marker *is* carried: it records an already-enforced
hold-interval drop even though that drop has no snapshot, preserving #9689's
`fail-mode drop` semantics across a persisting reconfigure.

## First-fetch fail-closed — no match-none deny window (#5645)

`#5282` closes the fail-open window on a **reconfigure** (a persisted feed keeps
its last-good prefixes). `#5645` closes the sibling window on **first fetch**,
where there is no prior snapshot to keep. Before the fix, `SnapshotForBindings`
published a binding whose feeds had no installed snapshot as a **present-but-empty**
slice. The daemon compiled that direct feed-bound name into a **match-none**
address-book row — correct for a `permit` (permit-none), but a `deny` policy
referencing the name then **never fired**, so traffic it must block was PERMITTED
for the whole window until the first fetch succeeded (a firewall **fail-open**).
A blocked/failed first fetch (`retainForever` has nothing to retain) held that
window open indefinitely.

`SnapshotForBindings` now **omits** a binding unless **every** one of its feeds
has an installed snapshot. If **any** constituent is unready — before its first
successful fetch, an unknown/typo'd feed name, or after a hold-interval drop —
the whole binding is omitted rather than published with the ready subset or an
empty slice. A ready feed always installs ≥ 1 prefix (a zero-prefix fetch is
rejected — see below), so "no installed snapshot" is exactly `len(prefixes)==0`.
Leaving the name **unresolved** makes the policy lowering treat it as
unrepresentable (`addrRepresentable` → `__unsupported_address__` → whole-snapshot
preflight reject), so the referencing policy fails **closed** (previous-good
retained / fresh-boot default-deny) — the same action-agnostic contract `#3261`
gives an empty static book. A **persisted** feed carries its last-good snapshot
forward (`#5282`), so it still resolves to prefixes here and is still published;
the omission fires only for a binding with an unready feed.

**All-constituent readiness + static-alias taint (codex-182 residual).** The
first cut omitted a binding only when **all** its feeds were unready. Two residual
partial-deny fail-opens remained: (1) a **composite** binding unioning a ready
and an unready feed published only the ready subset — the unready feed's prefixes
were silently unmatched; and (2) when the binding name **also** exists as a
**static** address-book entry, omitting it from the overlay was not enough —
`buildAddressBookTableWithFeeds` still built the static name/ID, so a `deny`
enforced only the static subset. The fix now requires **all** constituents ready
(case 1), and the userspace `addrRepresentable` treats a **declared**
dynamic-address binding that is **absent** from the overlay as unresolved →
unrepresentable → fail-closed **even when a static alias of the same name
exists** (case 2). A third residual arm of the same class was closed in **#5753**:
a declared binding nested **inside an address-set** that also carries a static
alias of that name stayed fail-open because the recursive representability walk
(`nameRepresentability`) did not receive the binding set and resolved the static
alias instead. That walk is now threaded `cfg.Security.DynamicAddress.AddressBindings`
so the **nested** member gets the SAME declared-but-unresolved guard the top level
has — an unready binding taints the enclosing set → the `deny` fails closed
instead of narrowing to the partial static subset. A **ready** feed (present in
the overlay) and a static member with **no** declared binding of that name are
unaffected. Only the referencing security **policy** path is gated this way; NAT
rules that reference an unready feed still fall back to the static subset (out of
scope for the deny fail-open this issue names).

## Hold-interval fail mode per binding (#9689)

An explicit `hold-interval` drops a failing feed's last-good snapshot to empty,
and under #5645 the binding built on it is then **omitted**. Every policy that
references it becomes unrepresentable, and the whole snapshot is rejected, so
the previous-good snapshot stays enforced. That is the right fail direction for
a denylist, and it has three costs:

- an **allowlist** keeps permitting the addresses the feed stopped publishing;
- **later commits** are not enforced either, because every snapshot carries
  the same unrepresentable rule;
- `show security dynamic-address` reported the cleared live set while the
  last-good one was enforced.

`set security dynamic-address address-name <n> profile fail-mode drop` lets the
operator choose the other direction for a binding:

- `retain` (the default, and what an omitted leaf means) keeps the behaviour
  above;
- `drop`: once **every** unready constituent was dropped by its hold-interval,
  `SnapshotForBindings` publishes the binding with the remaining feeds'
  prefixes, possibly none. Policy lowering treats a present empty row as
  match-none (#2049), so an ordinary allowlist becomes permit-none and an
  ordinary denylist deny-none, and the rest of the snapshot is enforced. If
  that empty row is the entire effective set of a `*-address-excluded` policy
  side, the whole snapshot is refused: the excluded-side empty-set guard
  deliberately makes the rule nonmatching regardless of action (#2008), so
  publishing it could let a later permit bypass an excluded DENY. A populated
  literal or book contribution on the same side preserves normal drop behavior.

`drop` never covers a feed with **no first snapshot**, or an unknown feed name.
Those keep #5645's fail-closed omission, because nothing was ever enforced for
them to drop. `feedState.holdDropped` is what tells a hold drop from a
never-fetched feed; it is set in `recordFailure`'s drop branch and cleared by
the next successful install.

The show surface now prints the hold interval as it is applied (an omitted
`hold-interval` retains indefinitely; the 7200s default it used to print was
never enforced). It also prints `HOLD-DROPPED` or `STALE` per feed, and each
binding's fail mode and enforced state.

## Publication-debt retry — a rejected apply is retried, not swallowed (#5646)

Since #12638 the debt marker is explicit (`publishUnconfirmed`): a rejected
install or drop-apply sets it, an accepted apply clears it, and it ORs into
the publication-debt report independently of the recorded `publishedHash` —
so even a double rejection of identical recovery content keeps the retry
owed instead of reading as already-published.

The `onUpdate` callback drives the daemon to APPLY the fetched feed content to
the dataplane, and that apply can be **rejected** — a whole-snapshot preflight
reject (`#3261`/`#5645`), a compile failure, or a transient control-socket
error. Before `#5646` `installSnapshot` committed the fetched content hash and
then fired a **void** `onUpdate`, so a rejected apply left the hash committed:
every later refetch of the (still-good, still-unapplied) **identical** content
saw "unchanged hash" and **skipped** `onUpdate`. The good content then sat
un-enforced indefinitely — **publication debt** — because the provider keeps
serving the same body (hash never changes again) and the default refresh is
hourly. The intended feed/policy silently failed open until an unrelated commit
or a genuine content change happened to re-drive the apply.

The fix decouples the **installed-content** hash from the **published** hash:

- `onUpdate` now returns `error` (`func() error`). A nil return means the apply
  was **accepted**; a non-nil return means it was **rejected**. The production
  callback (`ensureFeedManager`, `daemon_feeds.go`) returns the result of
  `applyConfigResult` (an error-returning sibling of `applyConfig`).
- `feedState.publishedHash` / `hasPublished` track the hash last **confirmed
  applied**. `installSnapshot` always commits `fs.hash` to the freshly-fetched
  content (so the display/`#5282`-carry hash stays truthful), but fires
  `onUpdate` whenever the fetched content differs from `publishedHash` — **not**
  from `fs.hash`. `publishedHash` advances **only** on a nil (accepted) return.
- A **rejected** ordinary apply therefore leaves `publishedHash` stale, so the
  next identical refetch retries it on the normal refresh cadence (#5646).
- A successfully applied feed has `publishedHash == fs.hash`, so an identical
  refetch is suppressed (`needsPublish == false`) — no thrash and no busy-loop,
  preserving the `#5282` no-re-fire-on-carry-forward contract
  (`carryForwardSnapshot` inherits `publishedHash`/`hasPublished`).
- A hold-interval drop changes the desired installed state to empty. Its apply
  advances the published marker to the empty-set hash only when accepted; a
  rejected apply retains the previous marker and therefore remains publication
  debt. For hold-dropped feeds, failed-fetch retries use per-feed exponential
  backoff beginning at five seconds and capped at one hour. This bounds futile
  full applies and repeated rejection warnings when retain-mode intentionally
  refuses the whole snapshot (#12639), while changed successful content still
  publishes immediately. A successful empty apply or successful fetch clears
  the retry state. Recovery after an unconfirmed hold-drop republishes even
  identical content, because the rejected apply staged and possibly landed the
  dropped overlay.

`show security dynamic-address` distinguishes the installed snapshot hash from
the last published hash and marks pending publication as `PUBLICATION-DEBT`.
Binding status reports enforcement as indeterminate while a feed dependency has
publication debt, and policy simulators do not certify a verdict from that
unconfirmed feed content. The REST/gRPC match responses include the debt state
and feed names. Prometheus exports `xpf_feed_publication_debt{feed="..."}` as a
0/1 gauge so an alert can observe debt even when the feed has no fetch error.

## Refresh correctness & fail-safe behavior (#2050)

A fetch is treated as **successful** only when the transport read completes
without error **and** the parsed set is non-empty. On any failure the manager
applies a *retain-last-good* policy rather than installing a partial/empty set:

- **scanner errors fail the fetch.** The body is scanned with a raised
  per-line cap (`maxLineBytes`, 1 MiB); an overlong line (`bufio.ErrTooLong`)
  or a mid-stream read error returns an error. The whole read fails — a
  truncated set is never installed. `scanner.Err()` is checked after the loop.
- **body-size + entry caps bound the fetch (#3934).** The response body is
  read through an `io.LimitReader` capped at `maxFeedBodyBytes` (32 MiB) and the
  parsed set is capped at `maxFeedPrefixes` (1,048,576 entries). A body larger
  than the size cap, or one producing more than the entry cap, fails the whole
  fetch (retain last-good) rather than buffering an arbitrarily large body into
  memory or installing a partial-but-huge set. This closes a remote OOM DoS: a
  feed server (or a MITM on a plaintext-http feed) returning a huge/infinite
  body cannot exhaust daemon memory. The size cap sits well under the 64 MiB
  userspace-dp control-request cap (`MaxControlRequestBytes`, #2744) so a single
  feed cannot dominate the apply snapshot. The 30 s client timeout
  (`httpClientTimeout`) bounds a slow-loris server that dribbles bytes.
- **plaintext-http feeds are refused (#14385).** A feed URL using `http://`
  has no transport integrity and no per-feed signature/hash verification, so
  a MITM can substitute the body and have it installed as enforced policy.
  The strict compiler rejects an `http://` feed-server URL at commit, and
  `Manager.Apply` independently skips plaintext-http servers (no worker, no
  snapshot) so a leniently-loaded config still boots but its bound
  address-names stay unresolvable and fail closed (#5645). Use `https://`
  (a hostname-only server already resolves to `https://`).
- **destination policy: public only, by default (#10177/#14177/#16656).**
  Every resolved destination — an IP-literal host directly, and every DNS
  answer for a hostname — must be a public global-unicast address outside
  the special-purpose prefixes (CGNAT 100.64/10, benchmarking 198.18/15,
  NAT64/6to4/Teredo and the other transition/documentation ranges).
  Private, loopback, link-local, unspecified and non-global destinations
  are refused before any byte is sent (`feed destination resolves to a
  blocked address` in the feed's `LastError`); the whole answer set is
  refused if any member is blocked. The predicate is shared with the
  compiler (`config.FeedDestinationBlocked`), and strict commit rejects
  an IP-literal host it would refuse, naming the destination class
  (private / loopback / link-local / special-purpose / ...). Hostnames
  are not commit-gated — their answers are only knowable at fetch time.
  The explicit override is per-server config:
  `set security dynamic-address feed-server <s> allow-destination <prefix>`
  (repeatable) admits destinations inside those prefixes for that server
  only. The manager-level `SetPrivateFeedAllowlist` remains a lab/test
  escape hatch with no production caller; it is not a config knob.
- **content-based change detection, keyed off the last *published* set (#5646).**
  Prefixes are canonicalized (parsed to masked CIDR / `/32` / `/128`), deduped,
  sorted, and SHA-256 hashed. The `onUpdate` recompile callback fires whenever
  the fetched content differs from what was last **successfully applied** — a
  same-count content swap (`192.0.2.0/24` -> `198.51.100.0/24`) fires; a
  reordered but identical set does not. See "Publication-debt retry" below for
  why the trigger keys off the *published* hash, not merely the last-fetched
  hash.
- **no success stamp on a partial/errored read.** `LastFetch`/`LastSuccess`
  are stamped, and the active snapshot replaced, only on a complete successful
  fetch. A failed fetch records `LastError` and leaves the snapshot untouched.
- **zero-prefix HTTP 200 is suspect.** An HTTP-200 body that parses to zero
  usable prefixes is treated as a failure (retain last-good), so a hijacked or
  misconfigured endpoint serving an empty file cannot silently fail-open an
  enforced denylist.
- **`hold-interval` is the opt-in timed drop (default: retain forever).**
  On a fetch failure the last-good snapshot is retained from `StaleSince`.
  By default (`hold-interval` unset) it is retained **indefinitely** — it is
  never auto-dropped to empty — so a stale denylist cannot silently
  fail-open. This is the operator-chosen posture and deliberately diverges
  from Junos hold-interval-then-drop. Only when `hold-interval` is explicitly
  configured > 0 does the snapshot drop to empty after that interval elapses
  (clearing `StaleSince`/`Hash`) and fire an `onUpdate`. The drop retains an
  outstanding refused-shrink candidate (#12882): the exact refused candidate
  stays refused until acknowledged — see "Drastic-shrink protection" — so the
  expiry cannot launder a refused relaxation into an unacknowledged
  bootstrap.

  **Under the default `fail-mode retain`, the drop does NOT make enforcement see an empty set (#9527).** The
  dropped feed has no installed snapshot, so `SnapshotForBindings` omits every
  `fail-mode retain` binding built on it. Here is what follows for an enforced policy that
  references such a binding:
  - The policy lowers to `__unsupported_address__`.
  - The helper's integrity preflight rejects the WHOLE snapshot.
  - The dataplane keeps the previous-good state (fresh boot: default-deny).
  - The same holds for later commits, until the feed recovers or the reference
    is edited out.

  So under `fail-mode retain`, the last-good prefixes stay enforced, whichever way the feed is used: a
  denylist keeps DENYING them, and an allowlist keeps PERMITTING them. Only
  `show security dynamic-address`, which reads the live set, goes empty. A
  binding that no enforced policy references carries no enforcement either way.
  Retaining previous-good is #5645's default decision; to drop a binding to an
  enforced empty (or remaining-feeds) set after `hold-interval` expiry,
  configure `fail-mode drop` on that binding (see "Hold-interval fail mode per
  binding (#9689)" above).
- **an out-of-range interval falls back; it never wraps (#8597).**
  `update-interval` and `hold-interval` are bounded to
  `[1, config.MaxDurationSeconds]` by the strict schema, but the compiler
  stores them as a raw `strconv.Atoi` int and the tolerant Load /
  HA-sync ingress downgrades an out-of-range value to a warning (#1960),
  so the runtime cannot assume the bound. `time.Duration(n) *
  time.Second` overflows int64 nanoseconds past `MaxDurationSeconds` and
  the residue can be small and POSITIVE — the half a `<= 0` check cannot
  see. `feedIntervalSeconds` / `resolveHoldInterval` therefore range-check
  before the multiply and fall back (never clamp to the maximum, per the
  #6769 reasoning: a value this far out is a typo or a hostile config,
  not a request for the largest window allowed).
  The direction matters most for `hold-interval`: falling back to
  `retainForever` KEEPS a stale denylist enforced, where the wrap turned
  "retain forever" into "drop to empty after 512 nanoseconds of failure"
  — an inversion of the #2050 posture above.
- **startup is fail-closed, with bounded first-fetch retry backoff (#19281).**
  Before the first successful fetch there is no snapshot; `GetPrefixes` returns
  empty and `SnapshotForBindings` omits bindings with any unready constituent
  (#5645). While a feed has never installed a snapshot (`!hasSnapshot &&
  !holdDropped`), a failed initial fetch (e.g., boot-time DNS/DHCP/routing
  convergence, transient TLS/HTTP 5xx, or timeout) does **not** sleep for a
  full `update-interval` (default 3600 s). Instead, `refreshLoop` retries on a
  bounded exponential backoff starting at 2 s and doubling up to
  `min(60 s, update-interval)` (`2s -> 4s -> 8s -> 16s -> 32s -> 60s`), placing
  five retries within 62 s — well inside the `#9615` 2-minute commit-confirmed
  rollback preflight deferral window — while keeping the steady-state ticker
  stopped so short intervals never double-fetch. Once the first snapshot
  installs (`hasSnapshot == true`), retry backoff stops and resets, and the
  normal `update-interval` ticker governs all subsequent refreshes, hold-expiry
  drops, and `#5646` publication-debt retries. A feed whose snapshot was dropped
  by an explicit `hold-interval` (`holdDropped == true`) does not re-enter
  first-fetch backoff.
- **mixed valid/invalid bodies are observably degraded (#2993).** A body that
  mixes valid prefixes with malformed lines still installs the valid prefixes
  (a clean body is bit-identical to before), but the skipped invalid lines are
  no longer *silent*: `parseFeed` counts every malformed (non-comment, non-CIDR,
  non-IP) line and keeps a bounded sample (`maxInvalidSample`, 5).
  `FeedInfo` surfaces `InvalidLines`, `InvalidSample`, and `Degraded`
  (`InvalidLines > 0`); `show security dynamic-address` prints a `DEGRADED`
  line. A degraded install logs one `slog.Warn` on the content change (not every
  tick). This is **skip-with-count + degraded status**, not all-or-nothing: a
  provider bug that mangles one line of a denylist still enforces the rest, but
  the operator can see (and alarm on) that the installed set differs from the
  published feed instead of it reporting a clean success. The markers are
  cleared when a later clean body installs, and on a `hold-interval`
  drop-to-empty.
- **the invalid-line sample is byte-bounded, not just count-bounded (#4922).**
  The scanner admits a malformed line up to `maxLineBytes` (1 MiB), so the
  pre-#4922 code — which retained the first 5 offenders *verbatim* — let one
  feed pin ~5 MiB of garbage in memory (kept in `feedState`, deep-copied by
  `AllFeeds`) and emit multi-MB `slog.Warn` records on the degraded warning, all
  within the advertised feed limits. Each retained sample entry is now bounded
  at the retention point (in `parseFeed`, so `installSnapshot`/`AllFeeds`/the
  `slog.Warn` all inherit the bounded form): the offending line is truncated to
  its first `maxInvalidSampleBytes` (256) raw bytes, `strconv.Quote`-escaped so
  NULs / control bytes / newlines / invalid UTF-8 render as printable `\x..`
  escapes (never raw control bytes into a log or CLI show), and a truncated line
  is annotated with its **original byte length** (`… (<n> bytes total)`) so an
  operator can still triage "line was 1 MiB, starts with `<prefix>`" without
  retaining the whole thing. A short line (< the cap) is retained
  quoted-but-otherwise-intact. A per-entry ceiling (`maxInvalidSampleEntryBytes`)
  and an aggregate budget (`maxInvalidSampleTotalBytes`, the count cap × the
  per-entry cap) are the hard ceilings; the existing count bound (5) and
  changed-degraded-only logging are unchanged.

`FeedInfo` carries additive status fields (`LastSuccess`, `LastError`,
`StaleSince`, `Hash`) alongside the legacy `URL`/`Prefixes`/`LastFetch`.

## Where a credential may be placed in a feed URL (#7406)

A `feed-server` has **no credential leaf**. The entire leaf set is `url`,
`hostname`, `update-interval`, `hold-interval` and `feed-name <name> path`
(`pkg/config/schema_security.go`), so a provider's subscription key has nowhere
to go but the URL itself. This is what makes a feed different from a DDNS
provider, which always has a dedicated `config.Secret` leaf (`password`,
`api-token`, `aws-secret-key`) to hold the credential — `pkg/ddns/README.md`
tells operators to put it there, and **that advice does not transfer here**.

`FeedServer.MarshalJSON` and `FeedEntry.MarshalJSON` (#6703) run `url` and each
`path` through `config.RedactURL` on the JSON route, and `urlLeafIndices`
(#7406) does the same on the AST route behind `show configuration`, the gRPC
config RPCs and the REST config reads. Between them, every placement
`RedactURL` understands is covered on every config-read surface:

    https://feeds.example.com/list.txt?token=SECRET  ->  ...?<redacted>
    https://user:SECRET@feeds.example.com/list.txt   ->  https://<redacted>@...
    https://feeds.example.com/list.txt#SECRET        ->  ...#<redacted>

A key that **is** a host label or a path segment is rendered **verbatim**:

    https://SECRET.feeds.example.com/list.txt        <-- rendered verbatim
    https://feeds.example.com/SECRET/list.txt        <-- rendered verbatim

(the `hostname` leaf is the first case). This is not a redactor bug.
`https://SECRET.feeds.example/l.txt` and `https://cdn.feeds.example/l.txt` are
indistinguishable strings, so any rule that hides the first hides the host and
path of every feed — the diagnostic payload that makes a redacted URL worth
printing at all.

**Operator consequence:** if a feed provider keys on a hostname label or a path
segment, that key is visible to anyone who can read the configuration (`show
configuration`, `GET /api/v1/config`, `show security dynamic-address`) and no
placement avoids it. Treat such a configuration as sensitive. Where the
provider offers a query-string or userinfo form, prefer it — those are redacted.

## Callers

`pkg/daemon` (compile-cycle integration), `pkg/grpcapi` (status queries).

## Dependencies

`pkg/config` only.

## Gotchas

- HTTP client timeout is 30 s (`httpClientTimeout`, slow-loris protection).
  Timeouts log a warning but do not stop the manager — the next refresh tick
  retries.
- Multiple feeds can share a server; each feed's path is appended to the
  base URL. A per-feed `path` must be a plain relative path tail: an
  unparseable value, a `//host/...` network-path, or a `scheme:...` /
  absolute-URL form is rejected at strict commit and registers no feed
  at runtime (#14723) — it never falls back to fetching the base URL.
  Percent-escapes such as `%2F` are preserved in the requested URI.
- Default refresh interval is 1 hour; the Junos config can override via
  `update-interval`. Failed initial fetches before the first snapshot installs
  retry with exponential backoff (`2s -> 4s -> 8s -> 16s -> 32s -> 60s`, capped
  at `min(60s, update-interval)`, #19281) and switch to `update-interval` once
  the first snapshot installs.
- Feed bodies are parsed line-by-line, one CIDR per line. An optional leading
  UTF-8 BOM on line 1 is stripped, and full-line comment lines (`#`, `//`, `;`)
  and blanks are skipped silently (#19378). A malformed non-comment line
  is skipped but **counted** (`InvalidLines`/`InvalidSample`, marks the feed
  `Degraded`, #2993) — it is no longer a silent drop. Each `InvalidSample`
  entry is a byte-bounded, `strconv.Quote`-escaped prefix (≤
  `maxInvalidSampleBytes` raw bytes) plus the original byte length, NOT the
  verbatim line (#4922) — so a hostile provider serving near-1-MiB malformed
  lines cannot pin megabytes in memory or emit multi-MB log records. A
  *scanner-level* error (overlong line / read error) is NOT skipped: it fails
  the whole fetch (retain last-good).
- A successful fetch always replaces the snapshot and stamps success, but
  the `onUpdate` recompile fires only when the canonical content hash differs
  from the last **successfully-applied** set — not on every fetch, not merely on
  a count change, and (per #5646) not suppressed by a prior **rejected** apply of
  the same content (which is retried on the next refetch). See "Publication-debt
  retry" above.
- **Feed size vs. the dataplane control-socket cap (#2744 / #3934):** feed
  prefixes are carried inline as CIDR text in the userspace-dp `apply_snapshot`
  (`buildAddressBookTableWithFeeds`, `pkg/dataplane/userspace/policies.go`).
  Each feed is now bounded at fetch time by BOTH a total body-size cap
  (`maxFeedBodyBytes`, 32 MiB) and a total-entry cap (`maxFeedPrefixes`,
  1,048,576) (#3934), so a single feed can no longer buffer an unbounded body
  or dominate the serialized snapshot. The control socket separately caps a
  single request at `MaxControlRequestBytes` (64 MiB, in lockstep with the Rust
  `MAX_CONTROL_REQUEST_BYTES`); at ~45 B per IPv6 CIDR that covers ~1.4M
  prefixes. The per-feed 32 MiB body cap keeps a single feed's serialized
  contribution comfortably under that ceiling. A snapshot past the control cap
  is still surfaced as a config error at apply time (Go pre-flight in
  `pkg/dataplane/userspace/process.go`) rather than silently rejected by the
  helper after commit.

## Whole-address-space coverage is refused (#9248, #10711)

`parseFeed` refuses a line whose CANONICAL prefix -- the string that would be
installed -- is the whole IPv4 or IPv6 address space: `0.0.0.0/0`, `::/0`, and
mapped forms such as `::ffff:0:0/96`, which renders as `0.0.0.0/0`. Feed prefixes become the address set a policy MATCHES
(`pkg/dataplane/userspace` `policies_lower.go` / `policies_addrbook.go`), so a
single default-route line in content this box does not author would turn every
policy on that dynamic address into "match anything": a permit fails open and a
deny drops everything.

After parsing, `parseFeed` checks the assembled, deduplicated prefix set. If its
union covers all of IPv4 or all of IPv6 -- for example, `0.0.0.0/1` plus
`128.0.0.0/1`, or `::/1` plus `8000::/1` -- the entire fetch fails with a
whole-address-space refusal. This prevents a provider from splitting a
match-anything range across entries. The existing last-good/hold-interval
failure handling applies; the rejected set is not installed.

- When a response includes usable prefixes beside an explicit `/0` entry, that
  entry is counted and sampled like a malformed line (`InvalidLines`,
  `InvalidSample` with a `default route refused:` prefix), so the installed
  feed reports `Degraded` instead of a clean success.
- A feed whose ONLY entries were refused default routes fails its fetch with a
  reason that names them ("whole-address-space entries are refused"). That is
  a fetch FAILURE, not a degraded install: it shows in `LastError`, while
  `Degraded`, `InvalidLines` and `InvalidSample` keep describing the last-good
  snapshot still enforced -- a clean last-good feed keeps reading
  `Degraded=false`. The feed's existing failure handling applies: the last-good set stays enforced
  until that handling's own hold-interval expiry drops it, as for any failing
  feed.
- A narrower-prefix union that covers a complete address family rejects the
  entire fetch. Large but partial unions remain valid.
- No prefix-length floor is imposed: short real prefixes still install --
  bogon lists carry `224.0.0.0/3`-shaped entries -- if the overall set is
  partial.
