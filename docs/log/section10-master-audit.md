# Section 10 Composed-Master Integration Audit Polish

## Timestamp

2026-12-13T20:47:00Z

## Action

Reconciled all 8 composed-`master` integration audit categories on top of `#19576` (`68e69a021c`, `ProtocolVersion = 90`) without modifying `ProtocolVersion` or `ConfigSnapshot` fields:

1. **`gofmt` Hygiene**:
   - Formatted `pkg/config/schema_refs.go`, `pkg/dataplane/userspace/host_screen_16009_test.go`, `pkg/dataplane/userspace/host_screen_drop_16009_test.go`, and `pkg/frr/bgp_ipv4_deactivate_11374_test.go` so `gofmt -l cmd pkg internal` is empty.
2. **`pkg/docsref` Canonical Docs & Citations**:
   - Added `cmd/trafficgen/`, `pkg/testutil/`, and `pkg/trafficgen/` rows to `docs/architecture.md` (`## Code layout`).
   - Disambiguated 3 dangling bare-filename citations to real repo-relative paths: `docs/engineering-style.md` (`userspace-dp/build.rs`), `pkg/dhcpserver/README.md` (`pkg/ddns/backend.go`), and `pkg/grpcapi/README.md` (`pkg/authz/client.go`).
   - Removed the resolved `docs/userspace-capture-plan.md	capture.rs` row from `pkg/docsref/testdata/known_dangling_source.txt`.
3. **`pkg/durationaudit` (`#8642` Overflow Census)**:
   - Bounded config-driven duration multiplies via `config.MillisToDuration` / `config.SecondsToDuration` in `pkg/daemon/daemon_bmp_forwarding.go` (BMP `Settle`/`Expiry`/`Idle`, removing unused `time` import), `pkg/daemon/daemon_geoip.go` (GeoIP `AutoUpdate.Interval`), and `pkg/flowexport/manager.go` (`defaultTemplateContext`).
   - Removed the redundant `time.Duration(...)` cast on the untyped constant `RateSecondSamples` in `pkg/api/rates.go`.
   - Recorded audited `uint32` RFC 6887 lifetime verdicts (max ~136y < `MaxDurationSeconds`) for `pkg/pcp/ha_sync.go` (2 sites) and `pkg/pcp/server.go` (2 sites), and updated `pkg/ra/sender.go` pinned count `7 -> 5` after `clampRAHeaderMillis` absorbed two header-millis multiplies.
4. **`pkg/refactoraudit` Parity & `#15255`**:
   - Added missing file-table rows in `userspace-dp/src/afxdp/worker/README.md` (`loop_body/cpu_sat.rs`) and `userspace-dp/src/afxdp/types/README.md` (`cos_recent_flows.rs`, `counter_shard.rs`, `epoch_arc_swap.rs`, `forwarding_active_rgs.rs`, `prepared_recycle_table.rs`, `shared_cos_lease/exact_fair.rs`, `shared_cos_lease/root_fair.rs`, `shared_cos_lease/surplus_bypass.rs`).
   - Changed `Self::with_row_a()` to `Fixture::with_row_a()` in `userspace-dp/src/afxdp/tests_flow_cache_incarnation_19173.rs` so the `#15255` reference resolver recognizes the inherent helper call without weakening the detector.
5. **`pkg/grpcapi` Fabric Secret Audit (`#6532`)**:
   - Updated `interceptorSrc` in `pkg/grpcapi/server_fabric_secret_render_6532_test.go` from `server.go` to `server_fabric_allowlist.go` (where `#19584` relocated `fabricAllowlistUnaryInterceptor` and `fabricAllowlistStreamInterceptor`).
6. **`pkg/dataplane/userspace` & `pkg/api` Composed-Master Parity**:
   - Added `WireFixed12Bytes` (`json.Marshaler` / `json.Unmarshaler` emitting/validating 12-element numeric JSON arrays matching Rust `[u8; 12]`) in `pkg/dataplane/userspace/wire_uint8list.go` with unit tests in `wire_uint8list_test.go`, and wrapped `Nonce` on `PCPPinControlRequest`, `PCPUnpinControlRequest`, and `PCPSyncWire` (`protocol_pcp.go`, `pkg/daemon/daemon_pcp.go`, `pkg/daemon/daemon_pcp_19582_test.go`) to satisfy `TestNoRawUint8SliceWireFields` with byte-identical wire JSON.
   - Updated `TestReadInterfaceCountersRealErrorsNotSentinel19503/helper_status_stale` for `#19492`'s answered-vs-published status split (verifying `noteAnsweredStatus` alone stays stale while `notePublishedStatus` clears staleness).
   - Aligned `portMirroringOutputRefDefined` (`pkg/config/compiler_validate_strict_observability.go`) and the `#19485` parity tests (`pkg/config/port_mirroring_output_rate_19485_test.go`, `pkg/dataplane/userspace/mirror_output_parity_19485_test.go`) with `#19339`'s `ResolveKernelIfNameWith` implicit `.0` collapse on unitless interface-level tunnels, while keeping non-zero unitless tunnel refs (`gr-0/0/0.1`) rejected at both commit and runtime.
   - Updated `TestNAT64WildcardPoisonSnapshotShape16873` to set `DNSUnresolved: true` on `dns-clients` so the fixture models cold/unresolved poisoned DNS rather than `#19445`'s non-poisoned authoritative-empty NXDOMAIN/NODATA state.
   - Exempted `MPLS` in `TestFullBuilderPopulatesEverySnapshotField` (`pkg/dataplane/userspace/snapshot_policy_invariant_test.go`) and updated per-pool metric count assertions `18 -> 28` in `pkg/api/metrics_test.go` for `#19581`'s 10 CGNAT/PBA pool metrics.
7. **`pkg/config` Ratchets**:
   - Defined `routing-instances RI` in `TestNATSourcePoolPackedRun8939` (`pkg/config/sampling_natpool_8939_test.go`) for `#19581`'s strict pool `routing-instance` check.
   - Reconciled `TestDepth2UnadmittedPopulation8929` (`39 -> 41`), audited and recorded the 7 new multisite admissions (`application {destination-port,protocol}`, `match {application-category,dynamic-application}`, `mpls {interface,label-route,label-switched-path}`) plus 2 policy-`then` count updates (`then forwarding-class` 6 -> 8, `then routing-instance` 4 -> 6) in `pkg/config/testdata/multisite_admissions_8921.txt`, and reconciled `TestUnsplittablePairRatchet8880` (`wantArgs2: 102 -> 105`, `wantArgs1: 458 -> 464`).
8. **`userspace-dp` Rust Censuses**:
   - Gated the test-only `forward_across_loopback_chain` helper and its support items in `userspace-dp/src/afxdp/loopback_pair.rs` with `#[cfg(test)]`, verified HA judgment/read-only safety of all 7 newly added raw FIB lookup sites (including `#19576`'s 2 VXLAN underlay lookups in `poll_descriptor/vxlan_stage.rs`), and classified all 7 in `userspace-dp/src/afxdp/raw_lookup_census_19171.rs` and `docs/log/19171.md`.
   - Renamed `stageprofile_rejects_invalid_config_and_oversized_frames` -> `stageprofile_rejects_invalid_config_and_oversized_pkts` in `userspace-dp/src/bin/stageprofile.rs` and registered the 32 new `xpf-userspace-dp` family tests in sorted order in `userspace-dp/debug-leg.tests`.

## File(s)

- `docs/architecture.md`
- `docs/engineering-style.md`
- `docs/log/19171.md`
- `docs/log/section10-master-audit.md`
- `pkg/api/metrics_test.go`
- `pkg/api/rates.go`
- `pkg/config/compiler_validate_strict_observability.go`
- `pkg/config/elision_admissions_8879_test.go`
- `pkg/config/port_mirroring_output_rate_19485_test.go`
- `pkg/config/sampling_natpool_8939_test.go`
- `pkg/config/schema_refs.go`
- `pkg/config/testdata/multisite_admissions_8921.txt`
- `pkg/config/unsplittable_pairs_ratchet_8880_test.go`
- `pkg/daemon/daemon_bmp_forwarding.go`
- `pkg/daemon/daemon_geoip.go`
- `pkg/daemon/daemon_pcp.go`
- `pkg/daemon/daemon_pcp_19582_test.go`
- `pkg/dataplane/userspace/host_screen_16009_test.go`
- `pkg/dataplane/userspace/host_screen_drop_16009_test.go`
- `pkg/dataplane/userspace/interface_counters_not_applicable_19503_test.go`
- `pkg/dataplane/userspace/mirror_output_parity_19485_test.go`
- `pkg/dataplane/userspace/nat64_src_shadow_16873_test.go`
- `pkg/dataplane/userspace/protocol_pcp.go`
- `pkg/dataplane/userspace/snapshot_policy_invariant_test.go`
- `pkg/dataplane/userspace/wire_uint8list.go`
- `pkg/dataplane/userspace/wire_uint8list_test.go`
- `pkg/dhcpserver/README.md`
- `pkg/docsref/testdata/known_dangling_source.txt`
- `pkg/durationaudit/duration_overflow_census_8642_test.go`
- `pkg/flowexport/manager.go`
- `pkg/frr/bgp_ipv4_deactivate_11374_test.go`
- `pkg/grpcapi/README.md`
- `pkg/grpcapi/server_fabric_secret_render_6532_test.go`
- `userspace-dp/debug-leg.tests`
- `userspace-dp/src/afxdp/loopback_pair.rs`
- `userspace-dp/src/afxdp/raw_lookup_census_19171.rs`
- `userspace-dp/src/afxdp/tests_flow_cache_incarnation_19173.rs`
- `userspace-dp/src/afxdp/types/README.md`
- `userspace-dp/src/afxdp/worker/README.md`
- `userspace-dp/src/bin/stageprofile.rs`

## Validation

All Go, Rust, and census gates ran on `tcp:xpf-testrunner` via `scripts/vm-test-run.sh --with-git` (`paused-for=0s`):

- `gofmt -l cmd pkg internal` — clean (empty).
- `go test -count=1 ./pkg/docsref/...` — **PASS** (`6.553s`).
- `go test -count=1 ./pkg/durationaudit/...` — **PASS** (`0.573s`).
- `go test -count=1 ./pkg/refactoraudit/...` — **PASS** (`pkg/refactoraudit 13.283s`, `structaudit 0.002s`).
- `go test -timeout 20m -count=1 ./pkg/grpcapi/...` — **PASS** (`79.918s`; fabric secret audit re-verified `0.705s`).
- `go test -timeout 20m -count=1 ./pkg/api/...` — **PASS** (`90.363s`).
- `scripts/testguard-run.sh go test -timeout 30m -count=1 ./pkg/dataplane/userspace/...` — **PASS** (`201.450s`, `format 0.013s`).
- `go test -count=1 ./pkg/config -run "TestNATSourcePoolPackedRun8939|TestDepth2UnadmittedPopulation8929|TestMultisite.*8921|TestUnsplittablePairRatchet8880|TestPortMirroring.*19485"` — **PASS** (`1.072s`).
- `scripts/testguard-run.sh go test -count=1 ./pkg/daemon -run "BMP|ForwardingGroup|GeoIP|PCP|19579|19582|19584"` — **PASS** (`0.043s`).
- `go test -count=1 ./pkg/pcp/...` — **PASS** (`0.002s`); `scripts/testguard-run.sh go test -count=1 -skip "8163" ./pkg/flowexport/...` — **PASS** (`0.743s`).
- Rust `dp-cargo.sh test --manifest-path userspace-dp/Cargo.toml --bin xpf-userspace-dp` (`raw_lookup_census_19171`, `wire_fixture_completeness_16132`, `tests_flow_cache_incarnation_19173`, `tests_routing_dataplane_parity_19587`) and `--bin stageprofile` — **ALL PASS**.
- `userspace-dp/build_support/dp-cargo.sh --exec python3 scripts/debug-leg-census.py --manifest userspace-dp/Cargo.toml` — **PASS** (`OK 23 targets; listed=12294; ignored=35; F=5224; X=12; F∩R=5212; A=4934; E=278; candidate_argv=470065 B`).
- `python3 scripts/rust-source-census-13961.py userspace-dp/src` — **PASS** (`1210 files reachable from 4 crate roots`).
- `make check-userspace-dt-needed` — **PASS** (`DT_NEEDED: libgcc_s.so.1, libm.so.6, libc.so.6, ld-linux-x86-64.so.2`).
- `python3 scripts/close_keyword_lint.py --commits origin/master..HEAD` and `XPF_AUDIT_BASE_REF=origin/master bash scripts/refactoring-audit-touched.sh` — **PASS**.

## Risk

- Low. `ProtocolVersion` (`90`) and `ConfigSnapshot` wire layout are untouched (`WireFixed12Bytes` serializes identically to `[12]uint8` as a 12-element numeric JSON array, verified by both Go and Rust `wire_fixture_completeness_16132`).
- `portMirroringOutputRefDefined` now admits implicit `.0` on unitless interface-level tunnels with a source or WireGuard mode to match `#19339`'s `ResolveKernelIfNameWith`, restoring 1:1 strict-commit / runtime parity while continuing to reject non-zero units (`gr-0/0/0.1`).
- Pre-existing unrelated follow-ups observed during full-package sweeps (left out of this targeted audit commit): 24 cross-feature schema censuses in full `pkg/config` from `#19577-#19589`/`#19562`, plus `#19484` address-keyed `flow-server` merge collisions in `pkg/daemon`'s dual-collector `127.0.0.1` test fixtures (`16742`/`16303`) and `testguard-run.sh` userns `/etc/ssh/ssh_config.d` permissions on `TestScpArchiveTransfer19264RealOpenSSHStalledTCPBounded`.
