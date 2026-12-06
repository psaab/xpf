# Dataplane Firewall Validation: Agentic Feature & Wire Verification Specification

## 1. Purpose
This specification defines an agentic validation harness for the `xpf` firewall dataplane. While the repository carries 5,225 in-process unit tests proving that isolated functions (e.g. `evaluate_policy`) compute correct verdicts in memory, unit tests structurally cannot prove that a live daemon configured through CLI/REST enforces those verdicts on the wire. This harness enables autonomous agents to drive deterministic, falsifiable verification on running systems, producing definitive `PASS`, `FAIL`, or `VOID` verdicts recorded directly in `test/results/ledger.d` via `test/incus/harness-result.sh` (#8332).

## 2. Oracle Hierarchy (normative — resolves all row disputes)
1. **Wire pcap is the sole transit oracle.** A permit/deny verdict is decided only by frames observed peer-side. DUT counters (`ReadGlobalCounter` family) are corroborating evidence, never the verdict.
2. **Capture-liveness control is mandatory, and must be a NEAR MISS of the probe.** Every capture window MUST interleave a known-permitted control flow that is required to appear in the same pcap. The control MUST match the probe in address family, capture interface, direction, and admission by the capture filter, differing only in the field the policy under test keys on. A control that differs in any other dimension proves only that `tcpdump` is alive, not that the probe's path is capture-visible: an IPv4 control under an `ip` filter is silent about an IPv6 probe, and a tcp/80 control under a `tcp dst port 80` filter cannot see a tcp/8080 leak — in both cases a total policy bypass reads as 100% drop. Where the probe's own path carries no permit rule by construction (`wire_policy_deny`), the control MUST traverse the same ingress->egress interface pair under a narrow permit rule that belongs to the row's fixture and is asserted installed before the run; a control on any other path cannot witness that path at all. A deny row whose control flow is missing is `VOID: capture-blind`, never `PASS`. A dead tcpdump must be indistinguishable from no test having run.
3. **Minimum-N.** Drop assertions require >= 1,000 probe frames; loss assertions require >= 10,000 frames across at least two frame sizes (64 B and 1400 B). Percentages below these floors are `VOID: under-sampled`.

**Positive-leak precedence.** After numeric/shape validity, any peer-side
observation of a prohibited frame or exposed host-inbound response MUST produce
`FAIL` before offered-floor or capture-liveness gating, even when the leg is
under-sampled or its near-miss control is missing. This is the exception to
item 2's capture-blind `VOID`: floors and controls govern only whether an
absence can be interpreted; they cannot erase observed breakage. An
under-sampled leg with no positive breakage remains `VOID`.
4. **Payload integrity.** Count-based assertions MUST also validate L3/L4 checksums and (for NAT/tunnel rows) address/port rewrite correctness on sampled frames. A rewrite with a broken checksum is `FAIL`, not a pass with loss.

## 3. Feature Validation Matrix
The primary deliverable is out-of-process wire verification across live Incus endpoints (`trust-host`, `untrust-host`, `dmz-host`). Every row requires positive execution evidence before checking invariants and defines an explicit observable failure. Unless noted, all rows run under the §2 oracle rules with the §8 flake policy. **Environment:** a row runs on the standalone DUT unless its Feature cell marks it *(cluster)* — the two-node chassis cluster of §6 — or *(peer fixture)*, meaning it additionally needs a tunnel peer that §6's standalone provisioning does not create. A row whose environment is absent is `VOID` with reason `no-prober`; it is never `PASS` and never `FAIL`.

| Feature | Running System Exercise | Wire / Dataplane Assertion | What It Reports When Broken | Ledger Gate |
|---|---|---|---|---|
| **Zone Policy (Deny)** | Ingress probe on untrust (`10.0.2.102`) targeting trust (`10.0.1.102`) without permit rule | 100% frame drop on wire (>= 1,000 frames); liveness control flow captured | `FAIL: policy_leak (traffic transited without rule)` | `wire_policy_deny` |
| **Zone Policy (Permit)** | Ingress probe on trust targeting untrust matching explicit permit rule | 0% loss (>= 10,000 frames); bidirectional session created | `FAIL: policy_drop (permitted flow dropped)` | `wire_policy_permit` |
| **Zone Matrix** | All ordered zone pairs (trust↔untrust, trust↔dmz, untrust↔dmz, each direction) under both default-deny and default-permit | Per-cell wire verdict matches configured policy; default-policy cells verified, not assumed | `FAIL: zone_cell_violation (<from>-><to>)` | `wire_zone_matrix` |
| **Application Match (Permit+Deny Twin)** | Policy permitting only `junos-http` (tcp/80): probe tcp/80 (must pass) AND tcp/8080 (must drop); repeat for one UDP application | Permit twin 0% loss; deny twin 100% drop on wire (regression shape for the protocol-only widening class) | `FAIL: appmatch_widen (deny twin transited)` or `FAIL: appmatch_drop` | `wire_appmatch_twins` |
| **Host-Inbound (Deny)** | From untrust: probe DUT SSH/HTTPS/gRPC-management ports | 100% drop on wire; no management handshake completes | `FAIL: hostinbound_exposed (<port> answered from untrust)` | `wire_hostinbound_deny` |
| **Host-Inbound (Permit)** | From trust: probe DUT SSH port | Handshake completes; session establishes | `FAIL: hostinbound_drop (management unreachable from trust)` | `wire_hostinbound_permit` |
| **Source NAT (Pool)** | Stateful TCP from trust via dedicated pool `172.16.50.200/32` (#8329) | Source rewritten to pool VIP; unique non-colliding L4 ports; return path intact; checksums valid | `FAIL: snat_untranslated` or `FAIL: snat_collision` | `wire_nat_snat` |
| **Source NAT (Bypass)** | Rule with `then source-nat off` alongside pool rules | Bypassed flow egresses with original source; pool rules still translate (no cross-contamination) | `FAIL: snat_bypass_leak` or `FAIL: snat_bypass_overnat` | `wire_nat_bypass` |
| **Destination NAT** | External ingress targeting VIP `10.0.2.10` port 8080 | Destination rewritten to DMZ host `10.0.30.101`; session conntrack armed; checksums valid | `FAIL: dnat_untranslated (VIP drop or un-NAT transit)` | `wire_nat_dnat` |
| **IPv6 Dual-Stack Transit** | Ingress IPv6 probe on trust targeting untrust (`2001:559:8585:bf02::102`) | 0% loss; bidirectional IPv6 flow conntrack entry established | `FAIL: ipv6_transit_drop (IPv6 transit unreachable)` | `wire_ipv6_transit` |
| **Stateless Screens** | Named vectors at configured rates: SYN flood, ICMP sweep, IP spoofing, teardrop/overlapping fragments | `GlobalCtrScreenDrops` increments (corroboration); zero frame emergence on protected zone (verdict) | `FAIL: screen_leak (<vector> bypassed)` | `wire_screen_drop` |
| **Tunnels (WG/GRE)** *(peer fixture)* | Encapsulated packet transit across `wg0` or `gre0`; negative: wrong key/SPI and spoofed outer headers must NOT emerge | Payload emerges decapped/decrypted with intact inner checksums; negative cases 100% dropped | `FAIL: tunnel_transit_fail` or `FAIL: tunnel_spoof_emerged` | `wire_tunnel_transit` |
| **CoS & Pacing** *(cluster)* | Concurrent high-priority (voice, DSCP EF, ≥10k pps) and best-effort elephants (calibration per §7) | p99 voice latency within calibrated floor; best-effort throttles under contention; no corruption | `FAIL: cos_starvation (best-effort HoL blocking)` | `wire_cos_fairness` |
| **HA Failover** *(cluster)* | Kill/isolate primary under steady permitted flow | VIP answers from exactly one node within the calibrated window (GARP watch from both sides); established TCP survives; no dual-primary second GARP source | `FAIL: ha_dual_primary` or `FAIL: ha_session_drop` or `FAIL: ha_failover_timeout` | `wire_ha_failover` |
| **Conntrack Lifecycle** | Session open → idle past timeout → re-probe; mid-stream pickup attempt; ICMP-error relay for an open flow | Expiry drops and evicts; mid-stream without SYN drops; related ICMP relayed, unrelated dropped | `FAIL: conntrack_stale` or `FAIL: conntrack_midstream_leak` or `FAIL: conntrack_icmp_mishandle` | `wire_conntrack_lifecycle` |
| **Routing-Instance Separation (Deny + Populated-RI Positive)** | VRF-scoped probe toward a prefix leaked only into another table (rib-group / next-table / VRF-miss shape) with no permit path; then the same steered tuple with the RI populated by a test-owned GRE member and an exact /32 static route, and again after removing only that route | Miss: 100% frame drop on wire (>= 1,000 frames); near-miss control in the leaking table captured in the same window. Populated (#11416, IPv4/UDP shape): steered tuple MUST reach the peer GRE-encapsulated through the RI member (>= 1,000 observed of >= 1,500 offered, same-window near-miss control observed); after deleting only the RI route the tuple MUST stop in any form (GRE or plain). | `FAIL: routing_separation_leak (VRF miss transited another table)` / `FAIL: populated-RI positive leg (over-deny or route-removal ineffective)` | `wire_routing_separation` |

The Routing-Instance Separation row is exercised by `test-wire-routing-separation`
(`--gate wire_routing_separation --adapter wire-gate`); its hermetic 9420/9819
netns cells run in `make selftest` via #9812. The #11416 populated-RI positive
leg covers only the existing IPv4/UDP shape; the IPv6 twin, TCP, and
return-path legs stay blocked on the maintainer ruling recorded in #11416
(HA-safe config-write environment, options A/B/C). The populated GRE member
lives in its own test-owned `wire-vrf` zone (with a dedicated lan->wire-vrf
permit and interface-SNAT pair, mirroring lan->sfmix): placing it in the
existing `wan` zone — which also carries MAIN-context reth0.50/.80 — makes
the zone span two routing contexts and the #11061 strict validator rejects
the commit, as the 2026-10-16 live attempt showed. Per #19548, the gate sizes
its per-leg bursts to match the §2/§3 floors out of the box: the deny legs
(`P` empty-RI miss and `D` route-removed) default to `PROBE_BURST=1000`
(`WIRE_DROP_FLOOR`) with `CONTROL_BURST=1500`, while the populated-RI positive
leg (`R`) defaults to `POPULATED_PROBE_BURST=1500` (`WIRE_LIVENESS_OFFERED`)
interleaved with `POPULATED_CONTROL_BURST=1600` (`WIRE_LIVENESS_OFFERED +
NEAR_MISS_TAIL_SIZE`) so the populated leg clears `WIRE_LIVENESS_OFFERED`,
satisfies `wire_routing_probe.py`'s 100-frame interleave tail floor, and keeps
the over-deny `FAIL` verdict reachable under default `make
test-wire-routing-separation` invocations.


## 4. Adversarial Fault Injection & Landing Witnesses
Only faults with an observable *landing witness* are admitted. Invariants are evaluated strictly after the fault is proven to have landed. Fault rows run under §2 oracles and §6 isolation.

- **Live Link Carrier Flap:**
  - *Fault & Landing Witness:* `ip link set dev ge-0-0-0 down` (live vSRX name, `linksetup.go:51`). Witness: `ip link show dev ge-0-0-0` reports `NO-CARRIER` AND iperf3 throughput drops to 0 Gbit/s.
  - *Recovery Assertion:* `ip link set dev ge-0-0-0 up` restores >=80% baseline within 3s without NAPI stall (#1961). Memory check: `UmemInflightFrames` in `show system buffers` returns to baseline (+/- 4 frames) without descriptor leaks. (Thresholds per §7 calibration; current values are seeded, not normative.)
  - *VOID Condition:* Device missing, or baseline traffic is 0 before fault. Emits ledger gate: `fault_carrier_flap`.
- **Single-IP NAT Saturation:**
  - *Fault & Landing Witness:* 64,512 concurrent stateful flows driven via pool `172.16.50.200/32`. Witness: active sessions reach 64,512.
  - *Saturation Assertion:* Flow 64,513 dropped cleanly with `GlobalCtrNATAllocFail` increment and zero daemon crash (#68 fail-closed). Ceasing traffic reclaims all 64,512 ports within the calibrated reclaim window.
  - *VOID Condition:* Pool quarantined (`pool_unusable`) or active flows < 1,000. Emits ledger gate: `fault_nat_exhaustion`.

*Existing Owned Chaos Pointers (do not re-specify):*
Daemon crash fail-closed (#68): `test/incus/test-ha-crash.sh` Phase 2. Supervisor respawn: `pkg/dataplane/userspace/process_supervisor.go`. High-churn conntrack eviction: `test/incus/cold-path-flooder --cohort=bounded`. Cluster boot overlap (10-15s accepted window, no fencing): `pkg/cluster/README.md:3383`, `test/incus/test-double-failover.sh`. Private RG election: `test/incus/test-private-rg.sh`. Asymmetric routing: `test/incus/test-active-active.sh`. PMTUD reflection: `userspace-dp/src/afxdp/icmp_ptb.rs`.

## 5. Cross-Surface Parity
- **The Platform Reality:** On native/zero-copy XDP, packets are processed before `sk_buff` allocation (`docs/phases.md:3007`, `docs/log/7770.md:36`). Capturing on DUT or peer firewall interfaces yields frame drops (`docs/testing.md:427`). Capture MUST be performed **peer-side** on endpoint containers (`trust-host` / `untrust-host`).
- **Telemetry Parity:** CLI (`cli_show_flow.go`), gRPC (`server_show_flow.go`), REST (`api.go`), and Prometheus (`metrics_counters.go:390`) all read the same `ReadGlobalCounter(idx)` source. Parity compares **Wire Truth** (peer pcap received count) against **Control Presentation** (`GlobalCtrTxPackets` via domain socket `/run/xpf/dataplane.sock`). Divergence > +/- 1% (calibrated per §7) emits `FAIL: counter_divergence`.
- **Anti-Ghosting (#7473, #8334):** A rule naming an uninstalled pool must explicitly report `NOT INSTALLED / missing_pool`, never active with 0 hits. Hit-count is not used for transit validation (`docs/testing.md:425` / #7770). Ledger gate: `parity_wire_vs_control`.

## 6. Grounded Infrastructure & Tooling
- **Deterministic Provisioning (standalone DUT):** `test/incus/setup.sh init` creates the Layer 2 bridges (`xpf-trust`, `xpf-untrust`, `xpf-dmz`) and profiles; `test/incus/setup.sh create-vm` launches the DUT and enforces DUT isolation via `assert_sole_dataplane_owner()` (#1992/#1961). There is no `up` subcommand. The endpoint containers (`trust-host`, `untrust-host`, `dmz-host`) are pre-existing lab fixtures that no in-tree script creates — a row MUST assert the endpoints it needs are present and emit `VOID` with reason `no-prober` if they are not, rather than reading their absence as a drop.
- **Cluster Environment:** rows marked *(cluster)* in §3 do not run on the standalone DUT. They run on the two-node chassis cluster brought up by `test/incus/cluster-setup.sh init` then `create` under `BPFRX_CLUSTER_ENV=test/incus/loss-userspace-cluster.env` (the Makefile `cluster-*` aliases pass that env by default), and they hold the cluster mutex below for the whole row. A *(cluster)* row attempted on the standalone DUT is `VOID` with reason `no-prober`, never `FAIL`.
- **Cluster Mutex:** Destructive runs serialize under flock `/var/worktrees/.cache/tmpdir/xpf-cluster.lock` via `test/incus/cluster-cell.sh` (#1875/#4020).
- **Ledger Recording:** Gate executions record structured envelopes in `test/results/ledger.d` using `test/incus/harness-result.sh run` (#8332). The recorder version is pinned per run and recorded in the envelope; hypotheses are pre-registered before execution (no result-shopping).
- **Census Enforcement:** Every harness must classify as `reached` under `make harness-census` (#8330).
- **Owed Benchmark:** Connection-rate CPS ceiling is measured by `test/incus/newflow-ceiling-harness.sh` using in-tree `newflow-gen` (#4800) and `newflow_ceiling_analyze.py`.
- **Isolation & Safety:** Every row runs DUT health pre/post checks, restores the environment to the provisioned baseline afterwards (no state bleed between rows), and enforces a per-row timeout after which the run is `VOID: row_timeout` and the DUT is re-provisioned. A watchdog kills runaway generators; destructive rows never run without the cluster mutex held.

## 7. Calibration (normative — no magic numbers)
Seeded thresholds in §3–§5 (80%/3s, ±1%, ±4 frames, reclaim windows, CoS floors) are NOT normative until calibrated. Calibration procedure: run each row 30 times against a known-good build on the reference environment, record median/p99, and set the gate at a bound the calibration run clears with margin while a deliberately-broken build (fault-injected control) fails. Calibration data and the breaking-build control are checked in alongside the gate. A gate that flakes more than 1 in 30 calibration runs is `VOID: uncalibrated` until fixed — thresholds are never loosened to clear flakes.

## 8. Flake Policy, VOID Discipline & CI
- **Retries:** at most 2-of-3 attempts; ALL attempts are ledgered, including passes. Retry-until-pass is forbidden.
- **VOID taxonomy (required field):** every VOID MUST carry a `void_reason` slug — the field `test/incus/harness-result.sh` already enforces via `--void-reason` (it refuses a VOID without one and refuses a non-VOID with one). Each slug belongs to exactly one class. **env** (broken or absent lab): `env-void`, `row-timeout` (§6), `no-prober` (fixture absent). **harness** (broken generator or capture — must be fixed, blocks the row's signal): `harness-void`, `capture-blind` (§2.2), `under-sampled` (§2.3), `uncalibrated` (§7). **dut** (DUT untestable as configured): `dut-void`. Every VOID this document can emit appears in that list; a slug outside it is itself a harness bug. VOIDs never count as coverage.
- **VOID budget:** any row VOIDing more than 3 consecutive scheduled runs pages its owner, except a row whose reason is `no-prober` AND which §10 names as deferred — those are suppressed by name and re-armed the moment their fixture lands, so a known-absent fixture cannot manufacture a nightly page. NAT64/NPTv6 probing is `no-prober` (an absent fixture, i.e. **env** — not a broken generator, which is what `harness-void` means); it is not a §3 row today and MUST NOT be added as one until `nat64-host`/`nptv6-host` exist. Permanent VOIDs are never accepted as coverage.
- **CI & ownership:** the matrix runs nightly plus per-PR for touched areas; red rows notify the owning team with the ledger envelope attached. A FAIL without a linked GH issue after 7 days escalates.

## 9. The Agentic Loop (normative)
Agents iterate planner → mutator → executor → oracle → ledger → miner → filer:
- **Planner** consumes the coverage map (verdict-path × zone-matrix × app-dimension × direction × default-policy × feature → covered/uncovered) and prioritizes uncovered cells; hypotheses are pre-registered before execution.
- **Mutator** derives new cases from failures and near-misses (deny twins of every permit, reversed directions, boundary values at every integer cast on the config path).
- **Executor** acts only through the §6 tooling and its isolation guarantees; observations are pcaps and counters, never agent prose.
- **Oracle** applies §2 strictly; any run violating §2 controls is VOID, not PASS.
- **Miner** scans the ledger for patterns (recurring VOIDs, flaking rows, counter divergence) and files harness bugs.
- **Filer** turns FAILs into minimal repros with linked GH issues; **every fixed finding becomes a permanent matrix row** — that promotion is the harness's learning mechanism, and the coverage map is its memory.

## 10. Not-Now Appendix (Hardware & Infrastructure Bounded Scope)
- **Scale Ceilings:** The 100GbE line-rate (148.8 Mpps) and 10M-flow targets from early drafts require specialized physical lab hardware not present in the current Incus test environment. Current environment bounds: virtio standalone caps at ~2 Gbit/s, flooder container caps at ~870 Kpps (#1615), physical cluster hardware caps at ~22-24 Gbit/s (`docs/fairness-regimes.md`), and the userspace dataplane's logical session capacity is 131,072 per replicated table (`REPLICATED_NODE_SESSION_CEILING`, #18687; not six disjoint workers × 131,072). The 10M figure originated from #5323 as a closed observability display bug, not measured hardware capacity.
- **Capture Fidelity:** Host-side GRO/LRO and vhost batching shape endpoint captures; pcap analysis MUST validate checksums and account for offload coalescing before attributing drops.
- **NAT64 & NPTv6 Wire Probing:** While firewall configuration in `xpf-test.conf` and `xpf-cluster-fw0.conf` supports stateful NAT64 (`64:ff9b::/96`) and stateless NPTv6 (RFC 6296), live wire validation of these translations is deferred until dedicated peer probers (`nat64-host` and `nptv6-host`) are provisioned in `test/incus/setup.sh`. Until then these rows report `harness-void`, which does not count as coverage.
