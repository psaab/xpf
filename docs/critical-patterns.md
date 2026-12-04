# xpf critical patterns / gotchas

> **Canonical source:** [`../CLAUDE.md`](../CLAUDE.md) ("Critical Patterns to
> Know") is the single canonical home for project-specific critical patterns
> and gotchas (#17337). Do not duplicate bullets here — edit `CLAUDE.md`
> directly so there is only one copy to keep current.

For broader coding and review discipline (hot-path allocation rules, review
severity, compile-time invariants, PR discipline, shared-cluster lock
protocol), read [`engineering-style.md`](engineering-style.md).

## Topics covered in [`../CLAUDE.md`](../CLAUDE.md) ("Critical Patterns to Know")

- **Byte Order** — native-endian `__be32` encoding for cilium/ebpf.
- **C/Go Struct Alignment** — matching C `sizeof` and trailing padding.
- **Parser Dual AST Shape & Set Syntax Testing** — compound vs split vs packed
  bracing (`#8808`), bracketed-list collapse (`#2419`), and
  `config.ApplySetLine()` flat-set testing (`#17288`).
- **BPF Verifier (retained AF_XDP shim)** — packet range, stack limit, offset
  narrowing, and kernel >= 6.18 floor (`#1864`).
- **TTY Detection** — `TCGETS` ioctl instead of `os.ModeCharDevice`.
- **Interface Management (networkd)** — `.link` naming (`#6677`, `#7415`,
  `#4178`, `#4179`), `.network` keep-configuration policies (`#9721`, `#14594`,
  `#15061`), bootstrap lifeline (`#1922`, `#7114`), DHCP classless-route
  admission (`#17329`, `#11362`, `#10728`), and bare-metal device-map mode
  (`#1956`).
- **XDP on SR-IOV Interfaces** — `iavf` vs `i40e`/`ice`/`mlx5` native XDP,
  VF vs PF passthrough, and `loss` cluster `mlx5_core` VFs.
- **Chassis Cluster (HA)** — default private-RG peer-loss detection, legacy
  VRRP-backed mode and deafness windows (`#7579`), planned failover/shutdown,
  async GARP (`#2081`), fail-closed VIP ownership (`#5082`, `#9509`), address
  owner preemption (`#4116`), fabric forwarding, RETH virtual MACs, sync hold
  (`#2082`), heartbeat grace (`#18549`), session sync connect, and event
  debounce.
- **Shutdown** — direct `frr-reload.py` (`#1880`) and systemd stop/restart
  timeouts.
