# Single-Host Linux Kernel Netns Fixture Baseline (`tests/synthetic-e2e/`)

> **Scope notice (#20427 — NOT an xpf product dataplane gate):**
> This suite is a standalone **Linux kernel `netns`/`veth` + `nftables` fixture
> baseline** and packet-crafter harness. The router namespace enables plain Linux
> kernel forwarding (`net.ipv4.ip_forward=1`, `net.ipv6.conf.all.forwarding=1`)
> and loads inline `nft` tables; it starts **no xpf component** (`xpfd`,
> `xpf-userspace-dp`, eBPF/XDP shims, or xpf-generated rulesets) and is **not**
> wired into top-level CI gates (`make test` / `make selftest`). A `PASS` here
> validates host kernel networking and `lib/pktcraft.py` fixture mechanics only
> — it **cannot** certify an xpf forwarding or firewall change. For product
> dataplane verification, use the Incus HA/forwarding gates under `test/incus/`
> and the Go/Rust kernel selftest legs (`test/daemon/`, `test/routing/`,
> `test/nftables/`, `test/fabricsegment/`).

Fast, self-contained single-host `netns`/`veth` + Python packet-crafting Linux
kernel fixture matrix runnable in `< 60s` without requiring multi-VM Incus
clusters. Every scenario executes inside an isolated `unshare --mount --net`
sandbox with a private tmpfs on `/run/netns` (`lib/runlab.sh`) so zero host
network namespaces or interfaces can ever leak, even on `SIGKILL`.

## Quickstart

Unprivileged harness & packet-crafter self-test (runs anywhere in `< 5s`):

```bash
make -C tests/synthetic-e2e selftest
# or directly:
tests/synthetic-e2e/run.sh --selftest
```

Full live `netns`/`veth` matrix (requires root / `CAP_NET_ADMIN` + `iproute2` + `nft`):

```bash
sudo make -C tests/synthetic-e2e
# Run a single scenario:
sudo make -C tests/synthetic-e2e 02-icmp-ttl-frag-needed
# Tear down any stray namespaces:
sudo make -C tests/synthetic-e2e clean
```

## Scenarios

| Scenario | Coverage |
| --- | --- |
| `01-routing-forwarding` | Dual-stack IPv4 + IPv6 forwarding across 3-netns `veth` topology |
| `02-icmp-ttl-frag-needed` | ICMP Time Exceeded (TTL=1) and Fragmentation Needed (DF=1 > egress MTU) |
| `03-fragments-reassembly` | Multi-fragment IPv4 UDP datagram forwarding and reassembly integrity |
| `04-nat-hairpin` | Cross-interface DNAT+SNAT and same-subnet hairpin NAT reflection |
| `05-malformed-packets` | L2-injected (`AF_PACKET`) bad-checksum, bad-IHL, truncated, and martian-source drop verification |
| `06-firewall-edge-cases` | Stateless nftables ACL UDP port + TCP-SYN deny/permit enforcement |
