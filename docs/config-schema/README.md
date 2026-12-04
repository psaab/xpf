# Config Schema — Leaf-Authoring Contract

> **Start here before adding or editing any config-mode leaf.**
> This file is the concise, authoritative authoring contract required by
> `CLAUDE.md`. Deep design notes, per-subtree closed-world tables, and
> historical rollout narrative live in [`../config-schema.md`](../config-schema.md).
> Record new per-issue rollout or bug-fix history in `docs/log/<issue>.md`
> — do **not** append per-issue changelog sections here.

## Two-SSOT Split

xpf maintains **two** command-tree sources of truth:

- **Operational tree (`pkg/cmdtree/tree.go`):** `run`, `show`, `clear`,
  `request`, `monitor`, `ping`, `traceroute`, and operational commands.
  Editing `OperationalTree` updates tab completion and `?` help across
  local CLI, remote CLI, and gRPC.
- **Config-mode grammar (`pkg/config/schema.go` `setSchema`):** `set`,
  `delete`, `show`, and `edit` configuration grammar. Root composition
  lives in `pkg/config/schema.go`; domain subtrees live in sibling
  aspect files (`pkg/config/schema_security.go`,
  `pkg/config/schema_interfaces.go`, `pkg/config/schema_routing.go`,
  `pkg/config/schema_system.go`, `pkg/config/schema_chassis.go`,
  `pkg/config/schema_cos.go`).

`setSchema` drives **four** behaviors from one tree:

1. **Structural completion** — valid keywords at each position.
2. **Flat-set token grouping** — how `set a b c d` packs into AST
   `Node.Keys` (`SetPath` in `pkg/config/ast_edit.go`), keyed on
   `children == nil`.
3. **Value-slot `?` completion** — placeholder + example values
   (`CompleteSetPathWithValues` in `pkg/config/schema_complete.go`).
4. **Commit-check validation** — `SchemaValidate`
   (`pkg/config/schema_walk_entry.go`) and the generic walker
   (`pkg/config/schema_walk.go`). Strict ONLY on operator commit /
   `commit check`; tolerant `Store.Load` / `Store.SyncApply` downgrades
   schema violations to warnings so stored or peer-synced configs never
   blackout-boot a node.

**A schema range is a commit gate, not a runtime invariant.** Because
tolerant load admits legacy out-of-range values, any downstream consumer
that would be unsound on an out-of-range value MUST bound it at the
point of use (or in the compiler, which runs on every ingress path).

## How to add a config-mode typed leaf

Edit the leaf's `schemaNode` in the owning domain file
(`pkg/config/schema_*.go`):

```go
// Live standard typed leaf (pkg/config/schema_cos.go):
"bandwidth-limit": {
    desc:          "Bandwidth limit in bits per second (k|m|g suffix)",
    args:          1,
    placeholder:   "<bps>",
    valueType:     ValueRate,                // placeholder + opt-in
    valueDesc:     "Bandwidth in bits/sec (e.g. 100k, 10m, 1g) or bps integer; must compile to a non-zero byte/sec rate",
    valueExamples: []string{"10m", "1g"},
    validator:     ValidateRate,             // commit-check
    children:      nil,                      // modifiers ONLY if pre-existing (each with non-empty desc)
},
```

### Mandatory rules

- **Range policy: runtime first, Junos second.** The binding bound is
  what the xpf runtime actually encodes or clamps (e.g. `cluster-id` in
  one byte of the RETH virtual MAC; `reth-advertise-interval` in the
  12-bit VRRPv3 centisecond field). Check Junos vSRX ranges second and
  note deliberate divergences in a comment next to the bound. **No
  schema-only caps:** if the runtime accepts any value, use min-only
  semantics (`ValidateIntegerMin`) or a runtime-derived ceiling; enforce
  any sanity cap in the runtime first, never in the schema alone.
- **Fields only — never add a `children` map just to type a leaf.**
  `SetPath` grouping keys on `children == nil` (`pkg/config/ast_edit.go`);
  turning a leaf into a container changes flat-set grouping for existing
  configs. Guarded by `TestSetPathGrouping_Golden` in
  `pkg/config/schema_validate_test.go`.
- **Only type leaves the compiler actually consumes.** Typing an ignored
  leaf makes `commit check` reject config the compiler silently drops.
  Accepted-but-inert leaves that compile into a typed field AND emit a
  commit advisory are permitted; silently dropped leaves with no field
  and no advisory must not be typed.
- **Validators live in `pkg/config/schema_validators.go`** (and domain
  sibling `pkg/config/schema_validators_*.go` files) as stateless
  `func(raw string) error` helpers reusing the compiler's parsers
  (`ValidateInteger`, `ValidateEnum`, `ValidateIPAddress`,
  `ValidateIPv6Address`, `ValidateIPv4CIDR`, `ValidateIPv6CIDR`,
  `ValidatePREF64CIDR`, etc.). For cross-references that must validate
  atomically within a single commit, use `treeValidator` backed by
  `collectSchemaRefs` (`pkg/config/schema_walk_refs.go`), which unions
  group bodies so node-variable configs never false-reject.
- **Typed key slots (named-instance containers).** A container whose
  value is its identity token (`family inet address <cidr> { primary; }`)
  MUST use `keyValueType` / `keyValueDesc` / `keyValueExamples` /
  `keyValidator` — never `valueType` / `validator`, which would flip the
  walker into the typed-leaf branch and mis-validate block children. For
  multi-arg key slots with distinct per-position grammars (e.g.
  `route-filter <prefix> <match-type>`), use `keyValidatorPos` instead
  of `keyValidator` (mutually exclusive). On a **wildcard** node,
  `keyValidator` validates the wildcard's own keyword at `Keys[0]`;
  never register the same `*schemaNode` pointer as both a named child
  and a wildcard.
- **Whole-tail leaves (`tailValidator`) for irregular grammars.** When a
  leaf's tail can begin with either a value or a keyword (e.g. CoS
  `transmit-rate (rate | percent <n> | remainder) [exact]`), set
  `tailValidator` (leaving `validator`, `treeValidator`, and
  `nodeValidator` nil — `#16163`). The walker gathers the full
  flattened tail via `gatherLeafTailTokens` (`pkg/config/schema_walk_leaf.go`)
  plus same-keyword sibling tails so split-set modifier lines stay valid;
  the compiler reads the same helper so validation and compilation stay
  in lockstep.
- **Generic walker and compiler-faithful rule.** `pkg/config/schema_walk.go`
  needs no per-leaf edits. It validates typed leaves only where the
  per-subsystem compiler reads them: for a named-instance container,
  leaves are read from the instance node's children, so uncompiled
  packed tokens beyond the instance name on `node.Keys` are intentionally
  not validated unless the compiler actually consumes them — and whenever
  a compiler DOES consume a container's packed tail via
  `packedBodyChildren` / `packedBody` (`pkg/config/compact_tail.go`),
  the container's `schemaNode` MUST opt into validation-time tail
  expansion with `packedTail: true` (or `packedFlatRun: true` for flat
  single-line statement runs, `#6821`).
- **Invariant census (`TestSchemaNodeInvariantCensus16163`).**
  `pkg/config/schema_node_census_16163_test.go` enforces field-combination
  invariants across every live `setSchema` node (`validator` XOR
  `treeValidator`, `tailValidator` forbids `validator`/`treeValidator`/
  `nodeValidator`, `keyValidator` XOR `keyValidatorPos`, every
  `valueType`/`keyValueType` has a validator owner, and every
  `ValueEnumOf` example passes its own validator and surfaces in `?`
  completion). Do not add new violations.
- **Help-text discipline (`pkg/config/schema_desc_test.go`).** Every
  `schemaNode` MUST carry a non-empty `desc:` describing verified
  compiler/runtime behavior (units, enums, defaults only when read from
  code). `desc` and placeholders are display-only and never affect
  `SetPath` grouping. Because `groups <*>` mirrors the top-level schema
  by pointer (`init()` in `pkg/config/schema.go`), never duplicate nodes
  to add help.
- **Retiring knobs.** Keep obsolete knobs parseable so stored configs
  always load, record them for a commit warning on both strict and
  lenient paths, and mark their `desc:` `(retired, ignored)` so `?` help
  labels them retired rather than live.

## Multi-value leaves and bracketed lists (the dual-AST contract)

A `multi: true` leaf with `children: nil` (for example `from protocol`,
`from source-address`, `from destination-port`, `from-zone`, `to-zone`)
accepts a Junos bracketed list in both shapes:

```junos
from protocol [ tcp udp icmp ];             # hierarchical block
set ... from protocol [ tcp udp icmp ]      # flat-set command
```

The lexer (`pkg/config/lexer.go`) strips `[` and `]`, so both parsers
see flat tokens `protocol tcp udp icmp` and MUST converge on one leaf:

```text
Keys=[protocol tcp udp icmp]   IsLeaf=true   (no children)
```

- **Flat-set absorption (`pkg/config/ast_edit.go`):** For a
  `children == nil && multi` leaf, `SetPath` absorbs every trailing
  non-sibling token onto the node's own `Keys` (including `low to high`
  ranges such as `destination-port 20000 to 20003`), matching the
  hierarchical parser.
- **Wildcard parents:** A wildcard parent normally ends a multi-leaf
  value run unless the leaf explicitly opts in with
  `absorbBeforeWildcard` (e.g. source-NAT pool `port range`). Declared
  sibling keywords always terminate the run.
- **Nested block lists:** A multi-value leaf can also be authored as a
  brace block (`from { protocol { bgp; ospf; static; } }`), placing one
  leaf child per value as siblings under `Keys=["protocol"]`. Both the
  validator (`validateMultiValueLeaf` in `pkg/config/schema_walk_leaf.go`)
  and every compiler reader must handle sibling block children — never
  descend only `Children[0]`.
- **Compiler read contract (never read only `child.Keys[1]`):**
  - A compiler reading a multi-value leaf MUST read **both**
    `child.Keys[1:]` **and** `child.Children` and accumulate every value.
    Reading only `child.Keys[1]` silently drops all values after the
    first (the #2419 bug class — e.g. fail-open NAT/filter/policy rules).
  - Canonical helpers:
    - `firewallMatchValues` (`pkg/config/compiler_firewall.go`) — reads
      `Keys[1:]` plus every key of each direct child.
    - `plainListValues` (`pkg/config/ast.go`) — descends the full subtree
      and collects every key, required when a plain `children: nil` leaf
      without `multi` files a flat-set bracket list onto a child node
      (e.g. `fabricMemberValues` in `pkg/config/compiler_interfaces.go`)
      and combined with `FindChildren(...)` when repeated statements can
      appear as siblings.
    - Specialized multi-value readers following the same contract:
      `parseDNATPortList` (`pkg/config/compiler_nat_destination.go`),
      `appendPoolAddresses` (`pkg/config/compiler_nat_helpers.go`), and
      `policyFromListValues` (`pkg/config/compiler_routing.go`).
  - Dual-AST bracket-list parity is pinned by
    `TestFlatSetBracketListMatchesHierarchical` in
    `pkg/config/parser_bracket_list_2419_test.go`.

## Compact (packed) stanza bodies

A stanza body written on one line (`ids-option s1 icmp ping-death;`)
arrives on the node's own `Keys` with empty `Children`, whereas the
braced form (`ids-option s1 { icmp { ping-death; } }`) populates
`Children`. Reading only `node.Children` silently drops packed bodies
(often fail-open).

Use `packedBodyChildren` / `packedBody` (`pkg/config/compact_tail.go`)
when compiling any stanza that accepts a packed body. It synthesizes
children only for schema-resolved tail tokens; unresolved tokens remain
on `node.Keys` so callers never guess unknown structure. **Mandatory
pairing (`#6821`):** every container `schemaNode` whose compiler reads
its packed tail via `packedBodyChildren` / `packedBody` MUST also set
`packedTail: true` (or `packedFlatRun: true` for flat single-line runs)
in `pkg/config/schema_*.go` so commit-time `SchemaValidate` checks the
same packed tail the compiler consumes.

## Further Reference

- **Full config-schema reference, per-subtree closed-world tables, and
  historical rollout narrative:** [`../config-schema.md`](../config-schema.md)
- **Strict commit-time validators:** `pkg/config/compiler_validate_strict_*.go`
  and `pkg/config/README.md`
- **Per-issue rollout and bug-fix logs:** `docs/log/<issue>.md` (see
  [`../log/README.md`](../log/README.md))
