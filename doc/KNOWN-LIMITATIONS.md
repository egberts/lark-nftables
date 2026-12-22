# Known limitations

## Syntax and validation

- A successful parse establishes acceptance by this grammar. Kernel support,
  object existence and semantic validity require separate checks. Native
  fidelity tests may skip without nft or sufficient netlink privileges.
- Ordinary `socket_expr` uses a generic identifier and optional expression.
  Dedicated `typeof` and `describe` forms mention `cgroupv2 level`. Test
  each context independently before closing the socket note in [TODO](../TODO.md).
- The limit, option and meter lines in TODO are investigation inputs.
  Separate syntax failures from missing declarations and type errors.
- The README describes several entry points. The package module exposes
  tree, include and emit options. Check the standalone CLI's own help for
  JSON and other modes.

## Analysis boundaries

Packet-space results are scoped to an entry and modeled IPv4 fields.
An accept outcome can still encounter another base chain or hook.
Read uncertainty diagnostics before treating a reachable path as definite.
Do not infer IPv6 coverage from the parser accepting IPv6 syntax.

## Evidence quality

Production-name coverage does not measure alternative-by-alternative
equivalence. The provenance checksum discrepancy is recorded in
[references](REFERENCES.md). Reconcile source revisions before publishing
a new coverage comparison.

## Open task — Bison semantic actions

The new 90_s8_top.lark explicitly omits Bison actions and close_scope_* scanner markers and changes EOF and recovery handling. Test keyword reuse immediately after a context ends, command order, malformed input and a final command without a newline. The estimated 348 items have no verified one-to-one mapping yet.

See the [semantic port plan](IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
