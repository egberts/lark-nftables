# References

## Primary sources

- [Initial request and shared discussion link](../TODO.md) gives the motivation
  for collecting identifiers before graph analysis.
- [Bison grammar](parser_bison.y) and [Flex scanner](scanner.l)
  are the local references for productions and token spellings.
- [Source provenance](SOURCE_PROVENANCE.md) records 486 production
  headers and a digest beginning b3190e33. On 2026-12-20,
  `sha256sum doc/parser_bison.y` returned
  `85ac4a9679dfb5b1aa461af9228cb9ad4b256506c5422fca447e3f2946c82051`.
  The cause is unverified. Check file history before attributing the
  inventory to this exact copy.

## Compiler reading order

1. [Precompiler](compiler/stage-1-pre-compiler.md) covers declarations and uses.
2. [Before the DAG](compiler/stage-2-pre-DAG.md) covers rule preparation.
3. [Execution graph](compiler/stage-3-DAG.md) explains control transfers.
4. [Data dependencies](compiler/stage-4-DDA.md) covers reaching definitions.
5. [Packet space](compiler/stage-5-packet-space.md) defines analysis scope.

## Historical and generated material

Use [baseline](BASELINE.md) and [extensibility](EXTENSIBILITY.md)
for earlier design context. Compare [production mapping](PRODUCTION_MAPPING.md)
with the [coverage report](../reports/coverage_matrix.md) and its
[generator](../tools/coverage_matrix.py). Verify current behavior against tests.

## Open task — Bison semantic actions

The contributor identified [egberts/nft-lark/grammar](https://github.com/egberts/nft-lark/grammar) as the source of the complete Lark syntax modules in [the grammar directory](../nftables_lark/grammar/). Record the upstream revision and local differences before regeneration. Use [the local Bison actions](parser_bison.y) and [scanner rules](scanner.l) to establish expected behavior.

See the [semantic port plan](IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
