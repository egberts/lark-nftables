# Project handoff · 2026-12-20

**Resume with the semantic inventory and block audit.** An earlier request in “Add two-pass AST
identifier collection” asked for another pass over `*_block` productions.
Check secmark first. Its presence in the grammar does not establish that
all command forms work. See [the plan](IMPLEMENTATION-PLAN.md).

## Where the project stands

The available master checkout was at `0ec17da`. The original two-pass
request is implemented in precompile.py. The repository also contains
typed rule analysis, IR lowering and optimization, control-flow and execution
graphs, data dependencies and symbolic IPv4 propagation. See the
[source map](SOURCE-MAPPING.md) for the corresponding tests.

Earlier chat work covered typeof, explicit add/create forms, rename and
address comments. Recheck those areas against this checkout before claiming
the audit complete. The working tree already contained TODO edits, numbered
grammar fragments, keyword_contexts.json and a modified Vim syntax submodule.
The handoff retains those notes and leaves the other changes alone.

## Verification

- `.venv/bin/python -m nftables_lark tests/sample.nft --tree` produced an
  input tree with a table command.
- The [specification example](PROJECT_SPEC.md) resolved the forward jump.
  Changing the declaration to c produced an unresolved binding and diagnostic.
  Both documents emitted and reparsed successfully.
- The local Bison digest differs from the inventory note. See
  [references](REFERENCES.md) before refreshing reports.
- `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_precompile.py`
  passed all 18 tests. The same command without the test path ran the full
  suite in 477.69 seconds with 1,298 passed and 5 skipped. This run did
  not print skip reasons. Use `-rs` to inspect them on the next run.
- All local links in the nine handoff files and all module and test paths
  in the source map were checked against this checkout.

## Open task — Bison semantic actions

The twelve numbered modules from 00_lexical.lark through 90_s8_top.lark and keyword_contexts.json are present locally and untracked at this snapshot. The active parser still loads nftables.lark. The earlier test results describe that parser. Integration and semantic parity remain open. Use the pending block audit as the first comparison batch.

See the [semantic port plan](IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
