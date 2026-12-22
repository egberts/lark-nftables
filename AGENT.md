# Working on lark-nftables

Start with [progress](PROGRESS.md), then read [TODO](TODO.md) for the original
request and raw examples. Run these commands from the checkout root.

```sh
git status --short
.venv/bin/python -m nftables_lark tests/sample.nft --tree
.venv/bin/python -m pytest -q tests/test_precompile.py
```

For a new environment use Python 3.10 or later, run `python3 -m venv .venv`,
then `.venv/bin/python -m pip install -e '.[test]'`. Use the same interpreter
for the CLI and tests. Run `.venv/bin/python -m pytest -q -rs` before handoff.

## Making changes

- Find the relevant production in `doc/parser_bison.y` and token in
  `doc/scanner.l`. Edit the grammar loaded by `parser.py`. Preserve unrelated
  working files, especially the numbered grammar fragments.
- Start with a minimal failing fixture and a nearby invalid form. Inspect
  the tree, AST fields and source spans. For accepted syntax, emit and
  reparse it. Exercise anonymous chains when changing shared rule syntax.
- Keep name resolution in precompilation. Check downstream consumers in
  [the source map](doc/SOURCE-MAPPING.md) when changing AST or IR shapes.
- Use check-only validation for native comparisons. Never apply test
  fixtures to the host. Record skips and the exact command in PROGRESS.md.

## Open task — Bison semantic actions

Before changing a grammar family, locate its Bison alternatives, including mid-rule actions. Compare existing Python behavior first. Add a focused test for each missing effect and update the action inventory. Respect the generated-file notice in 00_lexical.lark.

See the [semantic port plan](doc/IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
