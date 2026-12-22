# nftables native command-file parser — framework milestone

Python/Lark prototype derived from the user's Library copy of nftables v1.1.7
`doc/parser_bison.y`.

## Implemented

- LALR parser with source positions and upstream-style lowercase production names.
- `table` declarations in native `nft -f` syntax, including table flags/comments.
- Nested `chain` declarations with `type`/`hook`/`priority`, `policy`, `flags`,
  `devices`, and comments.
- `set`/`map` blocks with `type`/`typeof`, `flags`, `elements`, `timeout`,
  `gc-interval`, `size`, `auto-merge`, and `constant`.
- `flowtable` declarations and `counter`/`quota`/`limit` object blocks, plus
  `ct helper`/`timeout`/`expectation`/`count`, `secmark`, and `synproxy` objects.
- Top-level declarations without an explicit `add`, and Bison state-1 first-token
  dispatch (`--first-tokens`) verified against the LALR automaton.
- Command layer for `add`, `create`, `insert`, `replace`, `delete`, `get`,
  `list`, `reset`, `flush`, `rename`, `export`, `import`, `monitor`, `describe`,
  and `destroy` with common targets and rule/element forms.
- Rule statements for verdicts, matches, counters, limits, quotas, logging,
  rejection, NAT, masquerade, redirect, queue, dup, fwd, tproxy, synproxy,
  notrack, flow, set/map updates, meters, and inline chains.
- Expression groups for bitwise/shift/arithmetic/concat operations, ranges,
  prefixes, literals, set/vmap/map literals, `fib`, `osf`, `socket`, `numgen`,
  and `exthdr`.
- Source-located Python AST (`Document`, `Table`, `Chain`, `ChainOption`,
  `Rule`, `SetDecl`, `Flowtable`, `ObjectDecl`, `TokenStatement`,
  `SourceSpan`).
- Canonical native-syntax emitter with parse → emit → reparse tests.
- Standalone CLI parse-tree, token, JSON, emit, and check modes.
- Optional `nft --check` fidelity harness and fixtures.

The frozen behavior and current gaps are documented in
[`doc/BASELINE.md`](doc/BASELINE.md). The layer-by-layer roadmap is in
[`doc/EXTENSIBILITY.md`](doc/EXTENSIBILITY.md), and the name-based reference
comparison is generated into `reports/coverage_matrix.md`.


## Quick start

```sh
python -m venv .venv
.venv/bin/python -m pip install -e '.[test]'
.venv/bin/python -m nftables_lark tests/sample.nft --tree
.venv/bin/python -m nftables_lark tests/sample.nft --emit /tmp/generated.nft
nft -c -f /tmp/generated.nft
```

Run the parser straight from the checkout, without installing the package:

```sh
# from the repository root
./lark_nft tests/sample.nft --tree
./lark_nft tests/sample.nft --json
./lark_nft tests/sample.nft --emit /tmp/generated.nft
./lark_nft tests/sample.nft --check
./lark_nft tests/sample.nft --first-tokens
```

The executable `./lark_nft` locates the parser in the source checkout.
It uses an available Python interpreter with Lark, including the checkout's
virtualenv when needed. To run it from another directory, put a symlink to the
checkout executable on your PATH. From the checkout root:

```sh
mkdir -p "$HOME/bin"
ln -s "$PWD/lark_nft" "$HOME/bin/lark_nft"
```

File-backed parsing follows native `include "file.nft"` directives, including
nested includes. Each file's braces and parentheses must be balanced within
that file. Relative names resolve against the process working directory.
Pass `-I DIR` or `--include DIR` to supply the search root.
`--emit` writes the expanded commands as one command file.

Run tests:

```sh
.venv/bin/python -m pytest -q
```

Run the optional differential check with a real nft binary:

```sh
.venv/bin/python tools/nft_fidelity.py
```

The fidelity script exits 3 (skipped) when `nft` is not installed.  When nft is
present but the process lacks `CAP_NET_ADMIN`, it reports the fixtures as
blocked rather than failed.

## API

```python
from nftables_lark import parse, parse_tree, emit

ast = parse(source_text, source_name="rules.nft")
canonical_source = emit(ast)
concrete_tree = parse_tree(source_text)  # retains grammar production labels
```

## Design boundaries

- This is a broad syntax grammar, not a complete nftables implementation.
- The source grammar is `parser_bison.y`; the Bison semantic actions are not
  translated. AST construction and emission are Python implementations.
- The scanner (`scanner.l`) is not ported. Lexical coverage uses Lark's
  contextual lexer plus word-boundary keyword terminals; flex start conditions
  remain the main fidelity gap.
- Rule expressions are retained as token sequences in `Rule.tokens`. Expression
  precedence, full typed expression ASTs, symbol resolution, `define`
  substitution, and semantic validation remain future work.
- Syntax acceptance is deliberately separated from semantic validation: unknown
  matches are preserved rather than rejected, while structural errors still
  fail parsing.
- The emitter handles only AST node types represented by the current dataclasses.
  It is not a lossless source formatter and should not be used on unreviewed
  rulesets.
- Reparse every emitted document and, where possible, validate it with
  `nft --check -f`.  `tests/nft_fixtures/` is the differential corpus.

The intended next increment is scanner-state fidelity and a typed expression
AST for `meta`, payload, conntrack, relational, set, and verdict expressions.

See `doc/EXTENSIBILITY.md` for a layer-by-layer assessment of what it would take
to reach a full nftables syntax tree and `doc/BASELINE.md` for the frozen
construct matrix.

## Open task — Bison semantic actions

The next compiler task is to integrate the twelve numbered Lark modules and reproduce the semantic behavior of doc/parser_bison.y. The parser still loads nftables_lark/grammar/nftables.lark. See the plan for the migration and test criteria.

See the [semantic port plan](doc/IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
