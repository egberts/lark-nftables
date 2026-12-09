# nftables native command-file parser — framework milestone

Python/Lark prototype derived from the user's Library copy of nftables v1.1.7
`parser_bison.y`.

## Implemented

- LALR parser with source positions and upstream-style lowercase production names.
- `table` declarations in native `nft -f` syntax.
- Nested `chain` declarations.
- Base-chain `type ... hook ... priority ...;` and `policy ...;` clauses.
- Starter `set` and `map` declaration blocks (`type` and `flags`).
- Starter rule forms: interface metadata matches, selected IP/TCP/UDP/ICMP payload
  matches, conntrack state lists, counters, and terminal verdicts.
- Source-located Python AST (`Document`, `Table`, `Chain`, `ChainOption`,
  `Rule`, `SetDecl`).
- Canonical native-syntax emitter for the AST subset.
- CLI parse-tree inspection and output-file generation.

## Quick start

```sh
python -m pip install -r requirements.txt
PYTHONPATH=. python -m nftables_lark tests/sample.nft --tree
PYTHONPATH=. python -m nftables_lark tests/sample.nft --emit /tmp/generated.nft
nft -c -f /tmp/generated.nft
```

Run the parser straight from the checkout, without installing the package:

```sh
# from the repository root
python3 main.py nftables_lark_prototype/tests/sample.nft --tree
python3 main.py nftables_lark_prototype/tests/sample.nft --json
python3 main.py nftables_lark_prototype/tests/sample.nft --emit /tmp/generated.nft
python3 main.py nftables_lark_prototype/tests/sample.nft --check

# from this directory
../main.py tests/sample.nft --tree
```

The standalone `main.py` locates the package in place. If the interpreter lacks
`lark`, it re-executes itself with the prototype virtualenv when one exists.

Run tests:

```sh
PYTHONPATH=. pytest -q
```

## API

```python
from nftables_lark import parse, parse_tree, emit

ast = parse(source_text, source_name="rules.nft")
canonical_source = emit(ast)
concrete_tree = parse_tree(source_text)  # retains grammar production labels
```

## Design boundaries

- This is a deliberately limited grammar, not a complete nftables parser.
- The source grammar is `parser_bison.y`; the Bison semantic actions are not
  translated. AST construction and emission are Python implementations.
- The scanner (`scanner.l`) is not yet ported. Lexical coverage is limited to
  terminals needed by this milestone.
- Rule expressions are retained as token sequences in `Rule.tokens`. Expression
  precedence, full typed expression ASTs, symbol resolution, `define`/`include`
  processing, and semantic validation remain future work.
- Unsupported syntax must fail parsing rather than be silently discarded.
- The emitter handles only AST node types represented in this milestone. It is
  not a lossless source formatter and should not be used on unreviewed rulesets.

The intended next increment is a typed expression AST for `meta`, payload,
conntrack, relational, set, and verdict expressions, followed by scanner
compatibility work against upstream `scanner.l`.

See `../EXTENSIBILITY.md` for a layer-by-layer assessment of what it would take
to reach a full nftables syntax tree.
