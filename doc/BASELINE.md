# Baseline and current syntax coverage

This document freezes the behavior that the prototype is expected to preserve
while the grammar grows.  It is the phase-1/phase-3 companion to
[`EXTENSIBILITY.md`](EXTENSIBILITY.md).

The short version: **structure is parsed and round-tripped; rule expressions are
accepted syntactically but are not semantically validated.**  That split is
intentional and is enforced by tests.

## Reproduction

From the repository root:

```sh
# parser/emitter/AST/CLI tests
.venv/bin/python -m pytest \
    tests -q

# coverage matrix against EBNF, Bison, scanner, and the Vim syntax file
python3 tools/coverage_matrix.py

# differential check; exits 3 when nft is not installed
python3 tools/nft_fidelity.py
```

The parser suite compares Lark's actual first-level lookaheads with Bison
state 1. It also parses, emits, and reparses a sample for each literal
first-token keyword. Run the focused check after changing token support:

```sh
.venv/bin/python -m pytest \
    tests/test_first_tokens.py -q
```

The authoritative first-level diagram is
`doc/nftables-tokens-first-level.png`; its hand-reviewed DOT transcription is
`doc/nftables-tokens-first-level.dot`. The DOT is the MASTER checked-in
reference for dispatch. **Do not modify it with AI or automated tools, and do
not regenerate it from Bison output.** With Bison installed, the first-token
test generates temporary XML from `doc/parser_bison.y` to check runtime
dispatch independently of the diagram.

The canonical standalone CLI remains:

```sh
./lark_nft tests/sample.nft --check
./lark_nft tests/sample.nft --tree
./lark_nft tests/sample.nft --emit -
./lark_nft tests/sample.nft --first-tokens
```

## Original milestone (frozen)

Before the grammar expansion, the suite locked in five tests:

- `table inet filter` → `chain input` structure;
- upstream production names in `parse_tree()`;
- emit → reparse of the sample file;
- rejection of unknown chain options;
- `set`/`map` blocks round-tripping.

The expanded grammar deliberately changes the fourth behaviour: **unknown match
forms are now accepted** as generic relational expressions and preserved in
`Rule.tokens`.  Structural garbage (`%%%`, unterminated blocks) is still
rejected.  This is the phase-3 boundary between *syntax acceptance* and
*semantic validation*.

## Accepted construct groups

| Group | Examples | AST / emitter behaviour |
|---|---|---|
| Tables | `table inet t { ... }` | `Table(family, name, items)` |
| Table options | `flags dormant;`, `comment "..."` | `TokenStatement` in `Table.options` |
| Base chains | `type filter hook input priority -100; policy drop;` | `ChainOption(kind=...)` |
| Chain flags/devices | `flags offload; devices = { eth0 };` | `ChainOption` |
| Regular chains | `chain c { ... }` | `Chain` |
| Rules | `ct state established,related accept` | `Rule(tokens=[...])` |
| Sets/maps | `set s { type ipv4_addr; flags interval; elements = { ... } }` | `SetDecl(kind, name, options, items)` |
| Flowtables | `flowtable f { hook ingress priority 0; devices = { ... }; }` | `Flowtable` |
| Named objects | `counter c { packets 1 bytes 2; }`, `quota`, `limit`, `ct helper`, `ct timeout`, `ct expectation`, `ct count`, `secmark`, `synproxy` | `ObjectDecl(kind, name, ...)` |
| Implicit top-level declarations | `table inet t`, `chain inet t c`, `set ...`, `map ...`, `flowtable ...`, `element ...`, `rule ...` without `add` | `TokenStatement` or `Table` |
| Commands | `add`, `insert`, `replace`, `delete`, `flush`, `list`, `rename`, … | `TokenStatement(kind="command")` |
| Defines/includes | `define x = ...`, `redefine x = ...`, `undefine x`, `include "f.nft"` | `TokenStatement` |
| First-token dispatch | the state after `input` in Bison’s parser for `doc/parser_bison.y` |
| Verdicts | `accept`, `drop`, `return`, `continue`, `jump x`, `goto x` | tokens preserved |
| Payload/meta/ct matches | `ip saddr`, `tcp dport`, `meta mark`, `ct state`, `ether type` | tokens preserved |
| Statements | `counter`, `limit`, `quota`, `log`, `reject`, `snat`/`dnat`, `masq`, `redirect`, `queue`, `dup`, `fwd`, `tproxy`, `synproxy`, `notrack`, `flow`, `ct set`, `meta set`, payload assignment | tokens preserved |
| Set/map statements | `set add ...`, `map add ...`, `meter ...`, `chain { ... }` | tokens preserved |
| Expressions | bitwise/shift/concat, ranges, prefixes, IPv4/IPv6/MAC literals, wildcards, `@`/`$` symbols, set/vmap/map literals, `fib`, `osf`, `socket`, `numgen`, `exthdr` | tokens preserved |
| Commodities | comments, blank lines, semicolon/newline separators, line continuations | ignored / separators |

The curated corpus in `tests/syntax_corpus.json` contains 79 snippets covering
these groups.  Every snippet is parsed, emitted, and reparsed by
`tests/test_corpus.py`.

## Table block dispatch

In the vendored Bison grammar, `table` and `add table` use `add_cmd`,
and `create table` uses `create_cmd`. All three accept the same
`table_block` entries and the emitter preserves the command spelling.
The immediate keywords are `include`, `define`, `redefine`, `undefine`,
`flags`, `comment`, `chain`, `set`, `map`, `flowtable`, `counter`,
`quota`, `ct`, `limit`, `secmark`, `synproxy`, and `tunnel`.
Table-scoped directives are emitted in their original order. Tunnel
declarations inside a table use the same tunnel block as the top-level forms.

## Tunnel commands

Bare `tunnel`, `add tunnel`, and `create tunnel` introduce a named tunnel
with a block. The block accepts `id`, IPv4 and IPv6 source and destination
addresses, `sport`, `dport`, `ttl`, `tos`, and comments. It also accepts
`erspan` blocks with version, index, direction, and ID; `vxlan` blocks with
`gbp`; and `geneve` blocks with `class NUM opt-type NUM data STRING`.
Common-block directives, including `include`, work in those nested blocks.

`delete tunnel` and `destroy tunnel` accept a name or a handle.
`list tunnel` takes a name. `list tunnels` accepts an optional family or
table scope. These are syntax checks, with native semantic validation handled
by nft. See `tests/test_tunnel.py`.

## Insert commands

The first token after `insert` must be `rule`, as in the vendored Bison
`insert_cmd` production. The chain reference and the existing rule parser
let complete commands round-trip through `TokenStatement`. Detailed rule
position and body syntax are deferred to the rule pass.

## Delete and destroy commands

The `delete` verb has target-specific syntax derived from `delete_cmd` in
`parser_bison.y`. Families can be explicit or omitted. Tables, chains, sets,
maps, flowtables, and most named objects accept a name or `handle NUM`.
Deleting a rule requires its chain and a handle. Deleting elements requires
a named set or map followed by a nonempty element list or a variable. A chain
or flowtable selected by name may also have a block. The named `ct helper`,
`ct timeout`, and `ct expectation` forms take names, while `ct count` also
accepts a handle.

The `destroy` verb shares these forms except that `destroy map` requires a
name and `destroy chain` accepts only a name or handle. `destroy flowtable`
also supports a block when the flowtable is selected by name. Both verbs
round-trip through `TokenStatement`, with separate parser and emitter tests
in `tests/test_delete.py` and `tests/test_destroy.py`.

## Get commands

The vendored Bison grammar defines `get element [family] table set-or-map
{ elements }`, with a variable allowed in place of the nonempty element
list. Lookup keys use the same element syntax as `delete` and `reset`.
See `tests/test_get.py` for parser and native-syntax emitter coverage.

## List commands

The `list` verb follows the vendored Bison `list_cmd` productions. Singular
targets take names. Collections such as `chains`, `flowtables`, and
`ct counts` accept no scope, a family, or a table with an optional `table`
keyword. `tables`, `ruleset`, and `meters` accept an optional family.
`ct helpers table`, `ct timeout table`, and `ct expectation table` require a
table reference. `hooks` adds an optional `device` selector. The legacy
`flow table` and `flow tables` spellings are preserved in generated output.
See `tests/test_list.py` for parser and native-syntax emitter coverage.

## Reset commands

The `reset` verb follows the vendored Bison `reset_cmd` productions.
`counters` and `quotas` share the ruleset, family, and table scopes used
by `list`. `rules` also accepts a chain reference with an optional `chain`
keyword. A singular `rule` requires a numeric handle. `counter`, `quota`,
`set`, and `map` take names, while `element` takes a named set or map
followed by a nonempty element list or a variable. See `tests/test_reset.py`
for parser and native-syntax emitter coverage.

## Flush commands

The `flush` verb follows the vendored Bison `flush_cmd` productions.
`flush ruleset` accepts an optional family. `table`, `chain`, `set`,
`map`, and `meter` take names with an optional family. The legacy
`flush flow table` spelling selects a meter and is preserved in generated
output. See `tests/test_flush.py` for parser and native-syntax emitter coverage.

## Rename, import, and export commands

`rename chain` takes a table, a source chain, and a new chain name. The
family is optional. `import` and `export` take an optional `ruleset`
keyword followed by `json`, `vm json`, or `xml`. The emitter preserves the
selected spelling. The vendored Bison grammar recognizes `xml` and marks it
unsupported for execution. These commands are parsed and emitted as nft
command-file syntax.

## Describe and monitor commands

`describe` takes a single primary expression, such as `tcp dport`,
`ct original ip saddr`, or `(meta mark & 0xff)`. It also accepts literals
and protocol selectors. Field names within the shared lexer remain permissive.
`monitor` takes an optional event, an optional object, and an optional
output format in that order. The event is `new` or `destroy`; the object is
`tables`, `chains`, `sets`, `rules`, `elements`, `ruleset`, or `trace`.
The markup formats are the same as for `import` and `export`.

## Include files

The CLI follows `include "file.nft"` during parsing and emits the resolved
commands in place. The filename must be a quoted string.
The `--tokens` and `--first-tokens` diagnostics show the
input file's own tokens. A nested include can supply complete entries in
the scope where it appears, such as rules in a chain or declarations in a
table. Each file is parsed separately by Lark. Its braces and parentheses
must close within that file, even when an include directive sits between
an opener and a closer in the parent.

Relative names resolve against the process working directory by default.
Specify `-I DIR` or `--include DIR` to replace that directory for all relative
includes, including nested directives and paths beginning with `./` or `../`.
Repeated options search directories in the order supplied. Absolute paths
resolve directly. Glob matches load in lexical order within each directory,
and a pattern may match zero files. Missing literal files, unreadable matches,
cycles, and a nesting depth greater than 16 are errors. Included nodes retain
their source path and span.

The Python text API preserves include directives by default. Use
`parse(text, source_name=path, resolve_includes=True, include_paths=...)`
or the same keywords on `parse_tree` to expand them. A nonempty
`include_paths` list supplies the search directories in place of the
working directory.

## Deliberate permissiveness

The grammar is a **syntax** grammar, not a semantic checker.  In particular:

- Unknown identifiers are accepted as symbols; `totally_unknown syntax` parses
  as a two-token rule.
- A lone expression such as `ip saddr` is accepted as a rule.
- Keywords are contextual: `acceptable`, `renamed`, and a chain literally named
  `renamed` remain identifiers because keyword terminals use word boundaries.
- There is no type checking, no symbol resolution, no set/map key/value
  compatibility check.
- `nft --check` is the authority for semantic validity; see
  `tests/test_nft_fidelity.py` and `tools/nft_fidelity.py`.

## Known gaps

These remain unsupported or only partially modelled.  They are candidate
increments, not accidental omissions:

- Full flex scanner parity: 56 start conditions and context-sensitive keyword
  reclassification are not ported.
- Typed expression ASTs and statement ASTs; `Rule.tokens` is still a flat token
  list.
- Rule handles and positions in every command and spelling.
- Some block details: `typeof` type inference, set `timeout`/`gc-interval`
  semantics, automerge/constant bodies, set element intervals with flags,
  map/verdict-map references in every statement position, named-object `name`
  references.
- Exotic expression families: `xfrm`, `hash`, `rt`, `tunnel`, `secmark`, raw
  payload permutations, `exists`/`missing`, boolean algebra corner cases.
- Symbol scopes and `define` substitution across files.
- Lossless formatting, comments retained in the AST, and byte-for-byte source
  preservation.
- Differential `nft --check` coverage in this environment: `nft` is not
  installed, so those tests skip.

## Current measured coverage

Generated by `tools/coverage_matrix.py` (`../reports/coverage_matrix.md`):

| Reference | Kind | Matched by Lark | Reference total | Coverage |
|---|---|---:|---:|---:|
| EBNF | production | 75 | 433 | 17.3% |
| Bison | production | 86 | 486 | 17.7% |
| EBNF | terminal | 154 | 359 | 42.9% |
| Bison | terminal | 155 | 398 | 38.9% |
| scanner | terminal | 155 | 398 | 38.9% |

These are **name-based** matches, not production-equivalence proofs.  The
implemented grammar has 184 Lark rules and 177 terminals.  The remaining gap is
concentrated in the stateful scanner and the semantic-action layer identified in
`EXTENSIBILITY.md`.

## Test inventory

| File | Purpose |
|---|---|
| `tests/test_parser.py` | Original milestone plus structural rejection |
| `tests/test_syntax_groups.py` | Fixture round trips and structured declaration assertions |
| `tests/test_corpus.py` | 79-snippet corpus parse → emit → reparse |
| `tests/test_cli.py` | `main.py` check/tree/emit/stdin/error/verbose modes |
| `tests/test_first_tokens.py` | State-1 dispatch sets, scanner boundaries, and `--first-tokens` |
| `tests/test_nft_fidelity.py` | Optional `nft --check` differential tests |
| `tests/helpers.py` | Formatting-independent AST shape comparison |

`tests/nft_fixtures/` contains self-contained rulesets that are expected to pass
`nft --check` in an environment where nft is installed and the process has
`CAP_NET_ADMIN`.

## Open task — Bison semantic actions

Retain this historical syntax baseline. Run the same corpus through the numbered modules and record differences in acceptance, AST values, locations and diagnostics before switching parsers.

See the [semantic port plan](IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
