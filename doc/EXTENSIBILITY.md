# Extensibility of the Lark prototype to a full nftables syntax tree

This is an analysis of the `nftables_lark/` package against these references.

- `doc/parser_bison.y` (nftables v1.1.7, 6,682 lines)
- `doc/scanner.l` (1,420 lines)
- `doc/nftables.ebnf` (801 lines)
- `doc/nftables-railroad-chart.xhtml.pdf`
- `doc/nftables-tokens-first-level.dot` and `.png` (the Bison LALR automaton)
- `production_inventory.{csv,json}`
- the egberts Vim syntax reference (`doc/Vimscript.url` →
  https://github.com/egberts/vim-syntax-nftables; local copy at
  `doc/developer-notes/vim-syntax-nftables/`), which documents a 2,400-state / ~280-keyword/token
  LL(1)-style lexical/state machine mirroring `parser_bison.y`.

> Path note: all reference copies live in the repository-root `doc/` directory.
> Earlier revisions kept them under `nftables_lark_prototype/doc/`.

## Verdict

The prototype is a **broad but still partial slice**, not a small version of the
full grammar. It now parses the common command/declaration/statement/expression
surface and produces a source-located semantic AST, but name-based production
coverage remains around 15% of the reference grammar.

A **full concrete syntax tree (CST)** is achievable, and Lark is a reasonable
vehicle for it. The main obstacle is **not** the 400+ grammar productions; it is
the **stateful scanner**. `scanner.l` uses 56 flex start conditions and roughly
446 token-return actions, and many keywords are only keywords inside a particular
parser scope. The current grammar uses static terminals, which cannot reproduce
that behavior faithfully.

A **full typed/semantic AST** (nft's internal expression/statement model) is a
much larger job: the Bison semantic actions have to be translated into Python,
along with scopes, symbols, includes, set/map typing, and object resolution.

A **full round-tripping emitter** is a separate project from parsing. The
current emitter is a token joiner for the current subset and is not lossless.

In short:

| Target | Feasibility with current architecture | Verdict |
|---|---|---|
| More declarations/rules in the current style | High | Incremental |
| Full nft command-file **CST** | Medium-high, after replacing the lexer | Feasible |
| Full typed **expression/statement AST** | Medium | Large, staged work |
| Full parser + emitter + semantic checks | Medium-low | Substantial port |
| Behavioral parity with `nft` | Low without a dedicated port | Out of scope for a grammar tweak |

## Current state

The original narrow slice has since been expanded.  These are the measured
numbers after phases 1–3; the architectural verdict above is unchanged.

| Metric | Reference | Prototype |
|---|---:|---:|
| Bison production headers | 486 | 184 Lark rules |
| Named EBNF productions | 433 | 184 Lark rules |
| EBNF productions with a same-named Lark rule | — | 75 |
| EBNF terminal definitions | 359 | 177 Lark terminals |
| Flex start conditions | 56 | none (static Lark terminals) |
| Flex token-return actions | ~446 | 155 scanner tokens matched by name |
| AST dataclasses | nft's `struct expr`/`struct stmt` family | 10 (including `SourceSpan`) |
| Curated syntax corpus | nft regression suite | 79 snippets |
| Tests | nft regression corpus | 166 passing, 4 skipped without nft |

Name-based coverage is 17.3% of EBNF productions, 17.7% of Bison rules, and
about 39–43% of terminal names.  Functional coverage of ordinary command files
is substantially better than the production percentage suggests, because the
common table/chain/rule path is compact.  The detailed matrix is in
`../reports/coverage_matrix.md`; the frozen baseline is in `BASELINE.md`.

### Top-level first-token detector

The hardest part of the grammar is the decision made at the start of every
top-level line.  Bison reaches that decision immediately after reducing `input`;
the corresponding state is **state 1** in
`doc/nftables-tokens-first-level.dot`.  Extracting that state gives the complete,
authoritative dispatch table:

| Kind | First tokens |
|---|---|
| Separators | `newline`, `semicolon` (and `end of file`) |
| Common blocks | `include`, `define`, `redefine`, `undefine` |
| Explicit commands | `add`, `replace`, `create`, `insert`, `delete`, `get`, `list`, `reset`, `flush`, `rename`, `describe`, `import`, `export`, `destroy`, `monitor` |
| Implicit commands (`base_cmd` with an empty verb) | `table`, `chain`, `rule`, `set`, `element`, `map`, `flowtable`, `counter`, `quota`, `limit`, `secmark`, `synproxy`, `tunnel`, `ct` |
| Families (shorthand rule start) | `inet`, `netdev`, `bridge`, `arp`, `ip`, `ip6` |
| Identifier lookaheads | `string`, `last` |

The identifier entry is what makes the first token *open-ended*: Bison reduces
the empty `family_spec` production on `string`/`last`, so an arbitrary identifier
is a legal line start.  That is how `filter input accept` (family omitted) and
the `last ...` keyword-as-identifier form work.

This is implemented twice, deliberately:

- `nftables_lark/first_tokens.py` is the runtime detector.  It splits input into
  top-level statements while respecting comments, quoted strings, line
  continuations, and nested `{ ... }` / `( ... )` groups, then classifies each
  statement's first token.
- `tools/first_tokens_base_cmd.py` reads the DOT file, extracts state 1, writes
  `reports/first_tokens_base_cmd.{md,json}`, and verifies that the runtime constant sets
  match the automaton (`--check`).

The CLI exposes the detector without invoking Lark:

```sh
python3 main.py rules.nft --first-tokens
python3 main.py rules.nft --first-tokens --json
python3 tools/first_tokens_base_cmd.py --check
```

`tools/first_token_rules.py` reports the first tokens of Bison's `rule`
nonterminal. It compares direct rule entry states and lists the additional
tokens accepted by enclosing chain blocks. Run the tool to generate
`reports/first_tokens_rules.{md,json}` or pass `--check` to verify both files.

`tools/first_tokens_all.py` computes grammar-wide FIRST sets from Bison's
XML output. Run it with Bison installed to generate
`reports/first-tokens/first_tokens_all.json` and
`first_tokens_<nonterminal>.json` in the same directory for each production
with children. The combined catalog also includes empty-only helpers.

```sh
python3 tools/first_tokens_all.py
python3 tools/first_tokens_all.py --check
```

`first_tokens` identifies the terminals that can start a production.
`nullable` indicates whether the production can consume no input.
`alternatives` lists the Bison rule number, ordered children, and FIRST set
for each alternative. The terminal catalog keeps the Bison symbol and
human-readable label separate from the literal `spellings` found in
`scanner.l`. A completion client can use those spellings as insertion text
and handle value, layout, and parser-recovery tokens separately. FIRST sets
describe production entry points. Completion after a partial expression
also needs the current grammar and scanner context.

The Lark `line` rule now mirrors the same dispatch: implicit declarations
(`table`, `chain`, `set`, `map`, `flowtable`, `element`, `rule`), object forms
(`counter`, `quota`, `limit`, `ct helper|timeout|expectation|count`, `secmark`,
`synproxy`), `redefine`, and bare shorthand rules starting with a family or an
identifier.  `family_spec` is optional, matching Bison's empty production.

### What works today

- `table <family> <name> { ... }`, table `flags`/`comment` options.
- Nested `chain <name> { ... }` with `type ... hook ... priority ...;`,
  `policy ...;`, `flags ...;`, `devices = { ... };`, and comments.
- `set` and `map` blocks with `type`/`typeof`, `flags`, `elements`, `timeout`,
  `gc-interval`, `size`, `auto-merge`, `constant`, and comments.
- `flowtable` declarations and `counter`/`quota`/`limit` object declarations.
- Top-level declarations without an explicit `add` (`table`, `chain`, `set`,
  `map`, `flowtable`, `element`, `rule`) and `ct helper|timeout|expectation|count`,
  `secmark`, and `synproxy` object forms.
- The common command layer: `add`, `create`, `insert`, `replace`, `delete`,
  `get`, `list`, `reset`, `flush`, `rename`, `export`, `import`, `monitor`,
  `describe`, and `destroy`, including table/chain/set/map/flowtable/object
  targets, rules, and elements.
- `define`, `redefine`, and `undefine` preserved as statements, and nested
  `include` resolution in file-backed CLI parsing.
- Bison state-1 first-token detection, exposed as `--first-tokens` and verified
  against the DOT automaton by `tools/first_tokens_base_cmd.py`.
- Rule statement families: verdicts, relational matches, payload/meta/ct
  matches and assignments, counters, limits, quotas, logging, rejection, NAT,
  masquerade, redirect, queue, dup, fwd, tproxy, synproxy, notrack, flow,
  set/map updates, meters, and inline chains.
- Expression families: layered bitwise/shift/arithmetic/concat expressions,
  ranges, prefixes, IPv4/IPv6/MAC literals, wildcards, variables, set/vmap/map
  literals, `fib`, `osf`, `socket`, `numgen`, and `exthdr`.
- Canonical emission plus parse → emit → reparse tests for all of the above.
- 79-snippet regression corpus, CLI end-to-end tests, and an optional
  `nft --check` fidelity harness.

### What is missing

The following remain outside the current implementation, in rough order of
importance:

- **Stateful scanner parity**: the 56 flex start conditions and their
  context-sensitive keyword/string reclassification are still approximated by
  Lark's contextual lexer.
- **Typed AST and semantic actions**: `Rule.tokens` is still a flat token list.
  There is no expression/statement type model, symbol resolution, set/map type
  checking, or variable substitution.
- **Scanner-level literals and edge cases**: full time/date forms, class IDs,
  raw payload permutations, `exists`/`missing`, and every context-specific
  spelling variant.
- **Rule positions and handles** in every command and accepted order.
- **Named-object references** (`counter name ...`, `limit name ...`) and some
  named set/map references in statement positions.
- **Advanced expressions**: `xfrm`, `hash`, `rt`, `tunnel`, `secmark`, and the
  remaining extension-header/payload families.
- **Symbol scopes and variable substitution.**
- **Lossless formatting**: comments and whitespace are not retained.
- **Differential validation in this environment**: `nft` is unavailable, so
  `tests/test_nft_fidelity.py` skips; the harness and fixtures are ready for a
  controlled environment with nft and `CAP_NET_ADMIN`.


## Two different meanings of "syntax tree"

This distinction matters for planning:

1. **Concrete syntax tree (CST)** — a tree of grammar productions and tokens.
   Lark already produces this via `parse_tree()`. If the grammar is extended,
   the CST is extended with it. This is the most direct interpretation of
   "full nft syntax tree".
2. **Typed semantic AST** — a tree of nft concepts (`Expr`, `Stmt`, `Command`,
   `Table`, `Chain`, `Set`, `Map`, ...), with symbols resolved and types
   checked. The current `parse()` AST is a tiny approximation of this. Bison's
   semantic actions build nft's internal structs; those actions are **not**
   translated in this project.

The prototype's `parse_tree()` path is extensible mostly by grammar work. The
`parse()` path is extensible only by also writing semantic construction code.
The current `Rule.tokens` field is explicitly a placeholder for the latter.

## Layer-by-layer assessment

### 1. Grammar (LALR): high extensibility, medium risk

Lark's LALR parser can express the EBNF grammar. Empty productions, repetition,
optional elements, literals such as `'{'`/`'|'`/`'['`/`']'`, and left recursion
are all supported. Upstream production names can be preserved, as the current
grammar already does.

The friction points are:

- **Mid-rule actions are not grammar.** The many `close_scope_*` productions in
  `parser_bison.y` exist to pop flex start conditions. They must disappear from
  the syntax grammar and become lexer state transitions. Keeping them as empty
  Lark rules would be meaningless.
- **`%prec` and conflicts.** Bison disambiguates with precedence declarations
  and with scanner states. Flattening both into one Lark grammar will expose
  conflicts. Some can be solved with Lark precedence; some require the stateful
  lexer.
- **Ambiguity is intentional in places.** A GLR/Earley fallback could accept a
  wider grammar, but it would be slower and would not by itself reproduce nft's
  scoping rules. LALR plus a faithful lexer is the better target.
- **Scale is manageable but not trivial.** 432 productions is a lot of manual
  transcription. A converter from `doc/nftables.ebnf` to a Lark grammar skeleton
  is feasible, but it will produce a grammar that needs conflict work and
  terminal work; it is a starting point, not a finished parser.

A practical route is to generate the production skeleton from the EBNF (keeping
upstream names), then iterate on conflicts and scanner-state behavior with a
corpus. Hand-porting the 432 productions directly is possible but error-prone.

### 2. Lexer: the main blocker

The current grammar is a static-terminal environment:

```lark
IP: "ip"
IP6: "ip6"
SADDR: "saddr"
IDENT: /[A-Za-z_][A-Za-z0-9_.:-]*/
```

It has no equivalent of flex start conditions. `scanner.l` is fundamentally
stateful:

- 56 declared start conditions such as `SCANSTATE_IP`, `SCANSTATE_TCP`,
  `SCANSTATE_CT`, `SCANSTATE_TYPE`, `SCANSTATE_META`, `SCANSTATE_STMT_NAT`,
  `SCANSTATE_EXPR_*`, and command/monitor/import/export states.
- Global rules (`<*>`) coexist with state-scoped rules. For example, `saddr`
  is a keyword only in ARP/CT/ETH/IP/IP6/FIB/IPSEC states; elsewhere the
  catch-all string rule makes it a string.
- `ip` and `ip6` push states; `close_scope_*` productions pop them. The token
  meaning of later words depends on that stack.
- Unquoted strings are accepted broadly. `{string}` matches
  `([A-Za-z_.])([A-Za-z0-9/_.-])*`, so many words that look like identifiers
  are lexed as `STRING` unless a state-specific keyword rule wins.
- Numbers, hex numbers, timestamps, addresses, MAC addresses, IPv6 forms,
  class IDs, and quoted strings all have custom recognition and conversion.
- `/`, `-`, `:`, `.`, `*`, and `@` are context-sensitive operators/prefixes.
- Comments, line continuations (`\` newline), and `include` buffer handling are
  scanner concerns, not just whitespace.

Lark's **contextual lexer** is not the same as flex start conditions. It can
choose among terminals expected by the LALR state, which helps, but it cannot
push/pop named scopes, cannot selectively reclassify a keyword as a string, and
does not follow flex's "longest match, then first rule" policy. Increasing
terminal priorities is only a global patch and will break contexts where the
same spelling is intentionally not a keyword.

**Recommended fix:** write a stateful tokenizer that ports `scanner.l` (states,
transitions, longest-match, token names, positions) and plug it into Lark through
its custom-lexer hook (`lexer=MyLexer` implementing `Lexer.lex(...)`, or an
equivalent token stream wrapper). This preserves the Bison/Lark grammar as the
authority for structure while reproducing the scanner's disambiguation. It is
more work up front than adding terminals, but it is the only route that scales
to full scanner parity.

The egberts Vim syntax project referenced by `doc/Vimscript.url` corroborates
this diagnosis.  It is a hand-written LL(1)-style highlighter with roughly 2,400
states and ~280 keyword/token families, explicitly derived from
`parser_bison.y`.  It is not a parser and cannot replace `scanner.l`, but it is a
useful second oracle: it shows the same state-dependent keyword shape, and its
group names can be compared against the Lark terminals in
`../reports/coverage_matrix.md`.

The current `IDENT` regex deliberately excludes `:` and `.` so that map
separators and concatenation stay structural.  That is an improvement, but
static terminal priorities still cannot reproduce flex's per-state
reclassification: a spelling such as `saddr`, `size`, or `option` is a keyword
only in some contexts.  Full expression syntax will keep hitting this until the
scanner states are ported.

### 3. AST and semantics: medium extensibility, large surface

For a full CST, semantic work is optional: Lark's tree plus upstream names is
already a syntax tree.

For the current `parse()` API, the AST is still deliberately shallow:

```text
Document -> Table -> {
    Chain -> {ChainOption, Rule(tokens)},
    SetDecl / Flowtable / ObjectDecl(options and items as token lists),
    TokenStatement(table options)
}
Document -> TokenStatement(commands, define, undefine, include)
```

To reach a typed nft model, expect:

- `Command` nodes for every command verb and target.
- `Table`, `Chain`, `Set`, `Map`, `Flowtable`, `Counter`, `Quota`, `Limit`,
  `Secmark`, `Synproxy`, `CtHelper`, `CtTimeout`, `CtExpectation` nodes.
- `Expr` hierarchy: symbol, integer, boolean, string, meta, payload, exthdr,
  ct, rt, fib, osf, xfrm, numgen, hash, socket, unary/binary ops, concat,
  range, prefix, set, map, verdict, and set references.
- `Stmt` hierarchy: match, verdict, payload/meta/ct assignment, counter, limit,
  quota, log, reject, NAT family, queue, dup, fwd, set/map update, meter,
  synproxy, chain control, optstrip, xt, object references.
- A symbol table and scope stack for `define`/`redefine`/`undefine`, variables,
  set/map references, and table/chain names.
- Include handling with an input-descriptor stack and source locations.

The Bison actions are the specification for this layer. They are C code, often
calling helpers such as `expr_alloc`, `payload_expr_alloc`, `symbol_lookup`, and
scanner push/pop functions. They cannot be auto-translated by a grammar tool.
This is where most of the semantic effort will go.

### 4. Emitter: medium-low extensibility

`emitter.py` is honest about its limits: it walks the current dataclasses and
joins rule/statement tokens with heuristics for commas, operators, and ranges. It
has no knowledge of typed expressions, lossless comments, or source spacing.

Two possible goals:

- **Canonical emitter**: define a stable native-syntax rendering for every AST
  node. This is straightforward per node but must be written for the whole AST.
- **Lossless formatter**: preserve comments, whitespace, and original ordering.
  This needs trivia in the CST/AST or a source-preserving design. The current
  grammar discards comments with `%ignore` and does not retain whitespace, so
  this would be a redesign, not an extension.

For testing, canonical emission plus reparsing is sufficient. Do not treat the
current emitter as a source formatter.

### 5. Locations and includes: medium

Lark provides line and column data within each parsed file. The include
reader parses each included file as a complete fragment in its enclosing
grammar scope, then inserts its tree nodes at the directive. Each resolved
node retains its original path and span. This avoids a source map for a
concatenated buffer and prevents delimiters from crossing file boundaries.
Symbol scopes and substitution remain semantic-analysis work.

### 6. Testing and validation: high priority

The current suite covers the original five tests plus grouped fixture round
trips, the 79-snippet corpus, CLI modes, and optional differential checks.  Full
coverage still needs:

- a larger corpus of real `nft -f` files covering each command and expression family,
- golden CST snapshots,
- AST construction tests per node type,
- emit-then-reparse tests (now in place for the current subset),
- differential tests against `nft -c -f` when the executable is available
  (`tools/nft_fidelity.py` and `tests/test_nft_fidelity.py` are ready and skip
  cleanly when nft is absent),
- fuzz/negative tests for lexer states and error recovery.

## Recommended implementation order

1. **Keep the standalone CLI.** `main.py` now supports `--tree`, `--tokens`,
   `--json`, `--emit`, `--check`, stdin, multiple files, and useful parse
   errors without installing the package.
2. **Freeze the current behavior with tests.** Add CLI tests and a few more
   samples before changing the parser.
3. **Build the stateful lexer.** Port `scanner.l` states and token names, wire
   it into Lark as a custom lexer, and keep the existing subset passing.
4. **Lift the grammar from the EBNF.** Generate a Lark skeleton with upstream
   production names, remove action-only `close_scope_*` rules, and resolve
   conflicts against a corpus. Add precedence/associativity declarations where
   the reference relies on `%prec`.
5. **Introduce the typed AST incrementally.** Start with commands and block
   structure, then expression families, then statements. Keep `parse_tree()` as
   the CST escape hatch while `parse()` grows.
6. **Port semantic actions family by family.** Symbols and scopes first,
   then expressions, then statements/objects.
7. **Write the canonical emitter alongside the AST.** Reparse every emitted
   document and, where possible, validate with `nft -c -f`.
8. **Add validation and diagnostics.** Type checks, undefined symbols, bad
   set/map declarations, include errors, and source-located messages.

## Rough effort profile

These are order-of-magnitude estimates for a careful implementation, not
commitments:

| Milestone | Relative effort | Main risk |
|---|---|---|
| Current subset polish + CLI | Done/small | Low |
| Stateful scanner port | Large | Flex semantics and state interactions |
| Full EBNF CST (grammar + scanner, no typed AST) | Medium-large | LALR conflicts and ambiguity |
| Typed AST for all expression/statement families | Large | Semantic action translation |
| Includes, defines, symbols, validation | Large | Scope/typing semantics |
| Lossless emitter | Large | Trivia/source preservation |
| Canonical emitter + differential validation | Medium | Test corpus and nft availability |

A realistic reading is: **the full CST is a worthwhile, bounded project; full
typed semantics and a lossless emitter are a substantially bigger port.** The
prototype is architecturally pointed in the right direction (Lark CST with
upstream names, separate AST builder, separate emitter, source spans), but the
static lexer and token-list rules are the ceilings that have to be removed.

## Bottom line

- Do **not** try to reach full nftables by continuing to add static terminals
  and ad-hoc rules to `nftables.lark`. That path will mis-tokenize context-
  dependent keywords and operators.
- Do **not** discard Lark. Its CST, LALR parser, positions, and custom-lexer
  hook are a good fit for a faithful port.
- The decisive change is a **stateful scanner** derived from `scanner.l`.
- The decisive second change is a **real typed AST** derived from the Bison
  semantic actions, with `Rule.tokens` replaced by statements and expressions.
- Treat `doc/nftables.ebnf` as the grammar skeleton and the PDF as a visual
  cross-check; treat `parser_bison.y` actions and `scanner.l` states as the
  behavioral specification.

## CLI reference

```sh
python3 main.py FILE [FILE ...] [--tree | --tokens | --json | --emit [OUTPUT]]
                    [--check] [--verbose]

python3 main.py tests/sample.nft --tree
python3 main.py tests/sample.nft --tokens
python3 main.py tests/sample.nft --json
python3 main.py tests/sample.nft --emit /tmp/generated.nft
python3 main.py tests/sample.nft --check
cat tests/sample.nft | python3 main.py - --tree
```

Use `--` before a filename that looks like an option.

## Open task — Bison semantic actions

Use the numbered grammar modules for the planned family-by-family port. Start with the existing block audit and record which actions already have tested Python equivalents.

See the [semantic port plan](../IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
