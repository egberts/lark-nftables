# Architecture

## From text to names

`parse_tree` uses a cached Lark LALR parser and returns the concrete syntax
tree (CST). With include resolution enabled, the resolver searches configured
paths and tracks source files. `parse` builds a Document from syntax nodes.
The emitter consumes this AST directly, so round-trip tests can run without
the analysis passes.

`collect_declarations(document)` exposes pass one. An Occurrence records its
identifier site, traversal order, entry index and lexical scope. Declarations
group occurrences under symbol IDs. This lets two tables reuse a chain name.

`precompile(document)` runs collection internally, then binds uses against
the resource and variable indexes. Binding retains candidates and exposes a
single declaration only for resolved uses. The result also carries datatype
and constant information and diagnostics merged in source order.

## From names to packet outcomes

- Rule analysis checks expressions, constants, references and control flow.
  Lowering converts rules to an intermediate representation (IR).
  Optimization works on that representation.
- The control-flow graph (CFG) describes possible transfers. Execution
  states carry caller context so a return after a jump can resume at the
  correct rule. A goto does not push the same continuation.
- Data-dependency analysis (DDA) tracks which writes may reach a read.
  Packet propagation tracks possible values along the execution directed
  acyclic graph (DAG). These answer different questions. A reaching mark
  write alone does not tell you which packets match a later mark test.
- PacketFacts combines an IPv4 space with uncertainty diagnostics. At a
  merge, possible spaces are unioned and uncertainty follows reachable paths.

These are separately callable layers. Printing a syntax tree does not run
the analysis pipeline. See [source mapping](SOURCE-MAPPING.md) for tests.

## Open task — Bison semantic actions

Keep the numbered grammar responsible for syntax. Handle scanner context at tokenization time, construct source-located nodes in ast_builder.py, and reuse precompile.py for scope and binding. Preserve the timing of actions needed before the next token. A post-parse tree walk alone cannot change earlier tokenization.

See the [semantic port plan](IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
