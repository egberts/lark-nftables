# Compiler pipeline

Parsing produces the AST. The compiler currently implements Passes 1–9.
The remaining stages are planned.

| Pass | Name | Responsibility |
| --- | --- | --- |
| 0 | Parsing | Source text → CST → AST |
| 1 | Symbol collection | Collect declarations and establish scopes |
| 2 | Name binding and static semantic checks | Bind scoped names, resolve collection datatypes and elements, and validate family, chain, hook, and protocol context |
| 3 | Expression type checking | Validate operand and expression compatibility across rules and statements |
| 4 | Rule constant evaluation | Extend constant evaluation to rule expressions and statements |
| 5 | Control-flow analysis | Analyze jumps, gotos, returns, and verdicts |
| 6 | Dependency analysis | Analyze object dependencies and circular references |
| 7 | Ruleset analysis | Detect redundant, contradictory, or unreachable rules |
| 8 | AST lowering | Produce a normalized intermediate representation |
| 9 | Optimization | Simplify expressions and identify optimization opportunities |
| 10 | Backend | Generate output or expose language intelligence |


# AST pre-compilation and identifier binding

`precompile(document)` runs two passes over the AST. Pass 1 inventories named
declarations and scopes. Pass 2 binds name uses, checks the resource kind at
each use, resolves set and map datatypes, checks their elements, and validates
static context. The result contains
source-located declarations, bindings, datatype resolutions, and diagnostics.

From the workspace root, print scoped definitions, identifier occurrences,
bindings, and diagnostics for the sample.

```sh
./lark_nft nftables_lark_prototype/tests/sample.nft --precompile
```

Use `--dump-pass1` to stop after collection and see scoped definitions,
every identifier site, collection diagnostics, and source-based `list` views.

```sh
./lark_nft nftables_lark_prototype/tests/sample.nft --dump-pass1
```

The views cover the supported plural `list` forms. Each resource appears once
per view with its scope and the corresponding named `list` command. Sets and
maps have separate views, and the legacy `list flow tables` spelling lists
meters. The connection-tracking views show which commands require a table
scope. `list ruleset` inventories named declarations. Live hook registrations
require kernel state, so `list hooks` is shown as unavailable. The report
describes source declarations, including declarations targeted by later
commands in the file.

Use `--dump-pass2` to see name bindings and datatypes. The report shows each
use's scope and location, its status, and every declaration site for each
candidate symbol. Resolved uses show their scoped ID. The `Datatypes` section
shows the declared `type` or inferred `typeof` for each collection clause,
with its scoped ID, key and value components, and source location.
`Constants` shows evaluated `define` and `redefine` initializers. `Evaluated
collection elements` shows the original and folded forms of changed element
lists. The JSON fields are `constants` and `evaluated_elements`.

```sh
./lark_nft nftables_lark_prototype/tests/maintainers/large-file.nft --dump-pass2
```

Add `--json` for a structured report. Pass 2 JSON embeds each use under
`reference`, its candidate declarations under `declaration_sites`, and type
results under `datatypes`. An unresolved component is `null` in JSON. In the
inventory reports, identifier numbers refer to occurrence order, and each
definition lists its identifiers in `declaration_sites`. Its `identifier`
field points to the first site. A `duplicate-create` diagnostic links to the
earlier declaration through `previous_identifier`. The text report prints
both source locations. Diagnostics appear in the report even if some
references fail to bind. A parse failure exits with an error.

```python
from nftables_lark import parse, precompile

document = parse(source, source_name=path, resolve_includes=True)
result = precompile(document)
for binding in result.bindings:
    site = binding.reference.site
    symbol_id = binding.declaration.symbol_id if binding.declaration else None
    print(site.role, site.name, binding.status, symbol_id)
```

The supplied conversation initially explored a broader compiler pipeline and
then narrowed the immediate work to the two AST passes. Its guiding decision
was to preserve nftables semantics before deriving analysis graphs.
[Shared ChatGPT thread](https://chatgpt.com/share/6b1f3bd3-b6b4-83ea-86fb-4ab455c428da?ogimg=plain)

## What the parser provides today

`parse_tree()` returns the source-positioned Lark CST. `parse()` lowers that
tree into a `Document` AST. Bare `table` declarations become `Table` nodes,
with `Chain`, `SetDecl`, `Flowtable`, and `ObjectDecl` nodes for nested
declarations. `SetDecl.kind` distinguishes sets from maps. Explicit command
forms such as `add table` and top-level forms such as `chain inet t c` are
stored as `TokenStatement`. The AST preserves rule order and flattens rule
expressions to token strings. The CST retains the grammar structure needed
to recover name roles and precise locations where those forms are modeled.
The thread assumes full syntax coverage. The checked-in baseline documents a
supported subset, which is the starting point for this milestone.
[Baseline](../BASELINE.md) ·
[CST and AST notes](../EXTENSIBILITY.md#two-different-meanings-of-syntax-tree),
[AST classes](../../nftables_lark_prototype/nftables_lark/ast.py), and
[AST builder](../../nftables_lark_prototype/nftables_lark/ast_builder.py).

`IDENTIFIER` here means a name in a declaration or reference position. The
Lark `identifier` production wraps `IDENT`. Upstream Bison's `identifier`
accepts `STRING` and the keyword `LAST`. Even within an `identifier` production,
the role comes from context. A payload field, hook name, priority label, or
bare expression value has different semantics from a table or chain name.
The AST builder attaches ordered identifier syntax to each top-level entry,
including structured names inside flattened commands and rule bodies. Each
occurrence carries its identifier span and its top-level AST entry index.
[Lark grammar](../../nftables_lark_prototype/nftables_lark/grammar/nftables.lark) ·
[Bison reference](../parser_bison.y) ·
[Identifier lowering](../../nftables_lark_prototype/nftables_lark/identifier_syntax.py)

## Pass 1 · Collect declarations and scopes

- Walk the identifier syntax on `Document.entries` once, in document order.
  This visits nested declarations and lexical scopes in place, including
  table and chain blocks inside top-level commands.
- Give each scoped resource a stable ID within the compilation. The first
  declaration assigns the ID. Repeated adds and bare declarations for the
  same resource share it. Each occurrence retains its spelling, kind, scope,
  source order, and span. Index tables by `(family, table_name)` and children
  by `(table_key, namespace, name)`. Normalize an omitted family to `ip`, as
  the AST builder and Bison already do for table names.
- Inventory tables, chains, sets, maps, flowtables, and named stateful
  objects. Preserve each object's subtype, including supported `ct` forms and
  tunnels. Model sets and maps with distinct kinds under one collection
  namespace. The Bison grammar adds both to the same table set list and uses
  the same name production for both. A consuming operation still constrains
  the allowed kind.
- Collect declaration occurrences from nested blocks and top-level implicit
  and explicit add/create forms. If an explicit `create` targets an ID that
  was declared earlier in document order, report `duplicate-create` at the
  command and retain the first declaration's location. Earlier included
  declarations count at the include site. Repeated adds and bare declarations
  keep sharing the same ID. Commands such as `list`, `flush`, and `delete`
  contribute targets and operations. Handle selectors carry numeric IDs.
  A chain rename carries an existing target and the new spelling with the
  rename operation as its provenance.
- Collect `define` and `redefine` declarations in a separate lexical
  namespace. Their initializers see the previous bindings. `undefine`
  removes the current scope's binding. Included entries join the enclosing
  scope at the include site when expansion is enabled. An unexpanded
  include produces a diagnostic.

## Pass 2 · Bind name uses and check collections and context

Walk the same ordered entries with the declaration index and current scope.
Record each use with its role, expected namespace or kinds, spelling, and
source span. Bind rule targets and `jump`/`goto` to chains. Bind collection
lookups and element updates to sets or maps, flow-offload targets to flowtables,
and named object uses to the expected subtype. Interpret `@` in context, since
it also appears in other syntax such as raw payload access. Resolve `$name`
according to the lexical directives visible at that occurrence. Preserve
distinct `jump` and `goto` roles for later control-flow analysis.

Set and map declarations carry structured type clauses in the AST, including
top-level add/create commands and clauses from expanded includes. Pass 2
resolves the named types in `type` and derives `typeof` types for supported
payload, metadata, conntrack, and other selectors. It preserves concatenation
order, map key and value types, and the map value's `interval` modifier. A
selector outside the supported mappings produces an `unresolved-typeof`
diagnostic at the clause, and an unrecognized declared name produces
`unknown-datatype`.

The `Datatypes` section lists those collection clauses. It is empty for a
file with no typed set or map declarations, even when rules use packet
fields with known types.

Pass 2 checks literal set elements and map keys and values against the
resolved components of their datatype. This covers initializers and explicit
or implicit element commands whose targets resolve in the document. It checks
concatenation arity, address families, numeric widths, verdicts, and the
presence of map values where required. It also detects mismatched kinds for
locally declared object-map values. Lookup and removal commands may use
just the map key. Mismatches appear in the text and JSON forms of
`--dump-pass2` at the offending expression, including included-file locations.
Contextual literals such as service names and numeric IPv4 addresses remain
eligible for conversion. Before checking collection elements, Pass 2 expands
`$define` references using their lexical bindings. It folds supported integer
operations and preserves ranges, prefixes, and concatenated components. A
set or map constant can supply an entire `elements` initializer or element
command. Type mismatches after expansion point to the use in the collection.
Host-dependent name lookup and evaluation across rule expressions remain
later work.

Context checks validate base-chain type and hook combinations for the table
family, ingress and egress device attachment, regular-chain policy and
`jump`/`goto` restrictions, and flowtable hook declarations. For rules,
Pass 2 checks supported statement restrictions (NAT, forwarding, flow offload,
and reject) against the family and any declared base-chain hook. It also
checks rule-local packet family and transport constraints from header selectors
and positive protocol guards, including literal sets and resolved constants.
IPv6 extension headers and generic transport selectors can leave the transport
protocol undetermined. Context diagnostics in `--dump-pass2` point to the
offending selector, statement, target, or hook. A regular chain's inherited
execution context depends on its callers and is deferred to control-flow analysis.
`inet` and `netdev` support device-bound ingress chains. `netdev` also
supports device-bound egress chains. A declaration with no device attachment
gets a diagnostic even on kernels that allow it.

The index can bind a use to a declaration later in the file. This establishes
a source-level binding. Command execution order and live ruleset state may
affect whether nft can use that declaration. Numeric handles, rename results,
and command targets absent from the input are returned as `pending-ruleset`.
The other statuses are `resolved`, `ambiguous`, `wrong-kind`, `unresolved`,
and `unsupported`. Ambiguity requires multiple scoped candidates, such as a
set and map with the same name in one table. Resolved bindings expose the
chosen symbol and its declaration occurrences. [Pre-compilation implementation](../../nftables_lark_prototype/nftables_lark/precompile.py)

The binder records computed targets such as `jump $target` as unsupported
and still binds the `$target` variable occurrence. A hand-built AST without
identifier annotations yields structural declarations and diagnostics for
opaque token statements. Canonical emission continues to use the original
AST fields and tokens.

## Pass 3 · Check rule expression types

The AST retains structured rule operands alongside the original tokens used
for emission. Pass 3 checks literal matches and assignments to supported
packet, metadata, and conntrack fields. It also checks the component count
and datatypes of set and map lookup keys, map results assigned to fields,
and the verdict result required by `vmap`. Named collections and
`$define` constants use Pass 2's scoped bindings. Anonymous set and map
members are checked in the context of their selector and consumer.

```sh
./lark_nft nftables_lark_prototype/tests/sample.nft --dump-pass3
```

Add `--json` for rule and operation counts and source spans. The report
contains Pass 3 diagnostics. Earlier binding, declaration, and context
diagnostics remain available through `--dump-pass1` and `--dump-pass2`.
Checks use known selector datatypes and widths. Host-dependent names,
unresolved lookups, and selectors without a known datatype may leave checks
inconclusive.

To exercise collection types and lookups at maintainer-file scale, run both
dumps on [large-file-typed.nft](../../nftables_lark_prototype/tests/maintainers/large-file-typed.nft).
It includes the original ruleset and adds sets and maps with `type` and
`typeof` clauses.

## Pass 4 · Evaluate rule constants

Pass 4 reuses Pass 2's scoped `$define` bindings and folds AST operands in
matches, assignments, inline collections, and statement arguments. It evaluates
supported integer arithmetic and bitwise operations, including constant parts
of expressions that also read packet or connection state. It preserves range
endpoints, prefix semantics, and concatenation order. Lookups in named sets
and maps still depend on the ruleset at runtime.

```sh
./lark_nft -I nftables_lark_prototype/tests/maintainers \
  nftables_lark_prototype/tests/maintainers/large-file-typed.nft --dump-pass4
```

The report shows each changed operand with its original and folded values.
Evaluation failures, such as an undefined constant or invalid shift, point to
the operand in the rule. Add `--json` for structured values and source spans.
Pass 4 uses the parsed AST without modifying the tokens used for emission.

## Pass 5 · Inspect chain flow

Pass 5 reads source-rule order and uses scoped bindings and constants to
identify targets. A `jump` saves the next rule or chain-end continuation.
A `goto` inherits the existing return path. A `return` or falling off the
end of a regular chain resumes a saved jump when one exists and otherwise
applies the entry base-chain policy. The report also shows what `continue`,
`accept`, `drop`, and `queue` do at each site.

```sh
./lark_nft -I nftables_lark_prototype/tests/maintainers \
  nftables_lark_prototype/tests/maintainers/large-file-typed.nft --dump-pass5
```

Add `--json` for structured rule, target, continuation, and diagnostic spans.
The verdict map report lists source entries and the continuation on a
lookup miss. The analysis uses the rules and entries visible in the file.
Position-dependent commands are marked pending, and live ruleset changes
and hook ordering remain outside this source report.

## Pass 6 · Trace dependencies and circular references

Pass 6 reports source references from rules and declarations to the scoped
chains, collections, named objects, and constants they use. It also reports
which rules a chain contains, the destination chains named by verdict-map
entries, and named object values stored in typed maps.

```sh
./lark_nft -I nftables_lark_prototype/tests/maintainers \
  nftables_lark_prototype/tests/maintainers/large-file-typed.nft --dump-pass6
```

Add `--json` for subject IDs, dependency roles, source spans, and the
individual steps in each reported circular reference. Cycle checks follow
source dependencies directly over the AST bindings. Rule predicate
reachability and live ruleset changes are handled separately from this
source analysis.

## Pass 7 · Check rule contradictions and shadowing

Pass 7 checks leading matches for contradictory packet-family, protocol,
address, and scalar constraints. It compares rules within each source-ordered
chain to identify matches already covered by an earlier terminating verdict.
Identical verdict behavior in a later rule without side effects is reported
as redundant. Other fully covered rules are reported as unreachable.

```sh
./lark_nft -I nftables_lark_prototype/tests/maintainers \
  nftables_lark_prototype/tests/maintainers/large-file-typed.nft --dump-pass7
```

Add `--json` for the rule, finding, and related source spans. Coverage uses
supported literal predicates, including ranges, prefixes, and plain inline
sets. Packet edits and returning jumps invalidate earlier conditional
coverage. Ruleset edits and ambiguous insertion points can prevent
source-order findings. The pass checks individual earlier verdicts within
a chain and leaves cross-chain packet reachability for later analysis.

## Pass 8 · Lower to the normalized IR

Pass 8 lowers the annotated AST into scoped symbols, declarations, ordered
rule statements, and source entries. It carries declaration options, hook
priorities, resolved collection types, and source spans through lowering.
Expressions keep their structure and bound symbol IDs. When an operand folds
to a constant, the IR records the folded value alongside the original
expression.

```sh
./lark_nft -I nftables_lark_prototype/tests/maintainers \
  nftables_lark_prototype/tests/maintainers/large-file-typed.nft --dump-pass8
```

Add `--json` for all IR records, including command tokens, operand trees,
reference status, and locations from included files. The IR preserves source
entry and statement order, including insert and replace commands. Statement
kinds without dedicated lowering retain their source tokens and spans.
The report carries binding diagnostics from pre-compilation.

## Pass 9 · Simplify IR expressions

Pass 9 makes a copy of the normalized IR and applies local rewrites. It
materializes constant folds when the operand type is known, removes supported
bitwise identities, and simplifies plain anonymous membership sets of typed
literals. The pass keeps packet reads, rule order, statements, and verdicts
in place. Statements and commands retain their original source tokens.

```sh
./lark_nft -I nftables_lark_prototype/tests/maintainers \
  nftables_lark_prototype/tests/maintainers/large-file-typed.nft --dump-pass9
```

Each opportunity records the expression before and after the rewrite, its
source span, and the rule, symbol, or entry that owns it. Add `--json` for the
optimized IR and the opportunity list. Named lookups, verdict maps, and
collection members with options keep their existing behavior.

## Representative input

```nft
table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;
        ip saddr @allowed jump inspect
        counter
    }
    set allowed { type ipv4_addr; }
    chain inspect { return; }
}
```

The CST has `hook_spec`, `policy_spec`, and two `rule` nodes in `chain_block`.
The first rule has `match_stmt` with `at_expr` for `@allowed` and `verdict_stmt`
with `verdict_expr` for `jump inspect`. The AST stores the chain metadata in
`ChainOption` nodes and the two rules as `Rule.tokens` in the original order.

Pass 1 inventories `inet filter`, its chains `input` and `inspect`, and
its set `allowed`. Pass 2 associates the first rule's lookup and chain
transfer with `allowed` and `inspect`, both declared later in the file.
`saddr`, the hook name `input`, and the anonymous `counter` contribute no
ruleset name use.


## Planned expression-wide type analysis

Every expression and symbol should acquire a datatype, whether explicitly declared or implicitly inferred.

For example:
```nft
define SSH_PORT = 22

table inet firewall {
    set trusted_hosts {
        type ipv4_addr
        elements = { 192.168.1.10 }
    }

    chain input {
        ip saddr @trusted_hosts tcp dport $SSH_PORT accept
    }
}
```


Your semantic model would associate types with the following:

Expression	Resolved datatype
 - SSH_PORT	Integer constant, contextually convertible
 - trusted_hosts	Set of ipv4_addr
 - 192.168.1.10	ipv4_addr
 - ip saddr	ipv4_addr
 - @trusted_hosts	Set reference of ipv4_addr
 - tcp dport	inet_service
 - $SSH_PORT	Contextually resolved to inet_service
 - accept	Verdict

Unlike many conventional programming languages, nftables relies heavily on contextual type inference.

For example, the literal 22 could represent a port number, packet mark, TTL, protocol number or ordinary integer, depending on its surrounding expression.

### Datatype descriptor

I would establish a dedicated datatype registry containing attributes such as:

```Python
@dataclass(frozen=True)
class NftDatatype:
    name: str
    bit_width: int | None
    byte_order: str | None
    base_type: str | None
    signed: bool
    symbolic_values: dict | None
    minimum: int | None
    maximum: int | None
```

Representative registry entries:

Datatype	Width
 - ipv4_addr	32 bits
 - ipv6_addr	128 bits
 - ether_addr	48 bits
 - inet_service	16 bits
 - inet_proto	8 bits
 - mark	32 bits
 - iface_index	32 bits
 - uid	32 bits
 - gid	32 bits
 - verdict	Special
 - string	Variable
 - integer	Context-dependent
 - Concatenation	Composite

These descriptors are a proposed abstraction, not a direct reproduction of libnftables' internal datatype structures.

## Type-checking examples

Once types have been resolved, validate compatibility between expressions.

Expression	Expected result

```
ip saddr 192.168.1.1	Valid
ip saddr 2001:db8::1	Type mismatch
tcp dport 443	Valid
tcp dport 70000	Out of range
ip ttl 256	Out of range
meta mark 0x1234	Valid
ip saddr @ipv6_hosts	Set datatype mismatch
ip saddr . tcp dport @allowed	Validate composite datatype
```

Your type checker should handle coercion, range checking, bit widths, byte order, concatenation, set membership, map keys, map values and operator compatibility.

This is where the compiler begins to provide genuinely useful semantic diagnostics rather than merely syntax diagnostics.

## Constant evaluation examples

Also known as constant folding or compile-time expression evaluation.

```ini
define BASE_MARK = 0x100
define VPN_MARK = $BASE_MARK | 0x20
define SSH_PORT = 22
define PORT_OFFSET = 1000
```


The evaluator can compute:

Symbol	Evaluated value

-  `BASE_MARK`	0x100
- `VPN_MARK`	0x120
- `SSH_PORT`	22
- `PORT_OFFSET`	1000

It should also detect circular variable dependencies, division by zero, invalid shifts, overflow and expressions that cannot be evaluated at compile time.

Constant evaluation and type resolution will likely need to cooperate rather than operate in a strictly linear order.
