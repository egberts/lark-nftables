# Project specification

This Python prototype reads native nftables command files for offline
inspection, canonical emission and static analysis. The reference target
is the repository's nftables 1.1.7 grammar subset. The original compiler
request is preserved in [TODO](../TODO.md).

## Observable behavior

1. Expose a concrete syntax tree for grammar inspection and a source-located
   AST for analysis. Keep included-file origins available for diagnostics.
2. Inventory identifier sites across the document before binding uses.
   Distinguish names by resource kind and scope, including family and table.
   Respect lexical scope and order for variables. Report ambiguous or missing
   bindings without silently choosing a candidate.
3. Preserve rule order and meaningful syntax across parse, emit and reparse.
   Formatting may change. Test semantic fields separately from source offsets.
4. Support analysis of typed rules, control transfers, data dependencies and
   IPv4 packet reachability within the selected execution scope. Preserve
   uncertainty when a predicate or effect cannot be modeled precisely.

## Acceptance example

Parse `table ip t { chain a { jump b; } chain b { return; } }`.
The inventory should contain both chains. The jump should bind to the
local b even though it appears later. Rename the target declaration and
verify that the unresolved use is diagnosed at the reference. A chain
named b in another table must not satisfy it.

Kernel installation and whole-host policy verification are outside scope.
See [limitations](KNOWN-LIMITATIONS.md) for how to interpret results.

## Open task — Bison semantic actions

Account for the entire semantic behavior of parser_bison.y across the modular grammar. Roughly 348 items is a planning estimate. Completion requires evidence for every alternative with an action, including implicit behavior relied on by callers. Preserve values, ordering, locations, scope transitions and diagnostics. Explain any C-only bookkeeping with no Python equivalent.

See the [semantic port plan](IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
