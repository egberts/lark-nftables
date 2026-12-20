# Stage 2 pre-DAG control flow

1. **Choose the scope.** Select one table by family and name and one hook.
   The CFG has an entry for each base chain attached to that hook and includes
   regular and inline chains reached by resolved transfers. Rule order follows
   source commands, including unpositioned inserts. Commands that require
   ruleset state to determine order produce source-located diagnostics.
2. **Build the CFG from optimized IR.** Matches and effects have distinct
   statement nodes. A match advances to the next statement or the next rule.
   A miss skips the rest of the current rule. The dump includes source spans
   and optimized operands.
3. **Model verdicts and continuations.** A jump pushes the next rule or the
   chain end. A goto keeps the stack. An explicit return or chain end pops only
   the matching saved continuation. With an empty stack, evaluation applies
   the policy of the base chain that started it. Accept exits to the next
   base-chain boundary, drop exits to packet discard, and queue exits to
   userspace. The graph records each base chain's priority and policy. Hook
   scheduling stays outside this table-scoped graph. [nftables evaluation and verdict semantics](https://netfilter.org/projects/nftables/manpage.html#_overall_evaluation_of_the_ruleset)
4. **Validate the CFG.** Check edge destinations, rule order, and the stack
   actions attached to verdicts. Walk paths from each base-chain entry. A
   caller resumes only after its callee reaches a return with the matching
   continuation. On an empty stack, the return must enter the original base
   chain's policy. The validator summarizes calls by entry and continuation
   so recursive paths can be checked without a stack depth cutoff.

Inline and named verdict maps emit a hit edge for each resolved key and a miss
edge to the next rule. Named maps use source declarations and source additions.
Hits whose entries depend on runtime state or unresolved updates have an
explicit boundary and a diagnostic.

```sh
./lark_nft -I tests/maintainers \
  tests/maintainers/large-file-typed.nft \
  --dump-cfg --cfg-table inet datatype_verification --cfg-hook forward
```

Add `--json` for node IDs, source spans, map keys, and stack guards. A
`pop` edge requires its continuation at the top of the stack. An `empty`
edge requires an empty stack and the specified entry base chain.

Both dump formats include source-located diagnostics for dangling or invalid
edges, incomplete reachable paths, and cycles in local flow or chain transfers. Transfer
cycles are detected from the chain references, including verdict-map arms.
Packet matches and map arms are treated as possible branches during path
validation. Runtime-dependent boundaries terminate the modeled path.

[Stage 3 DAG construction](stage-3-DAG.md) follows CFG validation.

## Open task — Bison semantic actions

Trace expression and statement actions into typed IR. Compare operator precedence, literal widths and statement order before optimization.

See the [semantic port plan](../../IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
