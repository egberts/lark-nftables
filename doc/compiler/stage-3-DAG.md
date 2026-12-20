
Directed Acyclic Graph (DAG)
===

The DAG stage follows the [pre-DAG control-flow work](stage-2-pre-DAG.md).

## Step 1. Expand reachable execution states

```sh
./lark_nft -I tests/maintainers \
  tests/maintainers/large-file-typed.nft \
  --dump-states --cfg-table inet datatype_verification --cfg-hook forward
```

Add `--json` for structured states, transitions, and diagnostics. Each state
is identified by its originating base-chain entry, CFG node, and saved
continuation stack. The originating entry selects the policy when multiple
base chains reach the same return with an empty stack. The stack is shown
from bottom to top.

Expansion starts at each base-chain entry with an empty stack. A jump pushes
its continuation, a goto preserves the stack, and a return follows the edge
matching the top of the stack and pops that entry. An empty-stack return
follows the originating base chain's policy. Accept, drop, and queue clear
the stack at their outcomes. Match and verdict-map branches retain their
source locations, and runtime-dependent boundaries end the modeled path.

States appear in discovery order. Structural CFG failures produce diagnostics
and an empty expansion. Cycles in the chain-transfer graph that contain a jump
also block expansion because the saved continuation stack can grow indefinitely.

## Step 2. Check the expanded graph for cycles

The cycle check follows enabled transitions between full execution states.
It reports a closed path through state IDs and transition kinds in text and
JSON. The diagnostic points to the transition that closes the cycle and,
for a multi-edge cycle, includes the source location of the first transition.
A chain-transfer cycle made of goto edges can be expanded finitely. Its path
through the execution states can also contain a call paired with its return.
The dump retains those states, transitions, and the original CFG diagnostic.

## Step 3. Order the acyclic graph

```sh
./lark_nft -I tests/maintainers \
  tests/maintainers/large-file-typed.nft \
  --dump-dag --cfg-table inet datatype_verification --cfg-hook forward
```

The DAG dump lists each state after all of its predecessors. It starts with
states that have no incoming transitions, in discovery order, and appends
newly ready states as their predecessors are processed. State IDs, saved
stacks, transitions, and source locations carry over from `--dump-states`.
With `--json`, the `order` array lists state IDs in the order shown.

When a cycle prevents ordering, the dump displays the expanded graph and its
source-located diagnostics. The JSON `order` field is `null` whenever a
complete order is unavailable.

Verification on `large-file-typed.nft` compares the state records and full
transition list with `--dump-states` and checks that every transition points
forward in the order. It also checks the jump continuation, the return to
that continuation, the base-chain policy, and the verdict-map branches.

The Egbert `inet filter` forward graph was verified with Lark 1.2.2 at
541 states and 745 transitions. [Stage 4 data dependency analysis](stage-4-DDA.md)
uses the verified execution graph to trace reads back to the writes that can
reach them.

## Open task — Bison semantic actions

Trace verdict actions through jump, goto and return lowering. Verify that a shared target reached by two callers preserves both continuations.

See the [semantic port plan](../../IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
