# Stage 5. Symbolic packet-space analysis

Use the [execution DAG](stage-3-DAG.md) to determine which packets can
reach each state and take each edge. The DAG supplies rule order, verdicts,
and caller-specific continuations. The optimized IR supplies typed
operands, and [DDA](stage-4-DDA.md) identifies where modeled values come
from. A reaching definition identifies a possible source of a value.
The symbolic transfer for that definition determines the value itself.

Start with one selected table and hook and a single base-chain entry per
analysis. If the selection has several base chains, analyze each with an
independent entry domain. Outcomes describe execution within that entry's
graph. For example, `accept` at that entry leaves later base chains and
hooks outside the result.

## Step 1. Define the packet domain and its operations

`nftables_lark.packet_space` implements the IPv4 domain and its set
operations. `IPv4Region` uses inclusive integer intervals for source and
destination addresses (32-bit), IP protocol numbers (8-bit), and visible
TCP or UDP ports (16-bit). `IPv4PacketSpace.full()` has three disjoint
regions. One covers all protocol numbers with ports unavailable, one
covers visible TCP port pairs, and one covers visible UDP port pairs.
Port zero is a value in the visible regions. `None` represents unavailable
ports and applies to both ports together.

The entry domain can include TCP and UDP packets whose ports are
unavailable, such as fragments that reach the hook without an exposed
transport header. Step 1 leaves visibility as an explicit part of the
domain. A later stage can narrow it when hook-specific information about
fragmentation or reassembly is available. For an `inet` chain, this
model covers the IPv4 subset.

`IPv4PacketSpace` stores a finite union of disjoint regions and supports
intersection, difference, union, and emptiness. Difference slices a
region along the overlapping intervals and retains the slices outside
the overlap. Adjacent regions can remain separate. `representative()`
returns a tuple of modeled fields as an `IPv4Packet`, or `None` for an
empty space.

`tests/test_packet_space.py` checks boundaries, adjacent intervals,
visibility, and the full and empty spaces. A small fixture compares
intersection, union, and difference against exhaustive packet
enumeration.

## Step 2. Lower supported predicates into packet spaces

`--dump-predicates` lowers each match statement from the optimized IR to
its IPv4 match space. It prints the rule ID, source location, and number of
matching regions. Add `--json` for the inclusive interval bounds and
structured diagnostics.

```sh
./lark_nft tests/egbert.net/nftables-live.nft --dump-predicates --json
```

Supported selectors are `ip saddr`, `ip daddr`, `ip protocol`,
`meta l4proto`, and TCP and UDP source and destination ports. Operands
include IPv4 addresses and CIDR prefixes, numeric protocols and ports,
the protocol names `icmp`, `tcp`, and `udp`, ranges, inline sets, and
folded constants. Ordered comparisons take a scalar. A negated port
match is evaluated only for packets with visible ports of the matching
protocol.

Named set membership uses a single source declaration with a compatible
scalar datatype and its initializer as the snapshot. This assumes a fresh
ruleset load and complete source input. Dynamic or expiring sets, element
edits, and rule updates to a set make its membership unsupported. Command
replay and system service-name resolution are outside this implementation.

An unsupported predicate has a null space in JSON and a diagnostic at the
unsupported selector or operand. Where applicable, the diagnostic also
points to the declaration, option, or command that makes a set snapshot
uncertain. A computed empty match space has an empty region list.
`tests/test_packet_predicates.py` verifies exact matches and these
diagnostics with small source fixtures.

## Step 3. Propagate packet spaces through the DAG

`--dump-packet-spaces` walks the execution DAG in topological order for
an `ip` or `inet` table and a selected hook. Each base-chain entry gets
an independent full IPv4 domain. At joins, the analyzer unions the
incoming spaces. For a supported predicate space `P` and incoming
space `S`, the match edge receives `S ∩ P` and the miss edge receives
`S \ P`. These spaces are disjoint and their union equals `S`.

Both edges of an unsupported predicate carry the incoming upper bound
and the source-located reason. The report preserves uncertainty through
joins and later matches. A split can still prove its edge empty by
excluding every packet in the upper bound.

Existing jump, goto, return, and verdict edges preserve state IDs and
saved continuations. Runtime boundaries retain the space reaching them.
Unmodeled map conditions and conditional effects mark the affected edges
as approximate. A continuing write widens the fields that the analyzer
cannot resolve. A lookup miss skips the write and keeps the arriving
field constraints. Step 5 adds transfers for static lookups and marks.

## Step 4. Report and verify the first reachability findings

```sh
./lark_nft tests/egbert.net/nftables-live.nft \
  --dump-packet-spaces --cfg-table inet filter --cfg-hook forward
```

The text dump labels spaces as exact, upper bounds, or empty. Add
`--json` for interval bounds, base-chain entry IDs, saved continuations,
and source-located uncertainty on each state or edge.

- `unreachable-rule` identifies an existing DAG rule-entry state with an
  empty incoming upper bound. Rules that have no state in this DAG are
  outside the report.
- `empty-match` identifies a predicate with a nonempty incoming space
  and an empty match edge. If the incoming space is approximate, the
  finding retains its uncertainty. Emptiness is still conclusive within
  the selected domain, while actual entry to the predicate may be unknown.

A nonempty upper bound only indicates possible reachability. Findings
are scoped to their execution state, including its base entry and caller
continuation. They do not assign a cause such as shadowing or identify a
concrete witness.

Small fixtures verify exact splits, a saved return joining the caller's
miss path, empty matches, unreachable rule entries, and uncertainty at
joins and runtime boundaries. Both Egbert fixtures retain all 541 states
and 745 transitions at `inet filter` / `forward`. Each reports 52
unreachable rule-entry states and one empty match, at
`filter-forward-red-tcp.nft:14` in the split fixture and
`nftables-live.nft:663` in the export. The typed maintainer fixture
retains 32 states and 43 transitions at `inet datatype_verification` /
`forward` and reports no empty matches or unreachable rule entries.

## Step 5. Transfer static maps and verdict maps

The IPv4 domains in `--dump-packet-spaces --json` now include unsigned
32-bit `meta_mark` and `ct_mark` intervals. Both start unconstrained. A
constant mark assignment changes its destination and preserves the
other fields. A computed mark value outside the current model widens
its destination and reports uncertainty. Packet regions keep the
relationship between the lookup key and the resulting mark through joins.

Static inline and named maps support keys made from the IPv4 address,
protocol, and visible TCP/UDP port selectors, including concatenated
keys. Each verdict-map edge takes its own key space. A value map feeding
a mark assignment applies that arm's mark on the hit edge. A miss takes
the incoming space minus all keys and preserves both incoming marks.
Existing DAG edges still determine the verdict and saved continuation.

Named maps use one source declaration as the snapshot. Dynamic sets or
maps, expirations, edits that require command replay, overlapping keys,
and unsupported operands retain the conservative lookup behavior. The
diagnostic points to the lookup or the source of uncertainty.

Verified on `large-file-typed.nft` at `inet datatype_verification` /
`forward`. The report retains 32 states and 43 transitions.

- Line 51 sends `192.0.2.1 . 443` to the named verdict-map arm.
- Line 54 sets `meta mark` to 32 for the map hit on `192.0.2.1`.
  The miss preserves the arriving mark, and line 55 sets the joined
  packet space's `meta mark` to 278.
- Line 58 partitions visible UDP port 53 and 123 into separate verdict
  arms. Other modeled packets take the miss.

Further Stage 5 coverage includes IPv6, computed mark expressions,
dynamic collections, connection state, NAT, and cross-hook propagation.
The current compiler plan defines five numbered stages. These coverage
extensions have no assigned later stage.

## Open task — Bison semantic actions

Check that translated predicates and effects preserve packet partitions. Require an uncertainty diagnostic when an action has no precise packet model.

See the [semantic port plan](../../IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
