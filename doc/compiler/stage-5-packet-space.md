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

Process states in topological order. Seed the selected entry with its
packet domain, then union incoming spaces at joins. For an exact predicate
space `P` and incoming space `S`, send `S ∩ P` to the match edge and
`S \ P` to the miss edge. These two spaces should be disjoint and their
union should equal `S`. For non-exact predicates, carry a conservative
superset on each edge and record the reason.

Use the existing jump, goto, return, and verdict edges. Retain state IDs,
saved continuations, and source spans for explanations. Record the
remaining packet spaces at runtime boundaries. If a modeled transition
continues after an unknown effect, discard any affected field constraints
before propagation.

## Step 4. Report and verify the first reachability findings

Add a dump for entry assumptions, spaces at states and edges, and
source-located findings. An empty conservative upper bound proves
unreachability within the stated domain. A nonempty approximation only
indicates possible reachability. Show a concrete witness only when its
path can be validated. Distinguish an unreachable rule entry from an
entered rule whose match branch is empty. Claim shadowing only when
earlier rules account for that empty match space.

Verify exact splits, joins, chain returns, and empty-match findings on
hand-checked fixtures. Compare results to exhaustive evaluation over
small finite domains. Run both Egbert fixtures and the typed maintainer
fixture to check that DAG topology and provenance are preserved and that
unsupported operations appear with their source locations.

## Step 5. Extend coverage with explicit transfer semantics

After the first milestone, add IPv6, static map and verdict-map arms,
and scoped transformations such as constant mark assignments. Split a
map lookup into key hits and a miss, applying a map-backed write on the
hit edge only. Use DDA to identify reaching mark definitions, and keep
the relationship between a packet and its mark through joins. Preserve
the packet space on a miss unless another modeled effect changes it.

Add dynamic collections, connection state, NAT, and cross-hook
propagation as their runtime semantics and validation fixtures become
available. Keep unresolved verdicts and effects visible as analysis
boundaries or approximations.
