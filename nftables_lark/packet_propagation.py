"""Propagate conservative IPv4 packet spaces through a scoped execution DAG."""
from collections import defaultdict
from dataclasses import dataclass

from .ast import SourceSpan, TableKey
from .execution_states import ExecutionGraph, ExecutionState, StateTransition, topological_order
from .ir import IRDiagnostic, IRProgram
from .packet_predicates import PacketPredicateLowerer
from .packet_space import IPv4PacketSpace


@dataclass(frozen=True, slots=True)
class PacketFacts:
    space: IPv4PacketSpace
    uncertainty: tuple[IRDiagnostic, ...] = ()

    def with_space(self, space: IPv4PacketSpace) -> "PacketFacts":
        return PacketFacts(space, () if space.is_empty() else self.uncertainty)

    def approximate(self, reason: IRDiagnostic) -> "PacketFacts":
        return PacketFacts(self.space, tuple(dict.fromkeys((*self.uncertainty, reason))))

    def union(self, other: "PacketFacts") -> "PacketFacts":
        if self.space.is_empty():
            return other
        if other.space.is_empty():
            return self
        return PacketFacts(self.space.union(other.space), tuple(dict.fromkeys((*self.uncertainty, *other.uncertainty))))


@dataclass(frozen=True, slots=True)
class StatePacketSpace:
    state_id: str
    base_entry: str
    cfg_node: str
    stack: tuple[str, ...]
    kind: str
    span: SourceSpan | None
    verdict: str | None
    boundary: str | None
    incoming: PacketFacts


@dataclass(frozen=True, slots=True)
class TransitionPacketSpace:
    transition: StateTransition
    outgoing: PacketFacts


@dataclass(frozen=True, slots=True)
class PacketPropagationReport:
    table: TableKey
    hook: str
    entry_space: IPv4PacketSpace
    entries: tuple[str, ...]
    states: tuple[StatePacketSpace, ...]
    transitions: tuple[TransitionPacketSpace, ...]
    diagnostics: tuple[IRDiagnostic, ...]


def _transfer(state: ExecutionState, edge: StateTransition, facts: PacketFacts,
              lowerer: PacketPredicateLowerer,
              matches: dict[str, tuple[IPv4PacketSpace | None, IRDiagnostic | None]]) -> PacketFacts:
    statement = state.statement
    if statement is None or facts.space.is_empty():
        return facts
    if statement.kind == "match":
        if state.cfg_node not in matches:
            matches[state.cfg_node] = lowerer.match(statement)
        predicate, reason = matches[state.cfg_node]
        if reason is not None:
            return facts.approximate(reason)
        assert predicate is not None
        part = facts.space.intersection(predicate) if edge.kind == "match" else facts.space.difference(predicate)
        return facts.with_space(part)

    if statement.opcode == "vmap" or any(operation.lookup is not None for operation in statement.operations):
        facts = facts.approximate(IRDiagnostic(
            "packet-lookup-unknown", "map lookup conditions have no packet-space model", statement.span,
        ))
    if statement.kind == "assignment" and edge.kind == "fallthrough":
        if not statement.operations or any(
            operation.left.kind != "selector" or operation.left.text not in {"meta mark", "mark", "ct mark"}
            for operation in statement.operations
        ):
            return facts.with_space(lowerer.full).approximate(IRDiagnostic(
                "packet-write-unknown", "assignment may change modeled packet fields", statement.span,
            ))
    if statement.kind == "effect" and statement.opcode not in {"counter", "log"}:
        facts = facts.approximate(IRDiagnostic(
            "packet-effect-unknown", f"packet-space behavior of {statement.opcode!r} is unmodeled", statement.span,
        ))
        if statement.opcode not in {"limit", "quota"} and edge.kind != "effect-skip":
            return facts.with_space(lowerer.full)
    return facts


def propagate_packet_spaces(
    program: IRProgram, graph: ExecutionGraph, *, entry_space: IPv4PacketSpace | None = None,
) -> PacketPropagationReport:
    """Propagate the entry space independently through each base-chain DAG."""
    entry_space = IPv4PacketSpace.full() if entry_space is None else entry_space
    diagnostics = graph.diagnostics
    order = topological_order(graph)
    if graph.table[0] not in {"ip", "inet"}:
        diagnostics = (*diagnostics, IRDiagnostic(
            "packet-family-unsupported", f"IPv4 propagation is unavailable for family {graph.table[0]!r}", None,
        ))
        order = None
    if order is None:
        return PacketPropagationReport(graph.table, graph.hook, entry_space, graph.entries, (), (), diagnostics)

    lowerer = PacketPredicateLowerer(program)
    states = {state.id: state for state in graph.states}
    outgoing = defaultdict(list)
    for transition in graph.transitions:
        outgoing[transition.source].append(transition)
    incoming = dict.fromkeys(graph.entries, PacketFacts(entry_space))
    empty = PacketFacts(IPv4PacketSpace())
    matches: dict[str, tuple[IPv4PacketSpace | None, IRDiagnostic | None]] = {}
    state_spaces = []
    edge_spaces = []
    for state_id in order:
        state = states[state_id]
        facts = incoming.pop(state_id, empty)
        state_spaces.append(StatePacketSpace(
            state.id, state.base_entry, state.cfg_node, state.stack, state.kind, state.span, state.verdict, state.boundary,
            facts,
        ))
        for transition in outgoing[state_id]:
            transferred = _transfer(state, transition, facts, lowerer, matches)
            edge_spaces.append(TransitionPacketSpace(transition, transferred))
            receiver = incoming.get(transition.target, empty)
            incoming[transition.target] = receiver.union(transferred)
    return PacketPropagationReport(
        graph.table, graph.hook, entry_space, graph.entries, tuple(state_spaces), tuple(edge_spaces), diagnostics,
    )
