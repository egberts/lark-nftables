"""Propagate conservative IPv4 packet spaces through a scoped execution DAG."""
from collections import defaultdict
from dataclasses import dataclass, replace

from .ast import SourceSpan, TableKey
from .execution_states import ExecutionGraph, ExecutionState, StateTransition, topological_order
from .ir import IRDiagnostic, IRProgram, IRStatement
from .packet_predicates import PacketMap, PacketPredicateLowerer
from .packet_space import MARK_RANGE, IPv4PacketSpace, Interval


_MARK_FIELDS = {"meta mark": "meta_mark", "mark": "meta_mark", "ct mark": "ct_mark"}


@dataclass(frozen=True, slots=True)
class PacketFacts:
    space: IPv4PacketSpace
    uncertainty: tuple[IRDiagnostic, ...] = ()

    def with_space(self, space: IPv4PacketSpace) -> "PacketFacts":
        return PacketFacts(space, () if space.is_empty() else self.uncertainty)

    def approximate(self, reason: IRDiagnostic) -> "PacketFacts":
        return self if reason in self.uncertainty else PacketFacts(self.space, (*self.uncertainty, reason))

    def union(self, other: "PacketFacts") -> "PacketFacts":
        if self.space.is_empty():
            return other
        if other.space.is_empty():
            return self
        reasons = (*self.uncertainty, *(reason for reason in other.uncertainty if reason not in self.uncertainty))
        return PacketFacts(self.space.union(other.space), reasons)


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
class PacketFinding:
    code: str
    message: str
    rule_id: str
    state_id: str
    span: SourceSpan
    uncertainty: tuple[IRDiagnostic, ...]


@dataclass(frozen=True, slots=True)
class PacketPropagationReport:
    table: TableKey
    hook: str
    entry_space: IPv4PacketSpace
    entries: tuple[str, ...]
    states: tuple[StatePacketSpace, ...]
    transitions: tuple[TransitionPacketSpace, ...]
    diagnostics: tuple[IRDiagnostic, ...]
    findings: tuple[PacketFinding, ...] = ()


def _assign_mark(facts: PacketFacts, field: str, value: Interval) -> PacketFacts:
    return facts.with_space(IPv4PacketSpace(tuple(
        replace(region, **{field: value}) for region in facts.space.regions
    )))


def _mark_destination(statement: IRStatement) -> str | None:
    if len(statement.operations) != 1:
        return None
    left = statement.operations[0].left
    return _MARK_FIELDS.get(left.text) if left.kind == "selector" and left.datatype == "mark" else None


def _lookup(statement: IRStatement, lowerer: PacketPredicateLowerer) -> tuple[PacketMap | None, IRDiagnostic | None]:
    if len(statement.operations) == 1:
        operation = statement.operations[0]
        if statement.opcode == "vmap" and len(operation.right) == 1:
            return lowerer.map_lookup(operation.left, operation.right[0], "verdict")
        if operation.lookup is not None and len(operation.right) == 1 and _mark_destination(statement):
            return lowerer.map_lookup(operation.right[0], operation.lookup, "mark")
    return None, IRDiagnostic("packet-lookup-unknown", "map lookup has unsupported operands", statement.span)


def _transfer_lookup(statement: IRStatement, edge: StateTransition, facts: PacketFacts,
                     lookup: PacketMap) -> PacketFacts:
    if edge.kind == "lookup-miss":
        return facts.with_space(facts.space.difference(lookup.hits))
    if statement.opcode == "vmap":
        for arm in lookup.arms:
            if arm.key == edge.key:
                return facts.with_space(facts.space.intersection(arm.space))
        return facts.approximate(IRDiagnostic(
            "packet-lookup-unknown", "verdict edge has no resolved static key", statement.span,
        ))

    field = _mark_destination(statement)
    assert field is not None
    result = facts.with_space(IPv4PacketSpace())
    for arm in lookup.arms:
        assert arm.mark is not None
        hit = facts.with_space(facts.space.intersection(arm.space))
        result = result.union(_assign_mark(hit, field, arm.mark))
    return result


def _transfer(state: ExecutionState, edge: StateTransition, facts: PacketFacts,
              lowerer: PacketPredicateLowerer,
              matches: dict[str, tuple[IPv4PacketSpace | None, IRDiagnostic | None]],
              lookups: dict[str, tuple[PacketMap | None, IRDiagnostic | None]]) -> PacketFacts:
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

    is_lookup = statement.opcode == "vmap" or any(operation.lookup is not None for operation in statement.operations)
    if is_lookup:
        if state.cfg_node not in lookups:
            lookups[state.cfg_node] = _lookup(statement, lowerer)
        lookup, reason = lookups[state.cfg_node]
        if lookup is not None:
            return _transfer_lookup(statement, edge, facts, lookup)
        assert reason is not None
        facts = facts.approximate(reason)
    if statement.kind == "assignment" and edge.kind == "fallthrough":
        field = _mark_destination(statement)
        if field is not None and not is_lookup:
            operands = statement.operations[0].right
            if len(operands) == 1:
                expression = operands[0].folded or operands[0]
                value = expression.value
                if isinstance(value, int) and MARK_RANGE.low <= value <= MARK_RANGE.high:
                    return _assign_mark(facts, field, Interval(value, value))
        widened = _assign_mark(facts, field, MARK_RANGE) if field is not None else facts.with_space(lowerer.full)
        return widened.approximate(IRDiagnostic(
            "packet-write-unknown", "assignment may change modeled packet fields", statement.span,
        ))
    if statement.kind == "effect" and statement.opcode not in {"counter", "log"}:
        facts = facts.approximate(IRDiagnostic(
            "packet-effect-unknown", f"packet-space behavior of {statement.opcode!r} is unmodeled", statement.span,
        ))
        if statement.opcode not in {"limit", "quota"} and edge.kind != "effect-skip":
            return facts.with_space(lowerer.full)
    return facts


def _findings(rules, state_spaces, edge_spaces):
    rule_entries = {}
    for rule in rules:
        first = next((index for index, stmt in enumerate(rule.statements, 1) if stmt.kind != "comment"), "empty")
        rule_entries[f"{rule.id}:{first}"] = rule
    states = {state.state_id: state for state in state_spaces}
    findings = []
    for state in state_spaces:
        if (rule := rule_entries.get(state.cfg_node)) is not None and state.incoming.space.is_empty():
            findings.append(PacketFinding(
                "unreachable-rule", "no IPv4 packets can enter this rule in this execution state",
                rule.id, state.state_id, rule.span, (),
            ))
    for item in edge_spaces:
        edge = item.transition
        if edge.kind != "match" or not item.outgoing.space.is_empty():
            continue
        state = states[edge.source]
        if state.incoming.space.is_empty() or edge.span is None:
            continue
        findings.append(PacketFinding(
            "empty-match", "the predicate cannot match any packet in the incoming space",
            state.cfg_node.rsplit(":", 1)[0], state.state_id, edge.span, state.incoming.uncertainty,
        ))
    return tuple(findings)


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
    lookups: dict[str, tuple[PacketMap | None, IRDiagnostic | None]] = {}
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
            transferred = _transfer(state, transition, facts, lowerer, matches, lookups)
            edge_spaces.append(TransitionPacketSpace(transition, transferred))
            receiver = incoming.get(transition.target, empty)
            incoming[transition.target] = receiver.union(transferred)
    return PacketPropagationReport(
        graph.table, graph.hook, entry_space, graph.entries, tuple(state_spaces), tuple(edge_spaces), diagnostics,
        _findings(program.rules, state_spaces, edge_spaces),
    )
