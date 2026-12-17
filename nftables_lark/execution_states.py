"""Expand a validated CFG by carrying the saved continuations along each path."""
from collections import defaultdict, deque
from dataclasses import dataclass, replace

from ._graph import find_cycles
from .ast import SourceSpan, TableKey
from .cfg import ControlFlowGraph
from .cfg_validation import validate_control_flow_graph
from .ir import IRDiagnostic, IRElement, IRExpression, IRStatement


@dataclass(frozen=True, slots=True)
class ExecutionState:
    id: str
    base_entry: str
    cfg_node: str
    stack: tuple[str, ...]
    kind: str
    span: SourceSpan | None
    verdict: str | None
    boundary: str | None
    statement: IRStatement | None = None
    verdict_map_arm: IRElement | None = None
    lookup_node: str | None = None


@dataclass(frozen=True, slots=True)
class StateTransition:
    source: str
    target: str
    kind: str
    span: SourceSpan | None
    key: IRExpression | None


@dataclass(frozen=True, slots=True)
class ExecutionGraph:
    table: TableKey
    hook: str
    entries: tuple[str, ...]
    states: tuple[ExecutionState, ...]
    transitions: tuple[StateTransition, ...]
    diagnostics: tuple[IRDiagnostic, ...]


def _has_recursive_jump(graph: ControlFlowGraph) -> bool:
    """Check whether any transfer cycle can push another continuation."""
    chains = {node.id: node.chain for node in graph.nodes}
    transfers = defaultdict(set)
    callers_by_target = defaultdict(set)
    for edge in graph.edges:
        if edge.kind in {"jump", "goto"}:
            caller, target = chains[edge.source], chains[edge.target]
            transfers[caller].add(target)
            if edge.kind == "jump":
                callers_by_target[target].add(caller)

    for target, callers in callers_by_target.items():
        pending = [target]
        visited = set()
        while pending:
            chain = pending.pop()
            if chain in callers:
                return True
            if chain not in visited:
                visited.add(chain)
                pending.extend(transfers[chain] - visited)
    return False


def validate_execution_cycles(graph: ExecutionGraph) -> tuple[IRDiagnostic, ...]:
    """Report cycle witnesses over expanded states and enabled transitions."""
    states = {state.id: state for state in graph.states}
    diagnostics = []
    for cycle in find_cycles(graph.transitions):
        first, closing = cycle[0], cycle[-1]
        path = first.source + "".join(f" --{edge.kind}--> {edge.target}" for edge in cycle)
        diagnostics.append(IRDiagnostic(
            "state-cycle", f"execution state cycle {path}",
            closing.span or states[closing.source].span,
            previous_span=(first.span or states[first.source].span) if len(cycle) > 1 else None,
        ))
    return tuple(diagnostics)


def topological_order(graph: ExecutionGraph) -> tuple[str, ...] | None:
    """Order all expanded states, or return None if expansion failed or a cycle remains."""
    if not graph.entries:
        return None

    incoming = dict.fromkeys((state.id for state in graph.states), 0)
    outgoing = defaultdict(list)
    for transition in graph.transitions:
        incoming[transition.target] += 1
        outgoing[transition.source].append(transition.target)

    ready = deque(state for state, count in incoming.items() if count == 0)
    order = []
    while ready:
        source = ready.popleft()
        order.append(source)
        for target in outgoing[source]:
            incoming[target] -= 1
            if incoming[target] == 0:
                ready.append(target)

    return tuple(order) if len(order) == len(incoming) else None


def expand_execution_states(graph: ControlFlowGraph) -> ExecutionGraph:
    """Discover states from each base chain, with the stack ordered bottom to top."""
    validation = validate_control_flow_graph(graph)
    diagnostics = (*graph.diagnostics, *(item for item in validation if item not in graph.diagnostics))
    # Goto-only cycles preserve the stack and can be expanded finitely.
    if any(item.code != "cfg-transfer-cycle" for item in validation) or (
        validation and _has_recursive_jump(graph)
    ):
        return ExecutionGraph(graph.table, graph.hook, (), (), (), diagnostics)

    nodes = {node.id: node for node in graph.nodes}
    outgoing = defaultdict(list)
    for edge in graph.edges:
        outgoing[edge.source].append(edge)

    states = {}
    pending = deque()
    transitions = []

    def discover(base_entry, node_id, stack):
        identity = (base_entry, node_id, stack)
        if identity not in states:
            node = nodes[node_id]
            states[identity] = ExecutionState(
                f"state-{len(states) + 1}", base_entry, node_id, stack,
                node.kind, node.span, node.verdict, node.boundary,
                statement=node.statement, verdict_map_arm=node.verdict_map_arm,
                lookup_node=node.lookup_node,
            )
            pending.append(states[identity])
        return states[identity]

    entries = tuple(discover(entry, entry, ()).id for entry in graph.entries)
    while pending:
        state = pending.popleft()
        if state.boundary is not None:
            continue
        for edge in outgoing[state.cfg_node]:
            stack = state.stack
            if edge.stack_action == "push":
                assert edge.continuation is not None  # Required by CFG validation.
                stack = (*stack, edge.continuation)
            elif edge.stack_action == "pop":
                if not stack or stack[-1] != edge.continuation:
                    continue
                stack = stack[:-1]
            elif edge.stack_action == "empty":
                if stack or edge.base_chain != nodes[state.base_entry].chain:
                    continue
            elif edge.stack_action == "clear":
                stack = ()

            target = discover(state.base_entry, edge.target, stack)
            transitions.append(StateTransition(state.id, target.id, edge.kind, edge.span, edge.key))

    expanded = ExecutionGraph(graph.table, graph.hook, entries, tuple(states.values()),
                              tuple(transitions), diagnostics)
    return replace(expanded, diagnostics=(*diagnostics, *validate_execution_cycles(expanded)))
