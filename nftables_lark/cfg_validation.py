"""Validate source order and call/return paths in a scoped CFG."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import replace
from typing import TYPE_CHECKING

from ._graph import find_cycles
from .ir import IRDiagnostic

if TYPE_CHECKING:
    from .cfg import ControlFlowGraph


_STACK_ACTIONS = {
    "jump": "push", "goto": "preserve", "return": "pop", "apply-policy": "empty",
    "accept": "clear", "drop": "clear", "queue": "clear",
}
_NEXT_STATEMENT = {"fallthrough", "match", "continue"}
_NEXT_RULE = {"no-match", "lookup-miss", "effect-skip"}


def _successors(graph):
    """Index source order independently of emitted edges and skip lookup-arm nodes."""
    following = {}
    statement_after = {}
    rule_after = {}
    for node in reversed(graph.nodes):
        successor = following.get(node.chain)
        if successor is not None and (node.rule is not None or node.kind == "entry"):
            statement_after[node.id] = successor.id
            rule_after[node.id] = (
                rule_after.get(successor.id) if successor.rule == node.rule else successor.id
            )
        if node.kind == "chain-end" or (node.rule is not None and node.kind != "verdict-map-arm"):
            following[node.chain] = node
    return statement_after, rule_after


def _edge_error(edge, source, target, chains, statement_after, rule_after):
    if edge.stack_action != _STACK_ACTIONS.get(edge.kind):
        return f"{edge.kind} has an invalid stack action"
    if edge.stack_action not in {"push", "pop"} and edge.continuation is not None:
        return f"{edge.kind} carries an unexpected continuation"
    if edge.stack_action != "empty" and edge.base_chain is not None:
        return f"{edge.kind} carries an unexpected base-chain guard"
    if source.verdict is not None and edge.kind != source.verdict:
        if source.verdict != "return" or edge.kind != "apply-policy":
            return f"{source.verdict} has an unexpected {edge.kind} edge"
    if edge.kind in {"jump", "goto"}:
        chain = chains.get(target.chain)
        if source.verdict != edge.kind or chain is None or chain.hook is not None or target.id != chain.entry:
            return f"{edge.kind} must enter a regular chain from a matching verdict"
        if source.statement is not None:
            operand = source.statement.verdicts[0].operand if source.statement.verdicts else None
            if operand is None or operand.reference is None or operand.reference.target != chain.id:
                return f"{edge.kind} destination differs from the resolved chain target"
        if edge.kind == "jump" and (
            edge.continuation is None or edge.continuation != rule_after.get(source.id)
        ):
            return f"jump must save the caller's next rule or chain end ({rule_after.get(source.id)})"
    elif edge.kind == "return":
        if source.verdict != "return" or edge.continuation != target.id:
            return "return must resume exactly the continuation it pops"
    elif edge.kind == "apply-policy":
        chain = chains.get(edge.base_chain)
        if (source.verdict != "return" or chain is None or chain.hook is None
                or target.kind != "base-policy" or target.chain != chain.id):
            return "empty-stack return must enter the guarded base chain's policy"
    elif edge.stack_action == "clear":
        if source.verdict != edge.kind or target.kind != "outcome" or target.verdict != edge.kind:
            return f"{edge.kind} must reach its matching outcome"
    elif edge.kind in _NEXT_STATEMENT:
        if target.id != statement_after.get(source.id):
            return f"{edge.kind} must reach the next statement, rule, or chain end"
    elif edge.kind in _NEXT_RULE:
        if target.id != rule_after.get(source.id):
            return f"{edge.kind} must reach the next rule or chain end"
    elif edge.kind == "lookup-hit":
        if (source.statement is None or source.statement.opcode != "vmap" or
                target.kind != "verdict-map-arm" or source.chain != target.chain or source.rule != target.rule):
            return "lookup hit must reach a verdict-map arm in the same rule"
    else:
        return f"unrecognized edge kind {edge.kind}"
    return None


def _path_diagnostics(entries, nodes, outgoing):
    # Analyze one invocation per entry and saved continuation. Register waiting
    # callers at jumps and resume them only after a matching pop. Recursive
    # jumps converge on the same invocation, so no stack depth limit is needed.
    work = deque(((entry, None), entry) for entry in entries)
    visited = set()
    completed = set()
    waiting = defaultdict(dict)
    reported = set()

    while work:
        invocation, node_id = work.popleft()
        if (invocation, node_id) in visited:
            continue
        visited.add((invocation, node_id))
        entry, continuation = invocation
        node = nodes[node_id]
        edges = outgoing[node_id]
        if node.boundary or node.kind == "outcome":
            continue
        if node.verdict == "return":
            if continuation is None:
                base = nodes[entry].chain
                matches = [edge for edge in edges if edge.stack_action == "empty" and edge.base_chain == base]
                expected = f"policy of base chain {base}"
            else:
                matches = [edge for edge in edges if edge.stack_action == "pop" and edge.continuation == continuation]
                expected = f"saved continuation {continuation}"
            if len(matches) != 1:
                key = ("cfg-return-path", node_id, expected)
                if key not in reported:
                    reported.add(key)
                    yield IRDiagnostic("cfg-return-path",
                                       f"return at {node_id} needs exactly one edge to the {expected}",
                                       node.span, previous_span=nodes[continuation or entry].span)
            elif continuation is None:
                work.append((invocation, matches[0].target))
            elif invocation not in completed:
                completed.add(invocation)
                work.extend((caller, continuation) for caller in waiting[invocation])
            continue

        required = set()
        if node.kind == "match":
            required.update(("match", "no-match"))
        elif node.statement and node.statement.opcode == "vmap":
            required.add("lookup-miss")
        elif node.verdict:
            required.add(node.verdict)
        elif node.kind in {"entry", "empty", "assignment", "effect"}:
            required.add("fallthrough")
            if node.kind == "assignment" and any(op.lookup is not None for op in node.statement.operations):
                required.add("lookup-miss")
            elif node.kind == "effect" and node.statement.opcode in {"flow", "limit", "quota"}:
                required.add("effect-skip")
        missing = required.difference(edge.kind for edge in edges)
        key = ("cfg-incomplete-path", node_id)
        if (missing or not edges) and key not in reported:
            reported.add(key)
            reason = f"is missing {', '.join(sorted(missing))}" if missing else "has no outgoing edge"
            yield IRDiagnostic("cfg-incomplete-path", f"reachable node {node_id} {reason}", node.span)

        for edge in edges:
            if edge.stack_action == "push":
                callee = (edge.target, edge.continuation)
                waiting[callee][invocation] = None
                work.append((callee, edge.target))
                if callee in completed:
                    work.append((invocation, edge.continuation))
            else:
                work.append((invocation, edge.target))


def validate_control_flow_graph(graph: ControlFlowGraph) -> tuple[IRDiagnostic, ...]:
    """Check CFG integrity and reachable control paths using the stack guards."""
    diagnostics = []
    nodes = {}
    for node in graph.nodes:
        if node.id in nodes:
            diagnostics.append(IRDiagnostic("cfg-duplicate-node", f"duplicate node {node.id}", node.span,
                                            previous_span=nodes[node.id].span))
        nodes[node.id] = node

    chains = {chain.id: chain for chain in graph.chains}
    entries = {}
    declared_entries = set(graph.entries)
    for chain in graph.chains:
        entry = nodes.get(chain.entry)
        if entry is None or entry.kind != "entry" or entry.chain != chain.id:
            diagnostics.append(IRDiagnostic("cfg-invalid-entry", f"invalid entry {chain.entry} for {chain.id}",
                                            entry.span if entry else chain.hook.span if chain.hook else None))
        elif chain.hook is not None:
            if chain.entry in declared_entries:
                entries[chain.entry] = None
            else:
                diagnostics.append(IRDiagnostic("cfg-invalid-entry", f"missing base-chain entry {chain.entry}", entry.span))
    for entry in dict.fromkeys(graph.entries):
        if entry not in entries:
            node = nodes.get(entry)
            diagnostics.append(IRDiagnostic("cfg-invalid-entry", f"{entry} is not a base-chain entry",
                                            node.span if node else None))

    statement_after, rule_after = _successors(graph)
    outgoing = defaultdict(list)
    transfers = []
    local_edges = []
    for edge in graph.edges:
        source, target = nodes.get(edge.source), nodes.get(edge.target)
        missing = [node_id for node_id in (edge.source, edge.target, edge.continuation)
                   if node_id is not None and node_id not in nodes]
        if missing:
            endpoint = source or target
            diagnostics.append(IRDiagnostic("cfg-dangling-edge",
                                            f"{edge.kind} references missing node(s) {', '.join(dict.fromkeys(missing))}",
                                            edge.span or (endpoint.span if endpoint else None)))
            continue

        if edge.kind in {"jump", "goto"} and source.chain in chains and target.chain in chains:
            transfers.append(replace(edge, source=source.chain, target=target.chain, span=edge.span or source.span))
        elif edge.kind not in {"return", "apply-policy"} and source.chain == target.chain:
            local_edges.append(edge)

        error = _edge_error(edge, source, target, chains, statement_after, rule_after)
        if error:
            diagnostics.append(IRDiagnostic("cfg-invalid-edge", error, edge.span or source.span,
                                            previous_span=target.span))
        else:
            outgoing[edge.source].append(edge)

    for cycle in find_cycles(transfers):
        route = [cycle[0].source, *(edge.target for edge in cycle)]
        path = " -> ".join(chains[chain].name or f"<inline {chain}>" for chain in route)
        diagnostics.append(IRDiagnostic("cfg-transfer-cycle", f"recursive chain transfer {path}",
                                        cycle[-1].span, previous_span=cycle[0].span if len(cycle) > 1 else None))
    for cycle in find_cycles(local_edges):
        path = " -> ".join([cycle[0].source, *(edge.target for edge in cycle)])
        diagnostics.append(IRDiagnostic("cfg-path-cycle", f"control-flow cycle {path}",
                                        cycle[-1].span or nodes[cycle[-1].source].span,
                                        previous_span=cycle[0].span if len(cycle) > 1 else None))

    diagnostics.extend(_path_diagnostics(entries, nodes, outgoing))
    return tuple(diagnostics)
