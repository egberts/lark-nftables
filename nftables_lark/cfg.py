"""Statement-level control flow within a source table and hook."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, replace

from .ast import SourceSpan, TableKey
from .cfg_validation import validate_control_flow_graph
from .ir import IRDiagnostic, IRElement, IRExpression, IRHook, IRProgram, IRStatement, IRSymbol, IRVerdict


@dataclass(frozen=True, slots=True)
class CFGChain:
    id: str
    name: str | None
    entry: str
    hook: IRHook | None
    policy: str | None


@dataclass(frozen=True, slots=True)
class CFGNode:
    id: str
    kind: str
    chain: str | None
    span: SourceSpan | None
    rule: str | None = None
    statement: IRStatement | None = None
    boundary: str | None = None
    verdict: str | None = None
    verdict_map_arm: IRElement | None = None
    lookup_node: str | None = None


@dataclass(frozen=True, slots=True)
class CFGEdge:
    source: str
    target: str
    kind: str
    span: SourceSpan | None
    stack_action: str | None = None
    continuation: str | None = None
    base_chain: str | None = None
    key: IRExpression | None = None


@dataclass(frozen=True, slots=True)
class ControlFlowGraph:
    table: TableKey
    hook: str
    entries: tuple[str, ...]
    chains: tuple[CFGChain, ...]
    nodes: tuple[CFGNode, ...]
    edges: tuple[CFGEdge, ...]
    diagnostics: tuple[IRDiagnostic, ...]


_POSITIONED = {"replace", "positioned-insert", "positioned-add"}
_RULE_ADDITIONS = {"add", "create", "insert"} | _POSITIONED
_LOCAL_EFFECTS = {"counter", "log"}
_CONDITIONAL_EFFECTS = {"flow", "limit", "quota"}
_OUTCOMES = {"accept": "next-base-chain", "drop": "drop-packet", "queue": "queue-packet"}
_VERDICTS = _OUTCOMES.keys() | {"continue", "jump", "goto", "return"}


def _location(chain: IRSymbol) -> SourceSpan | None:
    return chain.declarations[0].span if chain.declarations else chain.anonymous_span


def _edits(program, table, chains):
    """Find commands whose kernel state or replay would be needed for rule order."""
    by_name = {chain.name: chain.id for chain in chains.values()}
    table_ids = {symbol.id for symbol in program.symbols if symbol.table == table and symbol.kind == "table"}
    first_declaration = min(
        (site.entry for symbol in program.symbols if symbol.id in table_ids for site in symbol.declarations),
        default=-1,
    )
    for entry in program.entries:
        kind = entry.tokens[1] if len(entry.tokens) > 1 else ""
        if entry.command == "import" or (
            entry.command == "flush" and kind == "ruleset" and entry.index >= first_declaration
        ):
            yield chains.keys(), entry
        elif entry.command in {"flush", "delete", "destroy", "rename"} and kind in {"table", "chain", "rule"}:
            refs = [ref for ref in entry.references if ref.table == table]
            if kind == "table" and refs:
                yield chains.keys(), entry
            elif kind in {"chain", "rule"}:
                affected = {ref.target for ref in refs if ref.target in chains}
                affected.update(by_name[ref.name] for ref in refs
                                if ref.role == "rename-to" and ref.name in by_name)
                if not affected and any(ref.target in table_ids for ref in refs):
                    affected.update(chains)
                yield affected, entry


def _verdict_maps(program, table):
    maps = {symbol.id: symbol for symbol in program.symbols if symbol.table == table and symbol.kind == "map"}
    values = {identifier: [expr for site in symbol.declarations for expr in site.elements]
              for identifier, symbol in maps.items()}
    dynamic = {identifier for identifier, symbol in maps.items()
               if any(option.name == "flags" and "dynamic" in option.tokens
                      for site in symbol.declarations for option in site.options)}
    unavailable = {identifier for identifier, symbol in maps.items()
                   if any(datatype.values and None not in datatype.values and datatype.values != ("verdict",)
                          for site in symbol.declarations for datatype in site.datatypes)}
    for entry in program.entries:
        kind = entry.tokens[1] if len(entry.tokens) > 1 else ""
        targets = {ref.target for ref in entry.references if ref.role == "command-target" and ref.target in maps}
        if kind == "element" and entry.command in {"add", "create", "insert"}:
            if entry.elements:
                for target in targets:
                    values[target].extend(entry.elements)
            else:
                unavailable.update(targets)
        elif kind in {"element", "map"} and entry.command in {"delete", "destroy", "flush", "replace"}:
            unavailable.update(targets)
    return {identifier: (None if identifier in unavailable else tuple(expressions), identifier in dynamic)
            for identifier, expressions in values.items()}


def _map_arms(operand, maps) -> tuple[tuple[IRElement, ...], bool]:
    if operand is None:
        return (), True
    operand = operand.folded or operand
    if operand.kind == "collection":
        expressions, unknown = (operand,), False
    elif operand.kind == "lookup" and operand.reference:
        expressions, unknown = maps.get(operand.reference.target, (None, True))
    else:
        return (), True
    if expressions is None:
        return (), True
    arms = []
    for expression in expressions:
        expression = expression.folded or expression
        if expression.kind != "collection":
            unknown = True
            continue
        for member in expression.elements:
            value = member.value
            if value and value.kind == "verdict" and value.value in _VERDICTS:
                arms.append(member)
            else:
                unknown = True
    return tuple(arms), unknown


def _transfer_target(verdict: IRVerdict) -> str | None:
    reference = verdict.operand.reference if verdict.operand else None
    return reference.target if verdict.kind in {"jump", "goto"} and reference else None


def _arm_verdict(member: IRElement) -> IRVerdict:
    value = member.value
    assert value is not None and isinstance(value.value, str)
    return IRVerdict(value.value, value.span, value)


def _emit_verdict(node, verdict, next_rule, next_statement, entries, edges, diagnostics):
    kind = verdict.kind
    if kind == "continue":
        edges.append(CFGEdge(node, next_statement, kind, verdict.span))
    elif kind in {"jump", "goto"}:
        target = _transfer_target(verdict)
        if target not in entries:
            diagnostics.append(IRDiagnostic("cfg-transfer-target",
                                            f"{kind} target is unresolved or outside the local scope", verdict.span))
            return f"{kind}-target-unavailable"
        edges.append(CFGEdge(node, entries[target], kind, verdict.span,
                             "push" if kind == "jump" else "preserve",
                             next_rule if kind == "jump" else None))
    elif kind in _OUTCOMES:
        edges.append(CFGEdge(node, f"outcome:{kind}", kind, verdict.span, "clear"))
    elif kind != "return":
        return "statement-flow-pending"
    return None


def _connect_returns(nodes, edges, chain_reports):
    # A chain can enter under an empty-stack base policy or a saved node.
    # Goto preserves that context. Each jump contributes exactly its own frame.
    chains_by_entry = {chain.entry: chain for chain in chain_reports}
    chain_by_node = {node.id: node.chain for node in nodes}
    policies = {node.id: node.chain for node in nodes if node.kind == "base-policy"}
    tail_targets = defaultdict(list)
    contexts = deque((base, policy) for policy, base in policies.items())
    for edge in edges:
        if edge.stack_action == "push":
            contexts.append((chains_by_entry[edge.target].id, edge.continuation))
        elif edge.kind == "goto":
            tail_targets[chain_by_node[edge.source]].append(chains_by_entry[edge.target].id)
    incoming = defaultdict(dict)
    while contexts:
        chain, destination = contexts.popleft()
        if destination in incoming[chain]:
            continue
        incoming[chain][destination] = None
        contexts.extend((target, destination) for target in tail_targets[chain])
    for node in nodes:
        if node.verdict != "return":
            continue
        for destination in incoming[node.chain]:
            if destination in policies:
                edges.append(CFGEdge(node.id, destination, "apply-policy", node.span,
                                     stack_action="empty", base_chain=policies[destination]))
            else:
                edges.append(CFGEdge(node.id, destination, "return", node.span,
                                     stack_action="pop", continuation=destination))


def build_control_flow_graph(program: IRProgram, table: TableKey, hook: str) -> ControlFlowGraph:
    """Build a local CFG with guarded return edges and explicit stack actions."""
    chains = {symbol.id: symbol for symbol in program.symbols if symbol.table == table and symbol.kind == "chain"}
    attachments = {
        chain.id: [(attachment, site) for site in chain.declarations for attachment in site.hooks]
        for chain in chains.values()
    }
    roots = {
        chain: next((item for item in hooks if item[0].name == hook), None)
        for chain, hooks in attachments.items()
    }
    roots = {chain: item for chain, item in roots.items() if item is not None}
    if not roots:
        raise ValueError(f"no base chain for table {' '.join(table)} at hook {hook}")

    ordered = defaultdict(deque)
    pending = defaultdict(list)
    for rule in program.rules:
        if rule.chain_id not in chains or rule.command not in _RULE_ADDITIONS:
            continue
        if rule.command == "insert":
            ordered[rule.chain_id].appendleft(rule)
        else:
            ordered[rule.chain_id].append(rule)
        if rule.command in _POSITIONED:
            pending[rule.chain_id].append(IRDiagnostic("cfg-pending-order", f"{rule.command} requires rule order from the ruleset", rule.span))
    for affected, entry in _edits(program, table, chains):
        for chain in affected:
            pending[chain].append(IRDiagnostic("cfg-pending-order", f"{entry.command} can change the source chain or its rule order", entry.span))

    maps = _verdict_maps(program, table)
    map_uses = {}
    # A transfer can enter a named or inline regular chain in this table.
    reachable = list(roots)
    seen = set(roots)
    for chain in reachable:
        for rule in ordered[chain]:
            for statement in rule.statements:
                for verdict in statement.verdicts:
                    candidates = (verdict,)
                    if verdict.kind == "vmap":
                        arms, unknown = _map_arms(verdict.operand, maps)
                        map_uses[id(statement)] = (arms, unknown)
                        candidates = tuple(map(_arm_verdict, arms))
                    for candidate in candidates:
                        target = _transfer_target(candidate)
                        if target in chains and not attachments[target] and target not in seen:
                            reachable.append(target)
                            seen.add(target)

    chain_reports = []
    regular_entries = {chain: f"{chain}:entry" for chain in reachable if not attachments[chain]}
    nodes = []
    edges = []
    diagnostics = []
    for chain_id in reachable:
        chain = chains[chain_id]
        entry_id = f"{chain_id}:entry"
        end_id = f"{chain_id}:end"
        attachment, declaration = roots.get(chain_id, (None, None))
        policy = (declaration.policy or "accept") if declaration is not None else None
        chain_reports.append(CFGChain(chain_id, chain.name, entry_id, attachment, policy))
        if attachment is not None:
            if policy not in {"accept", "drop"}:
                span = next((option.span for option in declaration.options if option.name == "policy"), attachment.span)
                pending[chain_id].append(IRDiagnostic(
                    "cfg-pending-policy", f"base-chain policy {policy!r} does not resolve to accept or drop", span,
                ))
            signature = (attachment.name, attachment.chain_type, attachment.priority, attachment.has_device, policy)
            for other, site in attachments[chain_id]:
                other_policy = site.policy or "accept"
                if (other.name, other.chain_type, other.priority, other.has_device, other_policy) != signature:
                    pending[chain_id].append(IRDiagnostic(
                        "cfg-conflicting-hook", f"conflicting base-chain metadata for {chain.name}",
                        other.span, previous_span=attachment.span,
                    ))
        entry_span = attachment.span if attachment else _location(chain)
        if pending[chain_id]:
            diagnostics.extend(pending[chain_id])
            nodes.append(CFGNode(entry_id, "entry", chain_id, entry_span, boundary="pending-ruleset"))
            continue
        nodes.append(CFGNode(entry_id, "entry", chain_id, entry_span))

        rules = [
            (rule, tuple((f"{rule.id}:{index}", statement) for index, statement in enumerate(rule.statements, 1)
                         if statement.kind != "comment") or ((f"{rule.id}:empty", None),))
            for rule in ordered[chain_id]
        ]
        starts = [statements[0][0] for _, statements in rules] + [end_id]
        edges.append(CFGEdge(entry_id, starts[0], "fallthrough", entry_span))
        for (rule, statements), next_rule in zip(rules, starts[1:]):
            for index, (node_id, statement) in enumerate(statements):
                next_statement = statements[index + 1][0] if index + 1 < len(statements) else next_rule
                span = statement.span if statement else rule.span
                boundary = None
                verdict_kind = None
                case_nodes = []

                def edge(kind, target):
                    edges.append(CFGEdge(node_id, target, kind, span))

                if statement is None:
                    edge("fallthrough", next_statement)
                elif statement.kind == "match":
                    edge("match", next_statement)
                    edge("no-match", next_rule)
                elif statement.opcode == "vmap":
                    edge("lookup-miss", next_rule)
                    arms, unknown = map_uses[id(statement)]
                    for number, arm in enumerate(arms, 1):
                        verdict = _arm_verdict(arm)
                        case_id = f"{node_id}:hit-{number}"
                        edges.append(CFGEdge(node_id, case_id, "lookup-hit", span, key=arm.key))
                        pending_verdict = _emit_verdict(case_id, verdict, next_rule, next_statement,
                                                        regular_entries, edges, diagnostics)
                        case_nodes.append(CFGNode(case_id, "verdict-map-arm", chain_id, verdict.span, rule.id,
                                                  boundary=pending_verdict, verdict=verdict.kind,
                                                  verdict_map_arm=arm, lookup_node=node_id))
                    if unknown:
                        unknown_id = f"{node_id}:hit-unknown"
                        edge("lookup-hit", unknown_id)
                        case_nodes.append(CFGNode(unknown_id, "verdict-map-arm", chain_id, span, rule.id,
                                                  boundary="verdict-map-hit-unknown", lookup_node=node_id))
                        diagnostics.append(IRDiagnostic("cfg-verdict-map-pending",
                                                        "Some verdict-map hits depend on unresolved entries or ruleset state",
                                                        span))
                elif statement.verdicts:
                    verdict = statement.verdicts[0]
                    verdict_kind = verdict.kind
                    boundary = _emit_verdict(node_id, verdict, next_rule, next_statement,
                                             regular_entries, edges, diagnostics)
                elif statement.kind == "assignment":
                    edge("fallthrough", next_statement)
                    if any(operation.lookup is not None for operation in statement.operations):
                        edge("lookup-miss", next_rule)
                elif statement.kind == "effect" and statement.opcode in _LOCAL_EFFECTS | _CONDITIONAL_EFFECTS:
                    edge("fallthrough", next_statement)
                    if statement.opcode in _CONDITIONAL_EFFECTS:
                        edge("effect-skip", next_rule)
                else:
                    boundary = "statement-flow-pending"

                nodes.append(CFGNode(node_id, statement.kind if statement else "empty", chain_id,
                                     span, rule.id, statement, boundary, verdict_kind))
                nodes.extend(case_nodes)
        nodes.append(CFGNode(end_id, "chain-end", chain_id, entry_span, verdict="return"))
        if declaration is not None:
            policy_id = f"{chain_id}:policy"
            policy_span = next((option.span for option in declaration.options if option.name == "policy"), entry_span)
            nodes.append(CFGNode(policy_id, "base-policy", chain_id, policy_span, verdict=policy))
            edges.append(CFGEdge(policy_id, f"outcome:{policy}", policy, policy_span, "clear"))

    _connect_returns(nodes, edges, chain_reports)
    outcomes = dict.fromkeys(edge.target for edge in edges if edge.stack_action == "clear")
    for target in outcomes:
        verdict = target.split(":", 1)[1]
        nodes.append(CFGNode(target, "outcome", None, None, boundary=_OUTCOMES.get(verdict), verdict=verdict))

    graph = ControlFlowGraph(table, hook, tuple(f"{chain}:entry" for chain in roots),
                             tuple(chain_reports), tuple(nodes), tuple(edges), ())
    return replace(graph, diagnostics=(*diagnostics, *validate_control_flow_graph(graph)))
