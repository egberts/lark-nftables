"""Pass 7 checks local rule predicates and source-order verdict coverage."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace
from ipaddress import ip_network

from .ast import DatatypeTerm, Document, RuleContext, SourceSpan, TableKey, TokenStatement
from .constant_eval import evaluate_constant
from .context import _NFPROTO, _PROTOCOLS, _TUNNEL_HEADERS, rule_problems
from .control_flow import _source_chains
from .datatypes import parse_integer, resolve_datatype
from .precompile import _annotations, _bound_constant_values, precompile


@dataclass(frozen=True, slots=True)
class RuleFinding:
    code: str
    message: str
    table: TableKey
    chain: str | None
    span: SourceSpan
    rule_span: SourceSpan
    related_span: SourceSpan | None = None


_WIDTHS = {"ipv4_addr": 32, "ipv6_addr": 128, "inet_service": 16, "inet_proto": 8,
           "nf_proto": 8, "mark": 32, "ifname": 120, "dscp": 6, "ecn": 2}
_PAYLOAD_WIDTHS = {("ip", "ttl"): 8, ("ip6", "hoplimit"): 8}
_META_FIELDS = {"iifname", "oifname", "mark", "l4proto", "nfproto"}
_OPERATORS = {"eq": "==", "ne": "!=", "lt": "<", "gt": ">", "le": "<=", "ge": ">="}
_FAMILY_NUMBERS = {"ip": 2, "ip6": 10, "arp": 3}
_LAYERED_HEADERS = _TUNNEL_HEADERS | {"vlan", "exthdr", "rt"}
_PASSIVE = {"match_stmt", "counter_stmt", "log_stmt", "verdict_stmt"}
_TERMINATING = {"accept", "drop", "return", "goto"}


def _selector(expression, family):
    tokens = expression.tokens
    if expression.syntax == "symbol_expr" and tokens[0] in {"iifname", "oifname", "mark"}:
        tokens = ("meta", *tokens)
    elif expression.syntax == "meta_expr" and tokens[-1] in _META_FIELDS:
        pass
    elif expression.syntax == "payload_expr" and tokens[0] in {"ip", "ip6", "tcp", "udp", "sctp", "dccp", "udplite"}:
        pass
    else:
        return None
    syntax = "meta_expr" if tokens[0] == "meta" else expression.syntax
    datatype = resolve_datatype(DatatypeTerm(syntax, tokens), "typeof", family, map_value=False)
    width = _WIDTHS.get(datatype) or _PAYLOAD_WIDTHS.get(tokens)
    return (tokens, datatype, (1 << width) - 1) if width is not None else None


def _merge(intervals):
    merged = []
    for low, high in sorted(intervals):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(high, merged[-1][1]))
        else:
            merged.append((low, high))
    return tuple(merged)


def _intersection(left, right):
    result = []
    i = j = 0
    while i < len(left) and j < len(right):
        low = max(left[i][0], right[j][0])
        high = min(left[i][1], right[j][1])
        if low <= high:
            result.append((low, high))
        if left[i][1] < right[j][1]:
            i += 1
        else:
            j += 1
    return tuple(result)


def _complement(intervals, maximum):
    start = 0
    result = []
    for low, high in intervals:
        if start < low:
            result.append((start, low - 1))
        start = high + 1
    if start <= maximum:
        result.append((start, maximum))
    return tuple(result)


def _literal_intervals(value, datatype, maximum):
    if value.syntax == "set_literal":
        intervals = []
        for member in value.members:
            if member.value is not None or member.has_options:
                return None
            item = _literal_intervals(member.key, datatype, maximum)
            if item is None:
                return None
            intervals.extend(item)
        return _merge(intervals)
    if value.syntax == "range":
        start, end = (_literal_intervals(part, datatype, maximum) for part in value.parts)
        if start and end and len(start) == len(end) == 1:
            low, low_end = start[0]
            high_start, high = end[0]
            if low == low_end and high == high_start and low <= high:
                return ((low, high),)
        return None

    spelling = value.tokens[0]
    if datatype in {"ipv4_addr", "ipv6_addr"} and value.syntax in {"ipv4_expr", "ipv4_cidr_expr", "ipv6_expr"}:
        try:
            network = ip_network(spelling, strict=False)
        except ValueError:
            return None
        if datatype != f"ipv{network.version}_addr":
            return None
        return ((int(network.network_address), int(network.broadcast_address)),)
    if datatype == "ifname" and value.syntax in {"identifier", "symbol_expr", "string_expr"}:
        name = spelling[1:-1] if value.syntax == "string_expr" else spelling
        raw = name.encode()
        if not 0 < len(raw) <= 15 or any(char in name for char in ("*", "\\", "\0")):
            return None
        number = int.from_bytes(raw.ljust(15, b"\0"), "big")
    elif value.syntax == "integer_expr" and datatype not in {"ifname", "ipv4_addr", "ipv6_addr"}:
        try:
            number = parse_integer(spelling)
        except ValueError:
            return None
    elif value.syntax in {"identifier", "symbol_expr", "protocol_value"} and datatype in {"inet_proto", "nf_proto"}:
        number = _PROTOCOLS.get(spelling) if datatype == "inet_proto" else _FAMILY_NUMBERS.get(_NFPROTO.get(spelling))
    else:
        return None
    return ((number, number),) if number is not None and 0 <= number <= maximum else None


def _restriction(operation, family, references):
    selector = _selector(operation.left, family)
    if selector is None:
        return None
    field, datatype, maximum = selector
    value = evaluate_constant(operation.right, references, lambda span, message: None)
    intervals = _literal_intervals(value, datatype, maximum)
    if intervals is None:
        return None
    operator = _OPERATORS.get(operation.operator, operation.operator)
    if operator == "!=":
        intervals = _complement(intervals, maximum)
    elif operator != "==":
        if (value.syntax in {"set_literal", "range", "prefix", "ipv4_cidr_expr"}
                or (value.syntax == "ipv6_expr" and "/" in value.tokens[0])
                or len(intervals) != 1 or intervals[0][0] != intervals[0][1] or datatype == "ifname"):
            return None
        bound = intervals[0][0]
        low, high = {"<": (0, bound - 1), "<=": (0, bound),
                     ">": (bound + 1, maximum), ">=": (bound, maximum)}[operator]
        intervals = ((low, high),) if low <= high else ()
    return field, intervals


def _leading_matches(rule, references):
    """Collect proven leading tests and diagnose an empty intersection within one field."""
    if any(fact.kind == "header" and fact.name in _LAYERED_HEADERS for fact in rule.facts):
        return {}, False, None
    groups = defaultdict(list)
    for operation in rule.operations:
        groups[operation.statement_index].append(operation)
    restrictions = {}
    spans = {}
    complete = True
    end = (0, 0)
    for index, kind in enumerate(rule.statement_kinds):
        if kind != "match_stmt":
            break
        operations = groups[index]
        if any(item.kind in {"map", "vmap"} for item in operations):
            complete = False
            break
        for operation in operations:
            span = operation.right.span
            end = max(end, (span.end_line, span.end_column))
        if len(operations) != 1 or operations[0].kind != "match":
            complete = False
            continue
        operation = operations[0]
        constraint = _restriction(operation, rule.table[0], references)
        if constraint is None:
            complete = False
            continue
        field, intervals = constraint
        previous = restrictions.get(field)
        combined = intervals if previous is None else _intersection(previous, intervals)
        if not combined:
            message = f"Tests on {' '.join(field)} cannot match the same packet" if previous is not None else (
                f"No value of {' '.join(field)} can satisfy this test"
            )
            related = spans.get(field)
            finding = RuleFinding("contradictory-rule", message, rule.table, rule.chain,
                                  operation.right.span, rule.span, related)
            return restrictions, complete, finding
        restrictions[field] = combined
        spans[field] = operation.right.span

    # Protocol facts precede their consuming statements. Analyze just the
    # leading comparisons so packet edits cannot make these facts stale.
    facts = tuple(fact for fact in rule.facts if (fact.span.end_line, fact.span.end_column) <= end)
    for code, message, span in rule_problems(replace(rule, facts=facts), None, references):
        if code in {"family-context", "protocol-context"}:
            return restrictions, complete, RuleFinding(
                "contradictory-rule", message, rule.table, rule.chain, span, rule.span,
            )
    return restrictions, complete, None


def _terminal(rule, valid_gotos):
    if len(rule.actions) != 1 or not rule.statement_kinds or rule.statement_kinds[-1] != "verdict_stmt":
        return None
    action = rule.actions[0]
    if action.kind not in _TERMINATING:
        return None
    prefix = rule.statement_kinds[:-1]
    first_effect = next((i for i, kind in enumerate(prefix) if kind != "match_stmt"), len(prefix))
    if any(kind not in {"counter_stmt", "log_stmt"} for kind in prefix[first_effect:]):
        return None
    if action.kind == "goto":
        use = action.value.chain_use
        if use is None or (use.anonymous is None and use not in valid_gotos):
            return None
    return action.kind


def _covered(restrictions, earlier):
    return all(field in restrictions and _intersection(restrictions[field], allowed) == restrictions[field]
               for field, allowed in earlier.items())


def _analyze_chain(rules, references, valid_gotos, *, ordered):
    earlier = []
    unconditional = None
    for rule in rules:
        restrictions, complete, contradiction = _leading_matches(rule, references)
        if contradiction is not None:
            yield contradiction
        if not ordered:
            continue
        verdict = _terminal(rule, valid_gotos)
        witnesses = earlier if unconditional is None else (*earlier, unconditional)
        witness = next((item for item in witnesses if _covered(restrictions, item[1])), None)
        if witness is not None:
            previous, _, previous_verdict = witness
            pure = all(kind in {"match_stmt", "verdict_stmt"} for kind in rule.statement_kinds)
            if contradiction is None:
                redundant = pure and verdict == previous_verdict and verdict in {"accept", "drop", "return"}
                code = "redundant-rule" if redundant else "unreachable-rule"
                message = (
                    f"An earlier rule already applies {verdict} to every matching packet"
                    if redundant else f"An earlier {previous_verdict} verdict prevents this rule from matching"
                )
                yield RuleFinding(code, message, rule.table, rule.chain, rule.span, rule.span, previous.span)
            continue
        if not all(kind in _PASSIVE for kind in rule.statement_kinds) or any(
            action.kind in {"jump", "vmap"} for action in rule.actions
        ) or any(
            operation.kind == "map" for operation in rule.operations
        ):
            earlier.clear()
        if contradiction is None and complete and verdict is not None:
            if restrictions:
                earlier.append((rule, restrictions, verdict))
            else:
                unconditional = (rule, restrictions, verdict)


def _order_changes(document, previous):
    """Identify commands whose effect on preceding rules is outside source ordering."""
    targets = defaultdict(list)
    for binding in previous.bindings:
        reference = binding.reference
        site = reference.site
        if site.role == "command-target" and site.command in {"flush", "delete", "destroy", "rename"}:
            targets[reference.entry_index].append(site)
    affected = set()
    first_rule = next((index for site, index, _ in _annotations(document) if isinstance(site, RuleContext)),
                      len(document.entries))
    all_chains = False
    for index, entry in enumerate(document.entries):
        if index < first_rule or not isinstance(entry, TokenStatement):
            continue
        if entry.tokens[:2] == ["flush", "ruleset"] or entry.tokens[:1] == ["import"]:
            all_chains = True
        if sites := targets.get(index):
            target = sites[-1]
            if target.kinds == ("chain",):
                affected.add((target.table, target.name))
            elif target.kinds == ("table",):
                affected.add((target.table, None))
    return affected, all_chains


def analyze_ruleset(document: Document) -> tuple[RuleFinding, ...]:
    """Report contradictions and provable coverage in source-ordered chains."""
    previous = precompile(document)
    references = _bound_constant_values(previous.bindings, previous.constants)
    chains, pending, _ = _source_chains(document, previous.declarations)
    affected, all_chains = _order_changes(document, previous)
    valid_gotos = {
        binding.reference.site.chain_use for binding in previous.bindings
        if binding.reference.site.role == "goto" and binding.declaration is not None
        and not any(site.site.hooks for site in binding.declaration.occurrences)
    }
    return tuple(finding for key, rules in chains.items()
                 for finding in _analyze_chain(
                     rules, references, valid_gotos,
                     ordered=not all_chains and key not in pending and key not in affected
                     and (key[0], None) not in affected,
                 ))
