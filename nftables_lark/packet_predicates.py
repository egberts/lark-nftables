"""Lower typed rule matches into the initial IPv4 packet domain."""
from dataclasses import dataclass, replace
from ipaddress import IPv4Address, IPv4Network

from .ast import SourceSpan
from .ir import IRDiagnostic, IRExpression, IROperation, IRProgram, IRStatement, IRSymbol
from .packet_space import TCP, UDP, IPv4PacketSpace, IPv4Region, Interval


@dataclass(frozen=True, slots=True)
class PacketPredicate:
    rule_id: str
    span: SourceSpan
    space: IPv4PacketSpace | None
    diagnostic: IRDiagnostic | None = None


@dataclass(frozen=True, slots=True)
class _Selector:
    field: str
    datatype: str
    maximum: int
    protocol: int | None = None


_ADDRESS = 2**32 - 1
_SELECTORS = {
    "ip saddr": _Selector("source", "ipv4_addr", _ADDRESS),
    "ip daddr": _Selector("destination", "ipv4_addr", _ADDRESS),
    "ip protocol": _Selector("protocol", "inet_proto", 255),
    "meta l4proto": _Selector("protocol", "inet_proto", 255),
    "l4proto": _Selector("protocol", "inet_proto", 255),
    "tcp sport": _Selector("source_port", "inet_service", 65535, TCP),
    "tcp dport": _Selector("destination_port", "inet_service", 65535, TCP),
    "udp sport": _Selector("source_port", "inet_service", 65535, UDP),
    "udp dport": _Selector("destination_port", "inet_service", 65535, UDP),
}
_PROTOCOL_NAMES = {"icmp": 1, "tcp": TCP, "udp": UDP}
_COLLECTION_EDITS = {"add", "create", "insert", "replace", "delete", "destroy", "flush"}


class _UnsupportedPredicate(Exception):
    def __init__(self, message: str, span: SourceSpan, related_span: SourceSpan | None = None):
        super().__init__(message)
        self.diagnostic = IRDiagnostic("packet-predicate-unsupported", message, span, previous_span=related_span)


def _scalar(expression: IRExpression, selector: _Selector, *, allow_prefix: bool = False) -> Interval:
    folded = expression.folded or expression
    value = folded.value
    if selector.datatype == "ipv4_addr" and folded.datatype == "ipv4_addr" and isinstance(value, str):
        try:
            if allow_prefix and "/" in value:
                network = IPv4Network(value, strict=False)
                return Interval(int(network.network_address), int(network.broadcast_address))
            number = int(IPv4Address(value))
        except ValueError:
            number = None
    elif selector.datatype == "inet_proto" and folded.kind in {"literal", "name"} and isinstance(value, str):
        number = _PROTOCOL_NAMES.get(value)
    else:
        number = value if folded.kind == "literal" and folded.datatype == "integer" and isinstance(value, int) else None
    if number is None or not 0 <= number <= selector.maximum:
        raise _UnsupportedPredicate(f"unsupported {selector.datatype} operand {expression.text!r}", expression.span)
    return Interval(number, number)


class PacketPredicateLowerer:
    def __init__(self, program: IRProgram):
        self.program = program
        self.symbols = {symbol.id: symbol for symbol in program.symbols}
        self.full = IPv4PacketSpace.full()

    def _check_static(self, symbol: IRSymbol, span: SourceSpan):
        name = symbol.name
        declaration, = symbol.declarations
        for option in declaration.options:
            if option.name == "timeout" or (option.name == "flags" and {"dynamic", "timeout"}.intersection(option.tokens)):
                raise _UnsupportedPredicate(f"set {name!r} is dynamic or expiring", span, option.span)
        for entry in self.program.entries:
            kind = entry.tokens[1] if len(entry.tokens) > 1 else ""
            if entry.command in {"import", "include"}:
                raise _UnsupportedPredicate(f"{entry.command} may change set {name!r}", span, entry.span)
            if entry.command not in _COLLECTION_EDITS:
                continue
            targets = [ref for ref in entry.references if ref.role == "command-target"]
            if kind in {"set", "element", "map"}:
                if kind == "set" and entry.index == declaration.entry and entry.command in {"add", "create"}:
                    continue
                targets = [ref for ref in targets if not (
                    (target := self.symbols.get(ref.target)) and target.kind == "table"
                )]
                affects_set = not targets or any(
                    ref.target == symbol.id or (ref.target is None and ref.table in (None, symbol.table)
                                                and ref.name in (None, name)) for ref in targets
                )
            elif kind in {"table", "ruleset"} and entry.command in {"delete", "destroy", "flush", "replace"}:
                affects_set = entry.index >= declaration.entry and (
                    kind == "ruleset" or not targets or any(ref.table in (None, symbol.table) for ref in targets)
                )
            else:
                affects_set = False
            if affects_set:
                raise _UnsupportedPredicate(f"set {name!r} requires command replay", span, entry.span)
        for rule in self.program.rules:
            if rule.table != symbol.table:
                continue
            for statement in rule.statements:
                for ref in statement.references:
                    if ref.role in {"set-update", "collection-update"} and (
                        ref.target == symbol.id or (ref.target is None and ref.name in (None, name))
                    ):
                        raise _UnsupportedPredicate(f"set {name!r} may be modified by a rule", span, ref.span)

    def _intervals(self, expression: IRExpression, selector: _Selector, *, allow_lookup: bool = True):
        folded = expression.folded or expression
        if folded.kind == "range" and len(folded.operands) == 2:
            low, high = (_scalar(operand, selector).low for operand in folded.operands)
            if low > high:
                raise _UnsupportedPredicate("range endpoints are reversed", expression.span)
            yield Interval(low, high)
        elif folded.kind == "collection":
            for member in folded.elements:
                if member.value is not None or any(option.name != "comment" for option in member.options):
                    raise _UnsupportedPredicate("set member has a value or runtime options", member.key.span)
                yield from self._intervals(member.key, selector, allow_lookup=False)
        elif folded.kind == "lookup" and allow_lookup:
            ref = folded.reference
            symbol = self.symbols.get(ref.target) if ref and ref.status == "resolved" else None
            if symbol is None or symbol.kind != "set" or len(symbol.declarations) != 1:
                raise _UnsupportedPredicate(f"no static set snapshot for {expression.text!r}", expression.span)
            declaration, = symbol.declarations
            if len(declaration.datatypes) != 1 or declaration.datatypes[0].keys != (selector.datatype,):
                raise _UnsupportedPredicate(f"expected a set of {selector.datatype}", expression.span, declaration.span)
            self._check_static(symbol, expression.span)
            for initializer in declaration.elements:
                yield from self._intervals(initializer, selector, allow_lookup=False)
        else:
            yield _scalar(expression, selector, allow_prefix=True)

    def operation(self, operation: IROperation) -> IPv4PacketSpace:
        left = operation.left
        selector = _SELECTORS.get(left.text) if left.kind == "selector" else None
        if selector is None or left.datatype != selector.datatype:
            raise _UnsupportedPredicate(f"unsupported selector {left.text!r}", left.span)
        operator = operation.operator
        if operator in {"==", "!="} and operation.right and operation.lookup is None:
            intervals = [interval for expr in operation.right for interval in self._intervals(expr, selector)]
        elif operator in {"<", "<=", ">", ">="} and len(operation.right) == 1 and operation.lookup is None:
            value = _scalar(operation.right[0], selector).low
            low, high = (0, value - (operator == "<")) if operator.startswith("<") else (
                value + (operator == ">"), selector.maximum,
            )
            intervals = [Interval(low, high)] if low <= high else []
        else:
            raise _UnsupportedPredicate(f"unsupported comparison {operator!r}", left.span)

        regions = tuple(region for region in self.full.regions if selector.protocol is None or (
            region.source_port is not None and region.protocol.low == selector.protocol
        ))
        matches = []
        for region in regions:
            for interval in intervals:
                overlap = interval.intersection(getattr(region, selector.field))
                if overlap is not None:
                    matches.append(replace(region, **{selector.field: overlap}))
        space = IPv4PacketSpace(tuple(matches))
        return IPv4PacketSpace(regions).difference(space) if operator == "!=" else space

    def match(self, statement: IRStatement) -> tuple[IPv4PacketSpace | None, IRDiagnostic | None]:
        space = self.full
        try:
            for operation in statement.operations:
                space = space.intersection(self.operation(operation))
        except _UnsupportedPredicate as error:
            return None, error.diagnostic
        return space, None


def lower_packet_predicates(program: IRProgram) -> tuple[PacketPredicate, ...]:
    """Return exact IPv4 true-spaces or source-located unsupported results."""
    lowerer = PacketPredicateLowerer(program)
    predicates = []
    for rule in program.rules:
        for statement in rule.statements:
            if statement.kind != "match":
                continue
            space, diagnostic = lowerer.match(statement)
            predicates.append(PacketPredicate(rule.id, statement.span, space, diagnostic))
    return tuple(predicates)
