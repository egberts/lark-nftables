"""Lower typed rule matches into the initial IPv4 packet domain."""
from dataclasses import dataclass, replace
from ipaddress import IPv4Address, IPv4Network

from .ast import SourceSpan
from .ir import IRDiagnostic, IRElement, IRExpression, IROperation, IRProgram, IRStatement, IRSymbol
from .packet_space import MARK_RANGE, TCP, UDP, IPv4PacketSpace, Interval


@dataclass(frozen=True, slots=True)
class PacketPredicate:
    rule_id: str
    span: SourceSpan
    space: IPv4PacketSpace | None
    diagnostic: IRDiagnostic | None = None


@dataclass(frozen=True, slots=True)
class PacketMapArm:
    key: IRExpression
    space: IPv4PacketSpace
    mark: Interval | None


@dataclass(frozen=True, slots=True)
class PacketMap:
    hits: IPv4PacketSpace
    arms: tuple[PacketMapArm, ...]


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
_MARK_SELECTOR = _Selector("meta_mark", "mark", MARK_RANGE.high)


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
        name = f"{symbol.kind} {symbol.name!r}"
        declaration, = symbol.declarations
        for option in declaration.options:
            if option.name == "timeout" or (option.name == "flags" and {"dynamic", "timeout"}.intersection(option.tokens)):
                raise _UnsupportedPredicate(f"{name} is dynamic or expiring", span, option.span)
        for entry in self.program.entries:
            kind = entry.tokens[1] if len(entry.tokens) > 1 else ""
            if entry.command in {"import", "include"}:
                raise _UnsupportedPredicate(f"{entry.command} may change {name}", span, entry.span)
            if entry.command not in _COLLECTION_EDITS:
                continue
            targets = [ref for ref in entry.references if ref.role == "command-target"]
            if kind in {"set", "element", "map"}:
                if kind == symbol.kind and entry.index == declaration.entry and entry.command in {"add", "create"}:
                    continue
                targets = [ref for ref in targets if not (
                    (target := self.symbols.get(ref.target)) and target.kind == "table"
                )]
                affects_set = not targets or any(
                    ref.target == symbol.id or (ref.target is None and ref.table in (None, symbol.table)
                                                and ref.name in (None, symbol.name)) for ref in targets
                )
            elif kind in {"table", "ruleset"} and entry.command in {"delete", "destroy", "flush", "replace"}:
                affects_set = entry.index >= declaration.entry and (
                    kind == "ruleset" or not targets or any(ref.table in (None, symbol.table) for ref in targets)
                )
            else:
                affects_set = False
            if affects_set:
                raise _UnsupportedPredicate(f"{name} requires command replay", span, entry.span)
        for rule in self.program.rules:
            if rule.table != symbol.table:
                continue
            for statement in rule.statements:
                for ref in statement.references:
                    mutates = ref.role in {"set-update", "collection-update"} or (
                        ref.role == "map-reference" and statement.kind == "effect"
                    )
                    if mutates and (
                        ref.target == symbol.id or (ref.target is None and ref.name in (None, symbol.name))
                    ):
                        raise _UnsupportedPredicate(f"{name} may be modified by a rule", span, ref.span)

    def _snapshot(self, expression: IRExpression, kind: str, keys: tuple[str, ...],
                  values: tuple[str, ...] | None = None) -> tuple[IRExpression, ...]:
        ref = expression.reference
        symbol = self.symbols.get(ref.target) if ref and ref.status == "resolved" else None
        if symbol is None or symbol.kind != kind or len(symbol.declarations) != 1:
            raise _UnsupportedPredicate(f"no static {kind} snapshot for {expression.text!r}", expression.span)
        declaration, = symbol.declarations
        if len(declaration.datatypes) != 1 or (
            declaration.datatypes[0].keys != keys or declaration.datatypes[0].values != values
            or declaration.datatypes[0].value_interval
        ):
            raise _UnsupportedPredicate(f"incompatible static {kind} datatype for {expression.text!r}",
                                        expression.span, declaration.span)
        self._check_static(symbol, expression.span)
        return declaration.elements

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
            for initializer in self._snapshot(folded, "set", (selector.datatype,)):
                yield from self._intervals(initializer, selector, allow_lookup=False)
        else:
            yield _scalar(expression, selector, allow_prefix=True)

    def operation(self, operation: IROperation) -> IPv4PacketSpace:
        left = operation.left
        selector = self._selector(left)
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

        hits, domain = self._restrict(selector, intervals)
        return domain.difference(hits) if operator == "!=" else hits

    @staticmethod
    def _selector(expression: IRExpression) -> _Selector:
        selector = _SELECTORS.get(expression.text) if expression.kind == "selector" else None
        if selector is None or expression.datatype != selector.datatype:
            raise _UnsupportedPredicate(f"unsupported selector {expression.text!r}", expression.span)
        return selector

    def _restrict(self, selector: _Selector, intervals: list[Interval]) -> tuple[IPv4PacketSpace, IPv4PacketSpace]:
        regions = tuple(region for region in self.full.regions if selector.protocol is None or (
            region.source_port is not None and region.protocol.low == selector.protocol
        ))
        matches = []
        for region in regions:
            for interval in intervals:
                overlap = interval.intersection(getattr(region, selector.field))
                if overlap is not None:
                    matches.append(replace(region, **{selector.field: overlap}))
        return IPv4PacketSpace(tuple(matches)), IPv4PacketSpace(regions)

    def map_lookup(self, key: IRExpression, operand: IRExpression, datatype: str) -> tuple[PacketMap | None, IRDiagnostic | None]:
        try:
            parts = key.operands if key.kind == "concatenation" else (key,)
            selectors = tuple(self._selector(part) for part in parts)
            operand = operand.folded or operand
            initializers = self._snapshot(operand, "map", tuple(s.datatype for s in selectors), (datatype,)) \
                if operand.kind == "lookup" else (operand,)
            hits = IPv4PacketSpace()
            arms = []
            for initializer in initializers:
                initializer = initializer.folded or initializer
                if initializer.kind != "collection":
                    raise _UnsupportedPredicate("map initializer is not a static collection", initializer.span)
                for member in initializer.elements:
                    arm = self._map_arm(member, selectors, datatype)
                    if not hits.intersection(arm.space).is_empty():
                        raise _UnsupportedPredicate("static map keys overlap", member.key.span)
                    hits = hits.union(arm.space)
                    arms.append(arm)
        except _UnsupportedPredicate as error:
            return None, replace(error.diagnostic, code="packet-lookup-unknown")
        return PacketMap(hits, tuple(arms)), None

    def _map_arm(self, member: IRElement, selectors: tuple[_Selector, ...], datatype: str) -> PacketMapArm:
        if member.value is None or any(option.name != "comment" for option in member.options):
            raise _UnsupportedPredicate("map entry has missing value or runtime options", member.key.span)
        value = member.value.folded or member.value
        if datatype == "verdict" and value.kind != "verdict":
            raise _UnsupportedPredicate("map entry needs a verdict", value.span)
        mark = _scalar(member.value, _MARK_SELECTOR) if datatype == "mark" else None
        key = member.key.folded or member.key
        parts = key.operands if key.kind == "concatenation" else (key,)
        if len(parts) != len(selectors):
            raise _UnsupportedPredicate("map key arity does not match lookup", key.span)
        space = self.full
        for part, selector in zip(parts, selectors):
            intervals = list(self._intervals(part, selector, allow_lookup=False))
            constraint, _ = self._restrict(selector, intervals)
            space = space.intersection(constraint)
        return PacketMapArm(member.key, space, mark)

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
