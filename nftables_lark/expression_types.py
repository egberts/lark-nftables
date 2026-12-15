"""Pass 3 type checks over structured rule operands in the AST."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from .ast import DatatypeTerm, Document, RuleContext
from .constant_eval import evaluate_constant
from .datatypes import OBJECT_DATATYPES, parse_integer, resolve_datatype
from .element_types import datatype_mismatches
from .precompile import Diagnostic, _annotations, _bound_constant_values, precompile


@dataclass(frozen=True, slots=True)
class ExpressionChecks:
    rules: int
    operations: int
    diagnostics: tuple[Diagnostic, ...]


_LITERAL_WIDTHS = {
    ("ip", "ttl"): 8, ("ip6", "hoplimit"): 8, ("ip6", "flowlabel"): 20,
    ("ct", "zone"): 16, ("meta", "nftrace"): 1, ("meta", "broute"): 1,
}
_NON_MARK_TYPES = {
    "ipv6_addr", "ether_addr", "lladdr", "string", "ifname", "verdict",
    "ct_label", "cgroupv2", "time",
} | OBJECT_DATATYPES
_SHIFT_OPERATORS = {"<<", ">>"}


def _components(value):
    return value.parts if value.syntax == "concatenation" else (value,)


def _selector_type(value, family):
    return resolve_datatype(DatatypeTerm(value.syntax, value.tokens), "typeof", family, map_value=False)


def _component_type(value, family):
    if value.syntax in {"operation", "prefix", "range"}:
        parts = value.parts[:1] if _SHIFT_OPERATORS.intersection(value.operators) else value.parts
        return next((kind for part in parts if (kind := _component_type(part, family)) is not None), None)
    return _selector_type(value, family)


def _describe(types):
    return " . ".join(kind or "?" for kind in types)


def _type_mismatches(actual, expected, span, *, mark_assignment=False):
    if len(actual) != len(expected):
        yield span, f"expected {len(expected)} component(s) ({_describe(expected)}), got {len(actual)}"
        return
    for found, required in zip(actual, expected):
        if found is None or required is None or found == required:
            continue
        # The meta/ct mark setters also accept values representable in a 32-bit register.
        if mark_assignment and required == "mark" and found not in _NON_MARK_TYPES:
            continue
        yield span, f"expected {required}, got {found}"


def _mark_setter(operation):
    return operation.kind == "assignment" and operation.left.tokens in {
        ("meta", "mark"), ("ct", "mark"),
    }


class _RuleTypes:
    def __init__(self, bindings, datatypes, constants):
        by_symbol = defaultdict(set)
        for item in datatypes:
            by_symbol[item.symbol_id].add((item.key_types, item.value_types))
        self.collections = {}
        self.variables = _bound_constant_values(bindings, constants)
        for binding in bindings:
            site = binding.reference.site
            declaration = binding.declaration
            if declaration is None:
                if site.collection_use is not None and binding.status == "wrong-kind":
                    kind = binding.candidates[0].occurrence.site.kinds[0]
                    self.collections[site.collection_use] = (kind, None)
                continue
            symbol = declaration.symbol_id
            if site.collection_use is not None:
                types = by_symbol.get(symbol, ())
                signature = next(iter(types)) if len(types) == 1 else None
                self.collections[site.collection_use] = (declaration.occurrence.site.kinds[0], signature)

    def fold(self, value):
        # Pass 2 reports failures in variable definitions. For a rule operand,
        # folding is only used to expose its literal type and size for checking.
        return evaluate_constant(value, self.variables, lambda span, message: None)

    def component_mismatches(self, value, expected, family, *, key, mark_assignment=False, width=None):
        if value.syntax == "prefix":
            yield from datatype_mismatches(value, (expected,), key=key)
            return
        if value.syntax in {"operation", "range"}:
            for index, part in enumerate(value.parts):
                if index > 0 and value.operators[index - 1] in _SHIFT_OPERATORS:
                    yield from self.component_mismatches(part, "integer", family, key=False)
                else:
                    yield from self.component_mismatches(part, expected, family, key=key,
                                                        mark_assignment=mark_assignment, width=width)
            return
        actual = _selector_type(value, family)
        if actual is not None:
            yield from _type_mismatches((actual,), (expected,), value.span, mark_assignment=mark_assignment)
        elif width is not None and value.syntax == "integer_expr":
            integer = parse_integer(value.tokens[0])
            if not 0 <= integer < 2**width:
                yield value.span, f"expected a {width}-bit unsigned value, got {integer}"
        else:
            yield from datatype_mismatches(value, (expected,), key=key)

    def value_mismatches(self, value, expected, family, *, key, mark_assignment=False, width=None):
        if value.syntax in {"variable_expr", "unresolved_constant"}:
            return
        if value.syntax == "range" and len(expected) > 1:
            for endpoint in value.parts:
                yield from self.value_mismatches(endpoint, expected, family, key=key)
            return
        components = _components(value)
        if len(components) != len(expected):
            yield from _type_mismatches((None,) * len(components), expected, value.span)
            return
        for part, datatype in zip(components, expected):
            if datatype is not None:
                yield from self.component_mismatches(part, datatype, family, key=key,
                                                    mark_assignment=mark_assignment, width=width)

    def lookup(self, selector, target, family, kind, result_types=None, *, mark_assignment=False):
        target = self.fold(target)
        selector = self.fold(selector)
        key_types = tuple(_component_type(part, family) for part in _components(selector))
        wants_map = kind in {"map", "vmap"}
        if target.collection_use is not None:
            bound = self.collections.get(target.collection_use)
            if bound is None:
                return  # Name binding owns unresolved and ambiguous uses.
            collection_kind, types = bound
            if wants_map and collection_kind != "map":
                yield target.span, f"expected a map, got a {collection_kind}"
                return
            if types is None:
                return
            keys, values = types
            yield from self.value_mismatches(selector, keys, family, key=True)
            if result_types is not None and values is not None:
                yield from _type_mismatches(values, result_types, target.span, mark_assignment=mark_assignment)
            elif values and any(value == "verdict" for value in values) and kind == "map":
                yield target.span, "a verdict map requires vmap"
        elif target.syntax == "set_literal":
            for member in target.members:
                yield from self.value_mismatches(member.key, key_types, family, key=True)
                if wants_map and member.value is None:
                    yield member.key.span, f"{kind} entry requires a value"
                elif not wants_map and member.value is not None:
                    yield member.value.span, "set membership requires entries without map values"
                elif member.value is not None and result_types is not None:
                    yield from self.value_mismatches(member.value, result_types, family, key=False,
                                                     mark_assignment=mark_assignment)

    def problems(self, operation, family):
        left = operation.left
        types = tuple(_component_type(part, family) for part in _components(left))
        value = operation.right
        for part, datatype in zip(_components(left), types):
            if operation.kind == "match" and datatype is not None and part.parts:
                for span, message in self.component_mismatches(self.fold(part), datatype, family, key=False):
                    yield "match-type-mismatch", span, message
        if operation.kind in {"map", "vmap"} or operation.map_target is not None:
            kind = "vmap" if operation.kind == "vmap" else "map"
            expected = ("verdict",) if kind == "vmap" else types if operation.kind == "assignment" else None
            selector, target = (value, operation.map_target) if operation.map_target is not None else (left, value)
            for span, message in self.lookup(selector, target, family, kind, expected,
                                             mark_assignment=_mark_setter(operation)):
                yield "lookup-type-mismatch", span, message
            return

        value = self.fold(value)
        collection = value.collection_use is not None or value.syntax == "set_literal"
        non_scalar = collection or value.syntax in {"range", "prefix", "ipv4_cidr_expr"} or (
            value.syntax == "ipv6_expr" and "/" in value.tokens[0]
        )
        if operation.kind == "assignment" and non_scalar:
            yield "assignment-type-mismatch", value.span, "assignment requires a scalar value or a map result"
        elif operation.kind == "match" and collection:
            code = "lookup-type-mismatch" if value.collection_use is not None else "match-type-mismatch"
            if operation.operator not in {"==", "!=", "eq", "ne"}:
                yield code, value.span, f"operator {operation.operator!r} cannot test set membership"
            for span, message in self.lookup(left, value, family, "set"):
                yield code, span, message
        elif any(datatype is not None for datatype in types):
            assignment = operation.kind == "assignment"
            code = "assignment-type-mismatch" if assignment else "match-type-mismatch"
            width = _LITERAL_WIDTHS.get(left.tokens)
            for span, message in self.value_mismatches(value, types, family, key=not assignment,
                                                        mark_assignment=_mark_setter(operation), width=width):
                yield code, span, message


def check_expressions(document: Document) -> ExpressionChecks:
    """Run the first two passes, then check typed operands in source rules."""
    previous = precompile(document)
    types = _RuleTypes(previous.bindings, previous.datatypes, previous.constants)
    diagnostics = []
    rule_count = operation_count = 0
    for rule, _, _ in _annotations(document):
        if not isinstance(rule, RuleContext) or not rule.operations:
            continue
        rule_count += 1
        operation_count += len(rule.operations)
        for operation in rule.operations:
            for code, span, message in types.problems(operation, rule.table[0]):
                diagnostics.append(Diagnostic(code, message, None, span=span))
    return ExpressionChecks(rule_count, operation_count, tuple(diagnostics))
