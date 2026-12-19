"""Fold AST expressions using lexical name bindings."""
from __future__ import annotations

import ipaddress
import operator
from dataclasses import replace

from .ast import ElementValue, VariableUse
from .datatypes import parse_integer


_BINARY_OPERATORS = {
    "+": operator.add, "*": operator.mul,
    "&": operator.and_, "and": operator.and_,
    "^": operator.xor, "xor": operator.xor,
    "|": operator.or_, "or": operator.or_,
    "<<": operator.lshift, "lshift": operator.lshift,
    ">>": operator.rshift, "rshift": operator.rshift,
}
_SHIFT_OPERATORS = {"<<", "lshift", ">>", "rshift"}
_MAX_CONSTANT_BITS = 4096


def _at_use(value, span):
    return replace(
        value, span=span,
        parts=tuple(_at_use(part, span) for part in value.parts),
        members=tuple(replace(
            member, key=_at_use(member.key, span),
            value=_at_use(member.value, span) if member.value is not None else None,
        ) for member in value.members),
    )


def _integer(spelling):
    try:
        return parse_integer(spelling)
    except ValueError:
        raise ValueError(f"Invalid integer literal {spelling!r}") from None


def _operation(value):
    if any(part.syntax != "integer_expr" for part in value.parts):
        return value
    numbers = [_integer(part.tokens[0]) for part in value.parts]
    result = numbers[0]
    if len(numbers) == 1:
        result = -result if value.operators[0] == "-" else int(not result)
    else:
        for spelling, rhs in zip(value.operators, numbers[1:]):
            operation = _BINARY_OPERATORS.get(spelling)
            if operation is None:
                return value
            if spelling in _SHIFT_OPERATORS and not 0 <= rhs <= _MAX_CONSTANT_BITS:
                raise ValueError(f"Shift count {rhs} is outside the supported range of 0–{_MAX_CONSTANT_BITS}")
            result = operation(result, rhs)
            if result.bit_length() > _MAX_CONSTANT_BITS:
                raise ValueError(f"Constant expression exceeds {_MAX_CONSTANT_BITS} bits")
    return ElementValue("integer_expr", (str(result),), value.span)


def _prefix(value):
    base, length = value.parts
    if length.syntax != "integer_expr":
        return value
    bits = _integer(length.tokens[0])
    if bits < 0:
        raise ValueError(f"Invalid prefix length {bits}")
    if base.syntax not in {"ipv4_expr", "ipv6_expr"}:
        return value  # A numeric prefix's width can depend on the collection datatype.
    width = 32 if base.syntax == "ipv4_expr" else 128
    if bits > width:
        raise ValueError(f"Prefix length {bits} exceeds {width} bits")
    try:
        network = ipaddress.ip_network(f"{base.tokens[0]}/{bits}", strict=False)
    except ValueError:
        return value
    syntax = "ipv4_cidr_expr" if network.version == 4 else "ipv6_expr"
    return ElementValue(syntax, (str(network),), value.span)


def _has_unresolved_constant(value):
    return (
        value.syntax in {"variable_expr", "unresolved_constant"}
        or any(_has_unresolved_constant(part) for part in value.parts)
        or any(_has_unresolved_constant(member.key)
               or (member.value is not None and _has_unresolved_constant(member.value))
               for member in value.members)
    )


def evaluate_constant(value: ElementValue, references: dict[VariableUse, ElementValue], on_error, *,
                      require_bound=False):
    """Fold values whose operands are known. Preserve remaining syntax for later analysis."""
    def fold(part):
        return evaluate_constant(part, references, on_error, require_bound=require_bound)

    if value.variable_use is not None:
        definition = references.get(value.variable_use)
        if require_bound:
            name = value.variable_use.name
            if definition is None:
                on_error(value.span, f"Undefined rule constant ${name}")
            elif _has_unresolved_constant(definition):
                on_error(value.span, f"Definition of ${name} contains an unresolved constant")
        return _at_use(definition, value.span) if definition is not None else value
    if value.syntax == "integer_expr":
        try:
            _integer(value.tokens[0])
        except ValueError as exc:
            on_error(value.span, str(exc))
            return replace(value, syntax="unresolved_constant")
        return value
    if value.syntax == "set_literal":
        members = []
        for member in value.members:
            key = fold(member.key)
            if member.value is None and not member.has_options and key.syntax == "set_literal":
                members.extend(key.members)
                continue
            data = fold(member.value) if member.value is not None else None
            members.append(replace(member, key=key, value=data))
        return replace(value, members=tuple(members))
    if not value.parts:
        return value

    parts = tuple(map(fold, value.parts))
    if value.syntax == "concatenation":
        parts = tuple(component for part in parts
                      for component in (part.parts if part.syntax == "concatenation" else (part,)))
    folded = replace(value, parts=parts)
    try:
        if folded.syntax == "operation":
            return _operation(folded)
        if folded.syntax == "prefix":
            return _prefix(folded)
    except ValueError as exc:
        on_error(value.span, str(exc))
        return replace(value, syntax="unresolved_constant")
    return folded


def format_constant(value: ElementValue) -> str:
    if value.syntax == "variable_expr":
        return "$" + value.tokens[-1]
    if value.syntax == "set_literal":
        members = []
        for member in value.members:
            key = format_constant(member.key)
            members.append(key if member.value is None else f"{key} : {format_constant(member.value)}")
        return "{ " + ", ".join(members) + " }" if members else "{ }"
    if value.syntax == "concatenation":
        return " . ".join(map(format_constant, value.parts))
    if value.syntax == "initializer_list":
        return ", ".join(map(format_constant, value.parts))
    if value.syntax == "object_map_expr":
        return " map ".join(map(format_constant, value.parts))
    if value.syntax == "verdict_expr" and value.parts:
        return " ".join((value.tokens[0], *map(format_constant, value.parts)))
    if value.syntax in {"range", "prefix"}:
        separator = "-" if value.syntax == "range" else "/"
        return separator.join(map(format_constant, value.parts))
    if value.syntax == "operation":
        parts = list(map(format_constant, value.parts))
        if len(parts) == 1:
            return f"{value.operators[0]} {parts[0]}"
        expression = parts[0]
        for spelling, part in zip(value.operators, parts[1:]):
            expression += f" {spelling} {part}"
        return f"({expression})"
    return " ".join(value.tokens)
