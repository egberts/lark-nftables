"""Pass 9 local expression rewrites on the normalized IR."""
from __future__ import annotations

from dataclasses import dataclass, replace

from .ast import SourceSpan
from .ir import IRExpression, IRProgram


@dataclass(frozen=True, slots=True)
class Optimization:
    code: str
    owner: str
    span: SourceSpan
    before: str
    after: str


@dataclass(frozen=True, slots=True)
class OptimizationResult:
    program: IRProgram
    opportunities: tuple[Optimization, ...]


# These are scalar datatypes whose numeric literals can be interpreted
# directly. Bitmask enums such as tcp_flag and ct_state have other semantics.
_WIDTHS = {"mark": 32, "inet_service": 16, "inet_proto": 8, "nf_proto": 8, "dscp": 6, "ecn": 2}
_ADDRESSES = {"ipv4_addr", "ipv6_addr"}
_FOLDABLE = {"operation", "constant-reference", "prefix"}


def _literal(expression, datatype):
    if expression.kind != "literal":
        return False
    if datatype == "integer":
        return isinstance(expression.value, int)
    if datatype in _WIDTHS:
        return isinstance(expression.value, int) and 0 <= expression.value < 2 ** _WIDTHS[datatype]
    return datatype in _ADDRESSES and expression.datatype == datatype


def _types(expression):
    if expression.kind == "concatenation":
        return tuple(item.datatype if item.datatype != "integer" else None for item in expression.operands)
    # A selector with type integer does not necessarily have a known width.
    return (expression.datatype if expression.datatype != "integer" else None,)


def _fold_hint(expression, hint):
    if expression.folded is not None:
        return expression.folded
    return hint if hint is not None and hint.span == expression.span else None


def _text(expression):
    parts = tuple(item.text for item in expression.operands)
    if expression.kind == "operation":
        if len(parts) == 1:
            return f"{expression.operators[0]} {parts[0]}"
        return "(" + parts[0] + "".join(f" {op} {arg}" for op, arg in zip(expression.operators, parts[1:])) + ")"
    if expression.kind in {"concatenation", "range", "prefix"}:
        return {"concatenation": " . ", "range": "-", "prefix": "/"}[expression.kind].join(parts)
    if expression.kind == "collection":
        members = [
            member.key.text + (f" : {member.value.text}" if member.value is not None else "")
            + "".join(" " + " ".join(option.tokens) for option in member.options)
            for member in expression.elements
        ]
        return "{ " + ", ".join(members) + " }" if members else "{ }"
    return expression.text


def _identity(expression, datatype):
    if expression.kind != "operation" or len(expression.operators) != 1 or len(expression.operands) != 2:
        return None
    operator, = expression.operators
    left, right = expression.operands
    # Preserve the read of the nonconstant operand, including its implicit
    # packet-header tests. An annihilator such as x & 0 is intentionally left alone.
    if operator in {"|", "^", "&"} and left.kind == "literal":
        left, right = right, left
    if left.datatype != datatype or datatype not in _WIDTHS or right.kind != "literal":
        return None
    if operator in {"|", "^", "<<", ">>"} and right.value == 0:
        return left
    if operator == "&" and right.value == 2 ** _WIDTHS[datatype] - 1:
        return left
    return None


class _Optimizer:
    def __init__(self, program):
        self.opportunities = []
        self.datatypes = {}
        for symbol in program.symbols:
            signatures = {(item.keys, item.values) for site in symbol.declarations for item in site.datatypes}
            if len(signatures) == 1:
                keys, values = signatures.pop()
                self.datatypes[symbol.id] = (
                    tuple(datatype if datatype != "integer" else None for datatype in keys),
                    tuple(datatype if datatype != "integer" else None for datatype in values) if values else None,
                )

    def record(self, code, owner, before, after):
        self.opportunities.append(Optimization(code, owner, before.span, before.text, after.text))
        return after

    def expression(self, expression, owner, keys=(), values=(), *, hint=None):
        hint = _fold_hint(expression, hint)
        datatype = keys[0] if len(keys) == 1 else None
        if (hint is not None and expression.kind in _FOLDABLE and _literal(hint, datatype)
                and (expression.kind != "constant-reference" or
                     (expression.reference is not None and expression.reference.status == "resolved"))):
            after = replace(hint, span=expression.span, folded=None)
            return self.record("constant-fold", owner, expression, after)

        if expression.kind == "collection":
            hints = hint.elements if hint is not None and hint.kind == "collection" else ()
            if len(hints) != len(expression.elements):
                hints = (None,) * len(expression.elements)
            elements = tuple(
                replace(member, key=self.expression(member.key, owner, keys, hint=other.key if other else None),
                        value=self.expression(member.value, owner, values, hint=other.value if other else None)
                        if member.value is not None and values else member.value)
                if not member.options else member
                for member, other in zip(expression.elements, hints)
            )
            if elements == expression.elements:
                return expression
            after = replace(expression, elements=elements, folded=None)
            return replace(after, text=_text(after))

        if expression.kind not in {"operation", "concatenation", "range", "prefix"} or not keys:
            return expression
        hints = hint.operands if hint is not None and hint.kind == expression.kind else ()
        if (len(hints) != len(expression.operands)
                or (hint is not None and hint.operators != expression.operators)):
            hints = (None,) * len(expression.operands)
        operands = []
        for index, (operand, other) in enumerate(zip(expression.operands, hints)):
            types = keys
            if expression.kind == "concatenation":
                types = keys[index:index + 1]
            elif index > 0 and (expression.kind == "prefix" or
                                expression.operators[index - 1:index] in {("<<",), (">>",)}):
                types = ("integer",)
            operands.append(self.expression(operand, owner, types, hint=other))
        current = expression
        if tuple(operands) != expression.operands:
            current = replace(expression, operands=tuple(operands), folded=None)
            current = replace(current, text=_text(current))
        if (unchanged := _identity(current, datatype)) is not None:
            return self.record("identity-operation", owner, current, replace(unchanged, span=expression.span))
        return current

    def membership(self, expression, owner, keys):
        if expression.kind != "collection" or len(keys) != 1 or not expression.elements:
            return expression
        datatype, = keys
        if datatype not in _WIDTHS and datatype not in _ADDRESSES:
            return expression
        unique = {}
        for member in expression.elements:
            key = member.key
            if (member.value is not None or member.options or not _literal(key, datatype)
                    or (isinstance(key.value, str) and "/" in key.value)):
                return expression
            unique.setdefault(key.value, member)
        if len(unique) < len(expression.elements):
            after = replace(expression, elements=tuple(unique.values()), folded=None)
            expression = self.record("duplicate-set-element", owner, expression, replace(after, text=_text(after)))
        if len(unique) == 1:
            key = next(iter(unique.values())).key
            expression = self.record("singleton-set", owner, expression, replace(key, span=expression.span))
        return expression

    def statement(self, statement, owner):
        if statement.kind not in {"match", "assignment"}:
            return statement
        operations = []
        for operation in statement.operations:
            if operation.lookup is not None or operation.operator in {"map", "vmap"}:
                operations.append(operation)
                continue
            left = operation.left
            if statement.kind == "match" and left.kind == "operation":
                # The expression's result type is generally that of its first
                # operand for the bitwise identities supported here.
                if left.operators and all(op in {"|", "^", "&", "<<", ">>"} for op in left.operators):
                    left = self.expression(left, owner, _types(left.operands[0]))
            keys = _types(left)
            right = tuple(self.expression(value, owner, keys) for value in operation.right)
            if statement.kind == "match" and operation.operator in {"==", "!="} and len(right) == 1:
                right = (self.membership(right[0], owner, keys),)
            operations.append(replace(operation, left=left, right=right))
        return replace(statement, operations=tuple(operations))

    def symbol(self, symbol):
        keys, values = self.datatypes.get(symbol.id, ((), None))
        return replace(symbol, declarations=tuple(
            replace(site, initializer=self.expression(site.initializer, symbol.id, ("integer",))
                    if site.initializer is not None and site.initializer.kind == "operation" else site.initializer,
                    elements=tuple(self.expression(value, symbol.id, keys, values or ()) for value in site.elements))
            for site in symbol.declarations
        ))

    def entry(self, entry):
        if not entry.elements or entry.command not in {"add", "create"}:
            return entry
        signatures = [self.datatypes[ref.target] for ref in entry.references if ref.target in self.datatypes]
        if len(signatures) != 1:
            return entry
        keys, values = signatures[0]
        return replace(entry, elements=tuple(self.expression(value, f"entry-{entry.index}", keys, values or ())
                                             for value in entry.elements))


def optimize_ir(program: IRProgram) -> OptimizationResult:
    """Produce an optimized copy with a source-located record of each rewrite."""
    optimizer = _Optimizer(program)
    rules = tuple(
        replace(rule, statements=tuple(optimizer.statement(statement, rule.id) for statement in rule.statements))
        for rule in program.rules
    )
    optimized = replace(program, rules=rules, symbols=tuple(map(optimizer.symbol, program.symbols)),
                        entries=tuple(map(optimizer.entry, program.entries)))
    return OptimizationResult(optimized, tuple(optimizer.opportunities))
