"""Pass 4 constant evaluation over rule operands."""
from __future__ import annotations

from dataclasses import dataclass

from .ast import Document, ElementValue, RuleContext, TableKey
from .constant_eval import evaluate_constant, format_constant
from .precompile import Diagnostic, _annotations, _bound_constant_values, precompile


@dataclass(frozen=True, slots=True)
class RuleConstant:
    table: TableKey
    chain: str | None
    role: str
    expression: ElementValue
    value: ElementValue

    @property
    def expression_text(self) -> str:
        return format_constant(self.expression)

    @property
    def value_text(self) -> str:
        return format_constant(self.value)


@dataclass(frozen=True, slots=True)
class RuleConstants:
    folded: tuple[RuleConstant, ...]
    diagnostics: tuple[Diagnostic, ...]


def _operands(rule):
    seen_selectors = set()
    for operation in rule.operations:
        if operation.kind != "assignment" and id(operation.left) not in seen_selectors:
            seen_selectors.add(id(operation.left))
            yield "lookup-key" if operation.kind in {"map", "vmap"} else "selector", operation.left
        if operation.map_target is not None:
            yield "lookup-key", operation.right
            yield "assignment-map", operation.map_target
        else:
            yield operation.kind, operation.right
    yield from rule.statement_operands


def evaluate_rule_constants(document: Document) -> RuleConstants:
    """Fold rule operands using Pass 2 bindings, preserving the original AST."""
    previous = precompile(document)
    references = _bound_constant_values(previous.bindings, previous.constants)
    folded = []
    diagnostics = []

    def report(span, message):
        diagnostics.append(Diagnostic("constant-evaluation", message, None, span=span))

    for rule, _, _ in _annotations(document):
        if not isinstance(rule, RuleContext):
            continue
        operands = sorted(_operands(rule), key=lambda operand: (operand[1].span.line, operand[1].span.column))
        for role, expression in operands:
            before = len(diagnostics)
            value = evaluate_constant(expression, references, report, require_bound=True)
            if len(diagnostics) == before and value != expression:
                folded.append(RuleConstant(rule.table, rule.chain, role, expression, value))
    return RuleConstants(tuple(folded), tuple(diagnostics))
