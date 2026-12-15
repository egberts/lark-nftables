"""Pass 6 dependency reports and circular references over the source AST."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from ._graph import find_cycles
from .ast import Document, RuleContext, SourceSpan, TableKey
from .constant_eval import evaluate_constant
from .control_flow import _RULE_ADDITIONS
from .datatypes import OBJECT_DATATYPES
from .precompile import _annotations, _bound_constant_values, precompile


@dataclass(frozen=True, slots=True)
class Subject:
    id: str
    kind: str
    name: str | None
    table: TableKey | None
    span: SourceSpan | None
    chain: str | None = None


@dataclass(frozen=True, slots=True)
class Dependency:
    source: str
    target: str
    role: str
    span: SourceSpan | None


@dataclass(frozen=True, slots=True)
class DependencyAnalysis:
    subjects: tuple[Subject, ...]
    dependencies: tuple[Dependency, ...]
    cycles: tuple[tuple[Dependency, ...], ...]


def _name(value):
    if value.syntax == "string_expr":
        return value.tokens[0][1:-1]
    if value.syntax in {"identifier", "symbol_expr"}:
        return value.tokens[0]
    return None


class _Dependencies:
    def __init__(self, previous):
        self.subjects = {}
        self.origins = {}
        self.resources = {}
        self.anonymous = {}
        self.dependencies = []
        self.constants = _bound_constant_values(previous.bindings, previous.constants)
        self.transfers = {binding.reference.site.chain_use: binding for binding in previous.bindings
                          if binding.reference.site.chain_use is not None}
        self.map_types = defaultdict(set)
        for item in previous.datatypes:
            if item.value_types is not None:
                self.map_types[item.symbol_id].add(item.value_types)
        for declaration in previous.declarations:
            site = declaration.occurrence.site
            subject = Subject(f"symbol-{declaration.symbol_id}", site.kinds[0], site.name, site.table, site.span)
            self.subjects[subject.id] = subject
            if site.role == "declare":
                self.resources[site.table, subject.kind, site.name] = subject
            for occurrence in declaration.occurrences:
                self.origins[id(occurrence.site)] = subject
        for binding in previous.bindings:
            site = binding.reference.site
            if binding.declaration is not None and site.command in _RULE_ADDITIONS and site.collection_initializers:
                subject = self.origins[id(binding.declaration.occurrence.site)]
                self.origins[id(site)] = subject

    def fold(self, value):
        return evaluate_constant(value, self.constants, lambda span, message: None)

    def anonymous_chain(self, block, table):
        key = (block, table)
        if key not in self.anonymous:
            subject = Subject(f"anonymous-{len(self.anonymous) + 1}", "chain", None, table, block.span)
            self.anonymous[key] = subject
            self.subjects[subject.id] = subject
        return self.anonymous[key]

    def add(self, source, target, role, span):
        if source is not None and target is not None:
            self.dependencies.append(Dependency(source.id, target.id, role, span))

    def binding(self, binding):
        site = binding.reference.site
        source = self.origins.get(id(site.owner))
        if source is None:
            return
        if binding.declaration is not None:
            target = self.origins[id(binding.declaration.occurrence.site)]
        elif binding.status == "unsupported" and site.target_expression is not None:
            spelling = _name(self.fold(site.target_expression))
            target = self.resources.get((site.table, site.kinds[0], spelling))
        else:
            return
        self.add(source, target, site.role, site.span)

    def verdict(self, source, value):
        use = value.chain_use
        if use is None:
            return
        role = value.tokens[0]
        if use.anonymous is not None:
            target = self.anonymous_chain(use.anonymous, source.table)
            self.add(source, target, role, use.anonymous.span)
            return
        binding = self.transfers.get(use)
        if binding is not None:
            if self.origins.get(id(binding.reference.site.owner)) == source:
                return  # The direct binding already owns this reference site.
            if binding.status == "pending-ruleset":
                return
        operand = value.parts[0]
        target = self.resources.get((source.table, "chain", _name(operand)))
        self.add(source, target, role, operand.span)

    def collection(self, source, expression, types=()):
        value = self.fold(expression)
        for member in value.members:
            element = member.value
            if element is None:
                continue
            if element.syntax == "verdict_expr":
                self.verdict(source, element)
            elif len(types) == 1 and types[0] in OBJECT_DATATYPES:
                target = self.resources.get((source.table, types[0], _name(element)))
                self.add(source, target, "map-value", element.span)

    def rule(self, rule, number):
        chain = (self.anonymous_chain(rule.anonymous, rule.table) if rule.anonymous is not None
                 else self.resources.get((rule.table, "chain", rule.chain)))
        subject = Subject(f"rule-{number}", "rule", None, rule.table, rule.span,
                          "<anonymous>" if rule.anonymous is not None else rule.chain)
        self.subjects[subject.id] = subject
        self.origins[id(rule)] = subject
        self.add(chain, subject, "contains-rule", rule.span)
        for action in rule.actions:
            if action.kind == "vmap":
                self.collection(subject, action.value)
            elif action.kind in {"jump", "goto"}:
                self.verdict(subject, action.value)

    def initializers(self, site, subject, symbol_id):
        if subject.kind != "map":
            return
        candidates = self.map_types[symbol_id]
        types = next(iter(candidates)) if len(candidates) == 1 else ()
        for value in site.collection_initializers:
            self.collection(subject, value, types)


def analyze_dependencies(document: Document) -> DependencyAnalysis:
    """Trace scoped references and find source-level dependency cycles."""
    previous = precompile(document)
    analysis = _Dependencies(previous)
    number = 0
    for item, _, _ in _annotations(document):
        if isinstance(item, RuleContext) and item.command in _RULE_ADDITIONS:
            number += 1
            analysis.rule(item, number)

    for declaration in previous.declarations:
        for occurrence in declaration.occurrences:
            site = occurrence.site
            analysis.initializers(site, analysis.origins[id(site)], declaration.symbol_id)
    for binding in previous.bindings:
        analysis.binding(binding)
        site = binding.reference.site
        if site.collection_initializers and id(site) in analysis.origins:
            analysis.initializers(site, analysis.origins[id(site)], binding.declaration.symbol_id)

    dependencies = tuple(analysis.dependencies)
    return DependencyAnalysis(tuple(analysis.subjects.values()), dependencies, tuple(find_cycles(dependencies)))
