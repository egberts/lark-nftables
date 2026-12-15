"""Two-pass pre-compilation for an nftables AST."""
from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass

from .ast import (
    COLLECTION_KINDS, Chain, DatatypeClause, Document, ElementValue, Flowtable, Identifier,
    IdentifierScope, ObjectDecl, RuleContext, SetDecl, SourceSpan, Table, VariableUse,
)
from .constant_eval import evaluate_constant, format_constant
from .context import attachment_problems, rule_problems
from .datatypes import OBJECT_DATATYPES, resolve_datatype
from .element_types import datatype_mismatches


@dataclass(frozen=True, slots=True)
class Occurrence:
    site: Identifier
    order: int
    entry_index: int
    lexical_scope: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class Declaration:
    symbol_id: int
    occurrences: tuple[Occurrence, ...]

    @property
    def occurrence(self) -> Occurrence:
        return self.occurrences[0]


@dataclass(frozen=True, slots=True)
class Binding:
    reference: Occurrence
    status: str
    candidates: tuple[Declaration, ...] = ()

    @property
    def declaration(self) -> Declaration | None:
        return self.candidates[0] if self.status == "resolved" else None


@dataclass(frozen=True, slots=True)
class Diagnostic:
    code: str
    message: str
    occurrence: Occurrence | None
    previous_declaration: Occurrence | None = None
    span: SourceSpan | None = None
    position: int = 0

    @property
    def order(self) -> int:
        return self.occurrence.order if self.occurrence is not None else self.position

    @property
    def location(self) -> SourceSpan | None:
        if self.span is not None:
            return self.span
        return self.occurrence.site.span if self.occurrence is not None else None


@dataclass(frozen=True, slots=True)
class DatatypeResolution:
    symbol_id: int
    declaration: Occurrence
    clause: DatatypeClause
    key_types: tuple[str | None, ...]
    value_types: tuple[str | None, ...] | None


@dataclass(frozen=True, slots=True)
class ConstantResolution:
    symbol_id: int
    occurrence: Occurrence
    expression: ElementValue
    value: ElementValue

    @property
    def expression_text(self) -> str:
        return format_constant(self.expression)

    @property
    def value_text(self) -> str:
        return format_constant(self.value)


@dataclass(frozen=True, slots=True)
class DeclarationInventory:
    declarations: tuple[Declaration, ...]
    identifiers: tuple[Occurrence, ...]
    diagnostics: tuple[Diagnostic, ...]


@dataclass(frozen=True, slots=True)
class Precompilation:
    declarations: tuple[Declaration, ...]
    bindings: tuple[Binding, ...]
    diagnostics: tuple[Diagnostic, ...]
    datatypes: tuple[DatatypeResolution, ...] = ()
    constants: tuple[ConstantResolution, ...] = ()
    evaluated_elements: tuple[ConstantResolution, ...] = ()


def _bound_constant_values(bindings, constants):
    values = {item.symbol_id: item.value for item in constants}
    return {
        use: values[declaration.symbol_id]
        for binding in bindings
        if (use := binding.reference.site.variable_use) is not None
        and (declaration := binding.declaration) is not None
        and declaration.symbol_id in values
    }


def _walk(items, path, scope=()):
    for index, item in enumerate(items):
        if isinstance(item, IdentifierScope):
            child_path = (*path, index)
            yield from _walk(item.items, child_path, child_path)
        else:
            yield item, scope


def _table_children(table):
    if table.items:
        return table.items
    return (*table.chains, *table.sets, *table.flowtables, *table.objects, *table.options)


def _unannotated(entry):
    # Older or hand-built ASTs still expose structural declarations. Flat
    # token strings have lost the production context needed for binding.
    if not isinstance(entry, Table):
        yield Identifier("missing-syntax", (), None, getattr(entry, "span", None))
        return
    key = (entry.family or "ip", entry.name)
    yield Identifier("declare", ("table",), entry.name, entry.span, key, "add")
    for item in _table_children(entry):
        if not isinstance(item, (Chain, Flowtable, SetDecl, ObjectDecl)):
            yield from _unannotated(item)
            continue
        if isinstance(item, Chain):
            kind = "chain"
        elif isinstance(item, Flowtable):
            kind = "flowtable"
        else:
            kind = item.kind
        yield Identifier("declare", (kind,), item.name, item.span, key, "add")
        if getattr(item, "items", ()) or getattr(item, "rules", ()) or getattr(item, "options", ()):
            yield Identifier("missing-syntax", (), None, item.span, key)


def _annotations(document):
    entries = document.entries or (*document.tables, *document.statements)
    for entry_index, entry in enumerate(entries):
        items = getattr(entry, "identifiers", None)
        if items is None:
            items = _unannotated(entry)
        for site, scope in _walk(items, (entry_index,)):
            yield site, entry_index, scope


def _occurrences(document, rule_contexts=None):
    order = 0
    for site, entry_index, scope in _annotations(document):
        if isinstance(site, RuleContext):
            if rule_contexts is not None:
                rule_contexts.append((order, site))
            continue
        yield Occurrence(site, order, entry_index, scope)
        order += 1


def _key(site):
    kind = site.kinds[0]
    namespace = "collection" if kind in COLLECTION_KINDS else kind
    return site.table, namespace, site.name


def _collect(document):
    groups = defaultdict(list)
    identifiers = []
    diagnostics = []
    for occurrence in _occurrences(document):
        identifiers.append(occurrence)
        site = occurrence.site
        if site.role == "declare":
            # A set and map may collide in one lookup namespace. Group their
            # occurrences separately so binding can still detect that conflict.
            kind = site.kinds[0]
            sites = groups[(_key(site), kind)]
            if sites and site.command == "create" and site.declaration_form != "nested":
                diagnostics.append(Diagnostic(
                    "duplicate-create", f"{kind.capitalize()} {site.name!r} was already declared in this scope",
                    occurrence, previous_declaration=sites[0],
                ))
            sites.append(occurrence)
        elif site.role in {"define", "redefine"}:
            # Lexical directives declare a new binding at each occurrence.
            groups[occurrence.order].append(occurrence)

    declarations = []
    resources = defaultdict(list)
    variables = {}
    for symbol_id, occurrences in enumerate(groups.values()):
        declaration = Declaration(symbol_id, tuple(occurrences))
        declarations.append(declaration)
        first = declaration.occurrence
        if first.site.role == "declare":
            resources[_key(first.site)].append(declaration)
        else:
            variables[first.order] = declaration
    inventory = DeclarationInventory(tuple(declarations), tuple(identifiers), tuple(diagnostics))
    return inventory, resources, variables


_BINDING_MESSAGES = {
    "unresolved": "No declaration found for",
    "ambiguous": "Multiple declarations found for",
    "wrong-kind": "Declaration has an incompatible kind for",
}
_UNSUPPORTED_MESSAGES = {
    "include": "Expand this include to inventory its declarations and references",
    "missing-syntax": "Identifier syntax is unavailable for this AST node",
}


def _resolve_side(terms, origin, occurrence, span, diagnostics, *, map_value=False):
    site = occurrence.site
    family = site.table[0] if site.table else None
    types = []
    for term in terms:
        datatype = resolve_datatype(term, origin, family, map_value=map_value)
        types.append(datatype)
        if datatype is None:
            expression = " ".join(term.tokens)
            code, message = (
                ("unknown-datatype", f"Unrecognized nftables datatype {expression!r}")
                if origin == "type" else
                ("unresolved-typeof", f"Cannot infer a datatype from {expression!r}")
            )
            diagnostics.append(Diagnostic(code, message, occurrence, span=span))
    return tuple(types)


def _resolve_clauses(occurrence, symbol, diagnostics):
    site = occurrence.site
    for clause in site.datatype_clauses:
        key = _resolve_side(clause.key, clause.origin, occurrence, clause.span, diagnostics)
        value = None
        if clause.value is not None:
            value = _resolve_side(
                clause.value, clause.origin, occurrence, clause.span, diagnostics,
                map_value=site.kinds == ("map",),
            )
        yield DatatypeResolution(symbol.symbol_id, occurrence, clause, key, value)


def _map_value_mismatches(value, types, table, resources):
    yield from datatype_mismatches(value, types, key=False)
    if len(types) != 1 or types[0] not in OBJECT_DATATYPES:
        return
    if value.syntax not in {"identifier", "symbol_expr", "string_expr"}:
        return
    expected = types[0]
    name = value.tokens[0][1:-1] if value.syntax == "string_expr" else value.tokens[0]
    if (table, expected, name) in resources:
        return
    other_kinds = sorted(kind for kind in OBJECT_DATATYPES if (table, kind, name) in resources)
    if other_kinds:
        yield value.span, f"expected a {expected} name, but {name!r} is declared as {', '.join(other_kinds)}"


def _evaluate(expression, references, occurrence, diagnostics):
    def report(span, message):
        diagnostics.append(Diagnostic("constant-evaluation", message, occurrence, span=span))

    return evaluate_constant(expression, references, report)


def _check_elements(element_uses, datatypes, resources, references, diagnostics):
    types_by_symbol = defaultdict(list)
    for datatype in datatypes:
        types_by_symbol[datatype.symbol_id].append(datatype)

    for occurrence, symbol in element_uses:
        elements = []
        for expression in occurrence.site.collection_initializers:
            value = _evaluate(expression, references, occurrence, diagnostics)
            if value != expression:
                yield ConstantResolution(symbol.symbol_id, occurrence, expression, value)
            if value.syntax == "set_literal":
                elements.extend(value.members)
            elif value.syntax not in {"variable_expr", "unresolved_constant", "operation", "at_expr"}:
                diagnostics.append(Diagnostic(
                    "invalid-collection-constant", "Expected a set or map literal for this element list",
                    occurrence, span=expression.span,
                ))

        types = types_by_symbol.get(symbol.symbol_id)
        if not types or not elements:
            continue
        # Use the most recent type declaration at the element site. As with
        # name binding, an earlier use can see the first later declaration.
        index = bisect_right(types, occurrence.order, key=lambda item: item.declaration.order)
        datatype = types[max(index - 1, 0)]
        kind = symbol.occurrence.site.kinds[0]
        context = f"{kind} {symbol.occurrence.site.name!r}"
        needs_value = kind == "map" and occurrence.site.command not in {"get", "reset", "delete", "destroy"}

        for element in elements:
            key_label = "key" if kind == "map" else "element"
            for span, mismatch in datatype_mismatches(element.key, datatype.key_types, key=True):
                diagnostics.append(Diagnostic(
                    "element-type-mismatch", f"In {context} {key_label}, {mismatch}", occurrence, span=span,
                ))
            if element.value is None:
                if needs_value:
                    diagnostics.append(Diagnostic(
                        "missing-map-value", f"{context} requires a value for this key",
                        occurrence, span=element.key.span,
                    ))
            elif kind == "set":
                diagnostics.append(Diagnostic(
                    "unexpected-set-value", f"{context} elements cannot have a map value",
                    occurrence, span=element.value.span,
                ))
            elif datatype.value_types is not None:
                for span, mismatch in _map_value_mismatches(
                    element.value, datatype.value_types, occurrence.site.table, resources,
                ):
                    diagnostics.append(Diagnostic(
                        "element-type-mismatch", f"In {context} value, {mismatch}", occurrence, span=span,
                    ))


def _bind(document, resources, variable_declarations):
    bindings = []
    datatypes = []
    element_uses = []
    diagnostics = []
    variables = defaultdict(dict)
    constants = {}
    references: dict[VariableUse, ElementValue] = {}
    renamed = set()
    rule_contexts = []
    chain_hooks = {
        (table, name): tuple(hook for declaration in declarations
                             for occurrence in declaration.occurrences for hook in occurrence.site.hooks)
        for (table, kind, name), declarations in resources.items()
        if kind == "chain"
    }

    for occurrence in _occurrences(document, rule_contexts):
        site = occurrence.site
        role = site.role
        local = variables[occurrence.lexical_scope]
        candidates = ()
        if role == "declare":
            if site.hooks or site.policies or site.kinds == ("flowtable",):
                for code, message, span in attachment_problems(site, bool(chain_hooks.get((site.table, site.name)))):
                    diagnostics.append(Diagnostic(code, message, occurrence, span=span))
            if site.datatype_clauses or site.collection_initializers:
                symbol = next(item for item in resources[_key(site)] if item.occurrence.site.kinds == site.kinds)
                datatypes.extend(_resolve_clauses(occurrence, symbol, diagnostics))
                if site.collection_initializers:
                    element_uses.append((occurrence, symbol))
            continue
        if role in {"define", "redefine"}:
            if role == "define" and site.name in local:
                diagnostics.append(Diagnostic(
                    "duplicate-define", f"Variable {site.name!r} is already defined here", occurrence,
                ))
            else:
                declaration = variable_declarations[occurrence.order]
                local[site.name] = declaration
                if site.initializer is not None:
                    value = _evaluate(site.initializer, references, occurrence, diagnostics)
                    constants[declaration.symbol_id] = ConstantResolution(
                        declaration.symbol_id, occurrence, site.initializer, value,
                    )
            continue
        if role in {"variable", "undefine"}:
            scope = occurrence.lexical_scope
            while True:
                declaration = variables[scope].get(site.name)
                if declaration is not None or not scope or role == "undefine":
                    break
                scope = scope[:-1]
            if declaration is not None:
                candidates = (declaration,)
                if role == "undefine":
                    del local[site.name]
                elif site.variable_use is not None and declaration.symbol_id in constants:
                    references[site.variable_use] = constants[declaration.symbol_id].value
            status = "resolved" if candidates else "unresolved"
        elif role in _UNSUPPORTED_MESSAGES:
            status = "unsupported"
            diagnostics.append(Diagnostic(role, _UNSUPPORTED_MESSAGES[role], occurrence))
        elif role == "handle":
            status = "pending-ruleset"
        elif role == "rename-to":
            renamed.add(_key(site))
            status = "pending-ruleset"
        elif site.name is None:
            status = "unsupported"
            diagnostics.append(Diagnostic(
                "computed-target", "This reference requires expression evaluation", occurrence,
            ))
        else:
            key = _key(site)
            candidates = tuple(resources.get(key, ()))
            if key in renamed:
                status = "pending-ruleset"
            elif len(candidates) > 1:
                status = "ambiguous"
            elif candidates:
                status = (
                    "resolved" if candidates[0].occurrence.site.kinds[0] in site.kinds
                    else "wrong-kind"
                )
            elif role == "command-target":
                status = "pending-ruleset"
            else:
                status = "unresolved"
            if site.command == "rename" and role == "command-target" and site.kinds == ("chain",):
                renamed.add(key)

        if status in _BINDING_MESSAGES:
            diagnostics.append(Diagnostic(
                status, f"{_BINDING_MESSAGES[status]} {site.name!r}", occurrence,
            ))
        bindings.append(Binding(occurrence, status, candidates))
        if status == "resolved" and role in {"jump", "goto"} and chain_hooks.get((site.table, site.name)):
            diagnostics.append(Diagnostic(
                "chain-context", f"{role} target {site.name!r} is a base chain; a regular chain is required",
                occurrence,
            ))
        if status == "resolved" and site.collection_initializers:
            element_uses.append((occurrence, candidates[0]))
    # Check the queued sites once forward type declarations and name bindings
    # are available. This uses the Pass 2 results without another AST walk.
    evaluated = tuple(_check_elements(element_uses, datatypes, resources, references, diagnostics))
    for position, rule in rule_contexts:
        hooks = chain_hooks.get((rule.table, rule.chain), ())
        # Conflicting attachments leave the effective hook unclear.
        hook = hooks[0] if len({(item.chain_type, item.name) for item in hooks}) == 1 else None
        for code, message, span in rule_problems(rule, hook, references):
            diagnostics.append(Diagnostic(code, message, None, span=span, position=position))
    return tuple(bindings), tuple(diagnostics), tuple(datatypes), tuple(constants.values()), evaluated


def collect_declarations(document: Document) -> DeclarationInventory:
    """Return the scoped declarations, identifier sites, and diagnostics from Pass 1."""
    inventory, _, _ = _collect(document)
    return inventory


def precompile(document: Document) -> Precompilation:
    """Collect declarations, then bind names, check collections and validate context."""
    inventory, resources, variables = _collect(document)
    bindings, diagnostics, datatypes, constants, evaluated = _bind(document, resources, variables)
    all_diagnostics = sorted(
        (*inventory.diagnostics, *diagnostics),
        key=lambda item: (item.order, item.occurrence is not None),
    )
    return Precompilation(inventory.declarations, bindings, tuple(all_diagnostics), datatypes, constants, evaluated)
