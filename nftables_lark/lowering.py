"""Lower the annotated AST and scoped bindings into the Pass 8 IR."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from ipaddress import ip_address, ip_network

from .ast import DatatypeTerm, Document, RuleContext, TokenStatement
from .constant_eval import evaluate_constant, format_constant
from .datatypes import OBJECT_DATATYPES, parse_integer, resolve_datatype
from .ir import (
    IRDatatype, IRDeclaration, IRDiagnostic, IRElement, IREntry, IRExpression, IRHook, IRItem,
    IROperation, IROption, IRProgram, IRReference, IRRule, IRStatement, IRSymbol, IRVerdict,
)
from .precompile import _annotations, _bound_constant_values, precompile


_OPERATOR = {
    "eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">=",
    "and": "&", "or": "|", "xor": "^", "lshift": "<<", "rshift": ">>", "not": "!",
}
_LITERALS = {
    "integer_expr": "integer", "string_expr": "string", "ipv4_expr": "ipv4_addr",
    "ipv4_cidr_expr": "ipv4_addr", "ipv6_expr": "ipv6_addr", "mac_expr": "ether_addr",
}
_EXPRESSION_KINDS = {
    "variable_expr": "constant-reference", "at_expr": "lookup", "identifier": "name",
    "symbol_expr": "name", "protocol_value": "name", "set_literal": "collection",
    "verdict_expr": "verdict", "wildcard_expr": "wildcard", "unresolved_constant": "unresolved",
    "concatenation": "concatenation", "operation": "operation", "range": "range", "prefix": "prefix",
    "initializer_list": "list", "object_map_expr": "map-lookup",
}
_EFFECTS = {
    "counter", "limit", "quota", "last", "connlimit", "log", "reject", "nat", "masq", "redir",
    "queue", "dup", "fwd", "tproxy", "synproxy", "tunnel", "notrack", "flow",
    "set", "map", "meter", "optstrip",
}
_COMMANDS = {
    "add", "create", "replace", "insert", "delete", "destroy", "flush", "rename", "list",
    "reset", "get", "include", "define", "redefine", "undefine", "import", "export", "monitor", "describe",
}


def _symbol_id(number):
    return f"symbol-{number}"


def _option(syntax):
    return IROption(syntax.tokens[0], syntax.tokens, syntax.span)


def _inside(inner, outer):
    return inner is not None and outer.source_name == inner.source_name and (
        (outer.line, outer.column) <= (inner.line, inner.column)
        and (inner.end_line, inner.end_column) <= (outer.end_line, outer.end_column)
    )


def _priority(tokens):
    try:
        return parse_integer("".join(tokens))
    except ValueError:
        return " ".join(tokens) or None


def _name(value):
    if value.syntax == "string_expr":
        return value.tokens[0][1:-1]
    if value.syntax in {"identifier", "symbol_expr"}:
        return value.tokens[0]
    return None


def _literal_value(syntax, spelling):
    if syntax == "string_expr":
        return spelling[1:-1]
    if syntax in {"ipv4_expr", "ipv4_cidr_expr", "ipv6_expr"}:
        try:
            return str(ip_network(spelling, strict=False) if "/" in spelling else ip_address(spelling))
        except ValueError:
            return spelling
    return spelling


class _Lowering:
    def __init__(self, previous):
        self.previous = previous
        self.constants = _bound_constant_values(previous.bindings, previous.constants)
        self.sites = {}
        self.resources = {}
        self.inline = {}
        self.by_owner = defaultdict(list)
        self.by_entry = defaultdict(list)
        self.elements = defaultdict(list)
        self.datatypes = defaultdict(list)
        self.map_values = defaultdict(set)
        self.uses = {}
        self.resolved_computed = set()
        for declaration in previous.declarations:
            symbol = _symbol_id(declaration.symbol_id)
            for occurrence in declaration.occurrences:
                self.sites[id(occurrence.site)] = symbol
            site = declaration.occurrence.site
            if site.role == "declare":
                self.resources[site.table, site.kinds[0], site.name] = symbol
        for resolution in previous.datatypes:
            clause = resolution.clause
            if resolution.value_types is not None:
                self.map_values[_symbol_id(resolution.symbol_id)].add(resolution.value_types)
            self.datatypes[id(resolution.declaration.site)].append(IRDatatype(
                clause.origin, resolution.key_types, resolution.value_types, clause.value_interval, clause.span,
            ))
        for binding in previous.bindings:
            occurrence = binding.reference
            site = occurrence.site
            candidates = tuple(_symbol_id(item.symbol_id) for item in binding.candidates)
            target = self.sites[id(binding.declaration.occurrence.site)] if binding.declaration is not None else None
            name, status = site.name, binding.status
            if status == "unsupported" and site.target_expression is not None:
                name = _name(self.evaluate(site.target_expression))
                target = self.resources.get((site.table, site.kinds[0], name))
                if target is not None:
                    status = "resolved"
                    self.resolved_computed.add(id(site))
            reference = IRReference(site.role, name, status, target, site.span, candidates, site.handle, site.table)
            if site.owner is None:
                self.by_entry[occurrence.entry_index].append(reference)
            else:
                self.by_owner[id(site.owner)].append(reference)
            for use in (site.variable_use, site.collection_use, site.chain_use):
                if use is not None:
                    self.uses[use] = reference
            if site.collection_initializers:
                self.elements[occurrence.entry_index].extend((item, site.table, target)
                                                             for item in site.collection_initializers)

    def evaluate(self, expression):
        return evaluate_constant(expression, self.constants, lambda span, message: None)

    def inline_id(self, block, table):
        key = (block, table)
        if key not in self.inline:
            self.inline[key] = f"inline-{len(self.inline) + 1}"
        return self.inline[key]

    def expression(self, expression, table, *, fold=False, object_kind=None):
        syntax = expression.syntax
        datatype = ("verdict" if syntax == "verdict_expr" else _LITERALS.get(syntax)) or resolve_datatype(
            DatatypeTerm(syntax, expression.tokens), "typeof", table[0] if table else None, map_value=False,
        )
        kind = _EXPRESSION_KINDS.get(syntax, "literal" if syntax in _LITERALS else
                                     "selector" if datatype is not None else "opaque")
        if datatype is not None and syntax in {"symbol_expr", "at_expr"}:
            kind = "selector"
        text = format_constant(expression)
        value = None
        if syntax == "integer_expr":
            try:
                value = parse_integer(expression.tokens[0])
            except ValueError:
                kind = "opaque"
        elif syntax in _LITERALS:
            value = _literal_value(syntax, expression.tokens[0])
        elif kind in {"selector", "name", "verdict", "wildcard", "opaque"}:
            value = expression.tokens[0] if kind == "verdict" else text
        reference = self.uses.get(expression.variable_use or expression.collection_use or expression.chain_use)
        if expression.chain_use is not None and (block := expression.chain_use.anonymous) is not None:
            reference = IRReference(
                expression.tokens[0], None, "resolved", self.inline_id(block, table), block.span, table=table,
            )
        elif (expression.chain_use is not None and reference is not None and reference.table is None
              and table is not None and expression.parts):
            # A verdict literal from a global definition gets its table at the use.
            name = _name(self.evaluate(expression.parts[0]))
            if (target := self.resources.get((table, "chain", name))) is not None:
                reference = replace(reference, name=name, status="resolved", target=target, table=table)
        elif object_kind is not None and (name := _name(expression)) is not None:
            target = self.resources.get((table, object_kind, name))
            reference = IRReference("map-value", name, "resolved" if target else "unresolved",
                                    target, expression.span, table=table)
            kind, datatype = "object-reference", object_kind

        folded = self.evaluate(expression) if fold else expression
        return IRExpression(
            kind, text, expression.span, datatype, value,
            tuple(self.expression(part, table) for part in expression.parts),
            tuple(_OPERATOR.get(operator, operator) for operator in expression.operators),
            tuple(IRElement(self.expression(member.key, table),
                            self.expression(member.value, table, object_kind=object_kind)
                            if member.value is not None else None,
                            tuple(map(_option, member.options))) for member in expression.members),
            reference, self.expression(folded, table, object_kind=object_kind) if folded != expression else None,
        )

    def elements_expression(self, value, table, symbol):
        types = self.map_values[symbol]
        signature = next(iter(types)) if len(types) == 1 else ()
        object_kind = signature[0] if len(signature) == 1 and signature[0] in OBJECT_DATATYPES else None
        return self.expression(value, table, fold=True, object_kind=object_kind)

    def statement(self, syntax, rule):
        table = rule.table
        operations = []
        for operation in rule.operations:
            if not _inside(operation.left.span, syntax.span) or syntax.kind == "meter_stmt":
                continue
            operator = _OPERATOR.get(operation.operator, operation.operator)
            left = self.expression(operation.left, table, fold=True)
            right = self.expression(operation.right, table, fold=True)
            if operations and operation.kind == "match" and operations[-1].left == left:
                previous = operations[-1]
                operations[-1] = replace(previous, right=(*previous.right, right))
            else:
                lookup = self.expression(operation.map_target, table, fold=True) if operation.map_target else None
                operations.append(IROperation(operator, left, (right,), lookup))
        verdicts = tuple(IRVerdict(
            action.kind, action.span, self.expression(action.value, table, fold=True) if action.value else None,
        ) for action in rule.actions if _inside(action.span, syntax.span) and syntax.kind != "meter_stmt")
        arguments = tuple(self.expression(value, table, fold=True) for _, value in rule.statement_operands
                          if _inside(value.span, syntax.span) and syntax.kind != "meter_stmt")
        references = tuple(reference for reference in self.by_owner[id(rule)] if _inside(reference.span, syntax.span))
        opcode = "ct count" if syntax.kind == "connlimit_stmt" else syntax.tokens[0]
        if syntax.kind == "match_stmt":
            kind = "match" if operations else "opaque"
            if any(verdict.kind == "vmap" for verdict in verdicts):
                kind, opcode = "verdict", "vmap"
        elif operations:
            kind, opcode = "assignment", "set"
        elif syntax.kind == "verdict_stmt":
            kind = "verdict"
        elif syntax.kind == "comment_option":
            kind = "comment"
        elif syntax.kind.removesuffix("_stmt") in _EFFECTS:
            kind = "effect"
        else:
            kind = "opaque"
        return IRStatement(kind, opcode, syntax.span, syntax.tokens, tuple(operations), arguments, verdicts, references)

    def rule(self, rule, number):
        chain_id = (self.inline_id(rule.anonymous, rule.table) if rule.anonymous is not None
                    else self.resources.get((rule.table, "chain", rule.chain)))
        return IRRule(f"rule-{number}", rule.command, rule.table, rule.chain, chain_id, rule.span,
                      tuple(self.statement(syntax, rule) for syntax in rule.source_statements))

    def hooks(self, site):
        for hook in site.hooks:
            priority = _priority(hook.priority)
            if hook.priority_expression is not None:
                folded = self.evaluate(hook.priority_expression)
                priority = _name(folded) or _priority(folded.tokens)
            yield IRHook(hook.name, hook.chain_type, priority, hook.has_device, hook.span)

    def declaration(self, occurrence):
        site = occurrence.site
        policy = site.policy or ("accept" if site.kinds == ("chain",) and site.hooks else None)
        if site.policy_expression is not None:
            policy = _name(self.evaluate(site.policy_expression))
            if policy not in {"accept", "drop"}:
                policy = "".join(site.policy_expression.tokens)
        return IRDeclaration(
            occurrence.entry_index, site.command or site.role, site.declaration_span or site.span,
            site.span, tuple(self.hooks(site)),
            policy, tuple(map(_option, site.options)), tuple(self.datatypes[id(site)]),
            self.expression(site.initializer, site.table, fold=True) if site.initializer is not None else None,
            tuple(self.elements_expression(value, site.table, self.sites[id(site)])
                  for value in site.collection_initializers),
            tuple(self.by_owner[id(site)]),
        )

    def symbols(self):
        result = []
        for declaration in self.previous.declarations:
            site = declaration.occurrence.site
            result.append(IRSymbol(
                _symbol_id(declaration.symbol_id), site.kinds[0], site.name, site.table,
                tuple(self.declaration(occurrence) for occurrence in declaration.occurrences),
            ))
        result.extend(IRSymbol(identifier, "chain", None, table, (), block.span)
                      for (block, table), identifier in self.inline.items())
        return tuple(result)


def lower_to_ir(document: Document) -> IRProgram:
    """Normalize source commands and rule statements without replaying a ruleset."""
    previous = precompile(document)
    lowering = _Lowering(previous)
    items = defaultdict(list)
    rules = []
    for site, index, _ in _annotations(document):
        if isinstance(site, RuleContext):
            rule = lowering.rule(site, len(rules) + 1)
            rules.append(rule)
            items[index].append(IRItem("rule", rule.id, rule.span))
        elif (symbol := lowering.sites.get(id(site))) is not None:
            items[index].append(IRItem("declaration", symbol, site.declaration_span or site.span))
    entries = []
    for index, entry in enumerate(document.entries or (*document.tables, *document.statements)):
        tokens = tuple(entry.tokens) if isinstance(entry, TokenStatement) else ()
        command = tokens[0] if tokens and tokens[0] in _COMMANDS else "add"
        entries.append(IREntry(
            index, command, entry.span, tokens, tuple(items[index]), tuple(lowering.by_entry[index]),
            tuple(lowering.elements_expression(value, table, symbol)
                  for value, table, symbol in lowering.elements[index]),
        ))
    diagnostics = []
    for item in previous.diagnostics:
        occurrence = item.occurrence
        if item.code == "computed-target" and occurrence is not None and id(occurrence.site) in lowering.resolved_computed:
            continue
        diagnostics.append(IRDiagnostic(
            item.code, item.message, item.location, occurrence.order if occurrence is not None else None,
            item.previous_declaration.site.span if item.previous_declaration is not None else None,
        ))
    return IRProgram(lowering.symbols(), tuple(rules), tuple(entries), tuple(diagnostics))
