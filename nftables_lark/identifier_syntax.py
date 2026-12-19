"""Preserve identifier roles when lowering Lark trees to the AST."""
from __future__ import annotations

from dataclasses import replace

from lark import Token, Tree

from .ast import (
    COLLECTION_KINDS, AnonymousChain, ChainUse, CollectionElement, CollectionUse, ContextFact,
    DatatypeClause, DatatypeTerm, ElementValue, HookClause, Identifier, IdentifierScope,
    RuleAction, RuleContext, RuleOperation, SourceSpan, SourceSyntax, VariableUse,
)


_DIRECTIVES = {"define_cmd": "define", "redefine_cmd": "redefine", "undefine_cmd": "undefine"}
_NESTED_DECLARATIONS = {
    "chain_decl": "chain", "set_decl": "set", "map_decl": "map",
    "flowtable_decl": "flowtable", "object_decl": None,
}
_TABLE_SPECS = {"table_spec", "list_table_ref", "delete_table_ref"}
_CHILD_SPECS = {
    "chain_spec", "set_spec", "map_spec", "flowtable_spec", "obj_spec",
    "list_named_ref", "delete_named_ref",
}
_TARGET_WRAPPERS = {"list_cmd_spec_any", "list_cmd_spec_table", "delete_name_or_handle"}
_SCOPES = {"table_block", "chain_block", "chain_stmt_block", "delete_chain_block"}
_VALUE_OPERATORS = {
    "value_inclusive_or", "value_exclusive_or", "value_and", "value_shift",
    "value_additive", "value_multiplicative", "value_unary",
}
_RULE_OPERATORS = {name.removeprefix("value_") + "_expr" for name in _VALUE_OPERATORS}


def _trees(node):
    return (child for child in node.children if isinstance(child, Tree))


def _child(node, *labels):
    return next((child for child in _trees(node) if child.data in labels), None)


def _values(node):
    return [child for child in node.children if isinstance(child, Token)]


def _span(node, source_name):
    pos = node.meta if isinstance(node, Tree) else node
    return SourceSpan(pos.line, pos.column, pos.end_line, pos.end_column, source_name)


def _tokens(node):
    return tuple(str(token) for token in node.scan_values(lambda value: isinstance(value, Token)))


def _syntax(node, source):
    return SourceSyntax(str(node.data), _tokens(node), _span(node, getattr(node.meta, "source_name", source)))


def _name(node):
    if isinstance(node, Token):
        return str(node)
    return _name(node.children[0])


def _site(node, source, role, kinds, table=None, command=None, *, declaration_form=None,
          datatype_clauses=(), collection_initializers=(), initializer=None, variable_use=None,
          collection_use=None, hooks=(), policies=(), policy=None, policy_expression=None,
          declaration_span=None, options=()):
    return Identifier(
        role, kinds, _name(node), _span(node, source), table, command,
        declaration_form=declaration_form, datatype_clauses=datatype_clauses,
        collection_initializers=collection_initializers, initializer=initializer,
        variable_use=variable_use, collection_use=collection_use,
        hooks=hooks, policies=policies, policy=policy, policy_expression=policy_expression,
        declaration_span=declaration_span, options=options,
    )


def _datatype_terms(node):
    children = tuple(_trees(node))
    if node.data in {"datatype_names", "concat_expr", "typeof_concat"}:
        return tuple(term for child in children for term in _datatype_terms(child))
    if node.data != "symbol_expr" and len(children) == 1 and (
        len(node.children) == 1 or node.data == "primary_expr"
    ):
        return _datatype_terms(children[0])
    tokens = _tokens(node)
    return (DatatypeTerm(str(node.data), tokens),)


def _datatype_clauses(node, source):
    block = _child(node, "set_block")
    if block is None:
        return ()

    clauses = []
    for option in _trees(block):
        spec = _child(option, "set_type_spec", "typeof_expr")
        if spec is None:
            continue
        parts = tuple(_trees(spec))
        clauses.append(DatatypeClause(
            str(option.children[0]), _datatype_terms(parts[0]),
            _datatype_terms(parts[1]) if len(parts) > 1 else None,
            any(token.type == "TYPE_INTERVAL" for token in _values(spec)),
            _span(option, getattr(option.meta, "source_name", source)),
        ))
    return tuple(clauses)


def _variable_use(node):
    if not hasattr(node.meta, "variable_use"):
        node.meta.variable_use = VariableUse(_name(node.children[1]))
    return node.meta.variable_use


def _collection_use(node):
    if not hasattr(node.meta, "collection_use"):
        node.meta.collection_use = CollectionUse(_name(node.children[1]))
    return node.meta.collection_use


def _anonymous_chain(node, source):
    if not hasattr(node.meta, "anonymous_chain"):
        node.meta.anonymous_chain = AnonymousChain(_span(node, source))
    return node.meta.anonymous_chain


def _chain_use(node, source):
    if not hasattr(node.meta, "chain_use"):
        block = _child(node, "anonymous_chain")
        node.meta.chain_use = ChainUse(_anonymous_chain(block, source) if block is not None else None)
    return node.meta.chain_use


def _element_value(node, source, *, operand=False):
    children = tuple(_trees(node))
    keep_symbol = operand and node.data == "symbol_expr"
    if not keep_symbol and len(children) == 1 and (
        len(node.children) == 1 or node.data in {"value_primary", "primary_expr"}
    ):
        return _element_value(children[0], source, operand=operand)

    syntax = str(node.data)
    parts = ()
    operators = ()
    members = ()
    variable_use = None
    collection_use = None
    chain_use = None
    if node.data == "initializer_list":
        parts = tuple(_element_value(child, source, operand=operand) for child in children)
    elif node.data == "object_map_expr":
        parts = (_element_value(children[0], source, operand=True),
                 _element_value(children[1].children[1], source, operand=True))
    elif node.data in {"value_concat", "concat_expr"}:
        syntax = "concatenation"
        parts = tuple(_element_value(child, source, operand=operand) for child in children)
        parts = tuple(component for part in parts
                      for component in (part.parts if part.syntax == "concatenation" else (part,)))
    elif node.data in _VALUE_OPERATORS | _RULE_OPERATORS:
        operators = tuple(map(str, _values(node)))
        syntax = {("-",): "range", ("/",): "prefix"}.get(operators, "operation") if len(children) == 2 else "operation"
        parts = tuple(_element_value(child, source, operand=operand) for child in children)
    elif node.data in {"set_literal", "delete_set_expr"}:
        syntax = "set_literal"
        members = tuple(_literal_elements(node, source))
    elif node.data in {"variable_expr", "delete_variable"}:
        syntax = "variable_expr"
        variable_use = _variable_use(node)
    elif node.data == "verdict_expr" and children:
        chain_use = _chain_use(node, source)
        if chain_use.anonymous is None:
            parts = (_element_value(children[0], source, operand=operand),)
    elif node.data == "at_expr" and len(node.children) == 2:
        collection_use = _collection_use(node)
    tokens = tuple(str(token) for token in node.scan_values(lambda value: isinstance(value, Token)))
    return ElementValue(
        syntax, tokens, _span(node, source), parts, operators, members, variable_use, collection_use, chain_use,
    )


def _literal_elements(literal, source):
    if literal.data == "set_literal":
        literal = _child(literal, "set_elem_list")
        if literal is None:
            return
    for member in _trees(literal):
        if member.data not in {"set_elem", "delete_set_member"}:
            continue
        values = [child for child in _trees(member) if child.data in {"value_expr", "verdict_expr"}]
        options = tuple(_syntax(child, source) for child in _trees(member)
                        if child.data in {"set_elem_attr", "delete_elem_attr", "delete_elem_stmt"})
        yield CollectionElement(
            _element_value(values[0], source),
            _element_value(values[1], source) if len(values) > 1 else None,
            bool(options), options,
        )


def _collection_initializers(node, source):
    block = _child(node, "set_block")
    if block is None:
        literal = _child(node, "set_literal", "delete_set_expr", "variable_expr", "delete_variable")
        return (_element_value(literal, source),) if literal is not None else ()

    return tuple(
        _element_value(literal, getattr(option.meta, "source_name", source))
        for option in _trees(block) if option.data == "set_option"
        for literal in _trees(option) if literal.data in {"set_literal", "variable_expr"}
    )


def _spec(node):
    for child in _trees(node):
        if child.data in _TABLE_SPECS or child.data in _CHILD_SPECS:
            return child
        if child.data in _TARGET_WRAPPERS:
            found = _spec(child)
            if found is not None:
                return found
    return None


def _selector(node):
    handle = _child(node, "handle_spec")
    if handle is not None:
        return handle
    for child in _trees(node):
        if child.data in _TARGET_WRAPPERS:
            handle = _selector(child)
            if handle is not None:
                return handle
    return None


def _kind(node):
    words = _values(node)
    if not words:
        return "chain"  # Shorthand rule with an implicit rule keyword.
    first = str(words[0])
    if first == "ct":
        return f"ct {words[1]}"
    if first == "flow":
        return "meter" if node.data == "flush_cmd" else "flowtable"
    if first in {"rule", "rules"}:
        return "chain"
    return first


def _attachment(node, source):
    block = _child(node, "chain_block", "flowtable_block")
    if block is None:
        return {}
    hooks = []
    policies = []
    policy = None
    policy_expression = None
    for option in _trees(block):
        origin = getattr(option.meta, "source_name", source)
        if option.data == "policy_spec":
            policies.append(_span(option, origin))
            literal = _child(option, "chain_policy")
            variable = _child(option, "variable_expr")
            policy = _name(literal) if literal is not None else None
            policy_expression = _element_value(variable, origin) if variable is not None else None
        elif option.data in {"hook_spec", "flowtable_option"}:
            hook = _child(option, "hook_name")
            if hook is not None:
                chain_type = _child(option, "chain_type")
                priority = _child(option, "priority_spec")
                variable = _child(priority, "variable_expr") if priority is not None else None
                hooks.append(HookClause(
                    _name(chain_type) if chain_type is not None else None,
                    _name(hook), _span(hook, origin),
                    _span(chain_type, origin) if chain_type is not None else None,
                    _child(option, "hook_device") is not None or _child(block, "devices_spec") is not None,
                    _tokens(priority) if priority is not None else (),
                    _element_value(variable, origin) if variable is not None else None,
                ))
    return {
        "hooks": tuple(hooks), "policies": tuple(policies), "policy": policy, "policy_expression": policy_expression,
    }


def _declaration_syntax(node, source):
    options = []
    for child in _trees(node):
        if child.data.endswith("_block"):
            options.extend(_syntax(item, source) for item in _trees(child)
                           if item.data not in _NESTED_DECLARATIONS
                           and item.data not in _DIRECTIVES
                           and item.data not in {"rule", "stmt_separator", "include_cmd"})
        elif child.data.endswith("_config"):
            options.append(_syntax(child, source))
    return {"declaration_span": _span(node, source), "options": tuple(options)}


def _command_sites(node, source, verb):
    spec = _spec(node)
    handle = _selector(node)
    if spec is None and handle is None:
        return (), None

    declaration_form = "bare" if verb is None else "explicit"
    verb = verb or "add"
    table_spec = spec
    if spec is not None and spec.data in _CHILD_SPECS:
        table_spec = spec.children[0]
    family = _child(table_spec if table_spec is not None else node, "family_spec")
    explicit = _child(family, "family_spec_explicit") if family is not None else None
    family_name = _name(explicit) if explicit is not None else "ip"
    table = (family_name, _name(table_spec.children[1])) if table_spec is not None else None
    kind = _kind(node)
    words = _values(node)
    introduces_name = (
        verb in {"add", "create"} and bool(words) and words[0] not in {"element", "rule"}
    )

    sites = []
    if table_spec is not None:
        role = "declare" if introduces_name and kind == "table" else "command-target"
        sites.append(_site(
            table_spec.children[1], source, role, ("table",), table, verb,
            declaration_form=declaration_form if role == "declare" else None,
            **(_declaration_syntax(node, source) if role == "declare" else {}),
        ))
    if spec is not None and spec.data in _CHILD_SPECS:
        kinds = COLLECTION_KINDS if kind == "element" else (kind,)
        role = "declare" if introduces_name else "command-target"
        sites.append(_site(
            spec.children[-1], source, role, kinds, table, verb,
            declaration_form=declaration_form if role == "declare" else None,
            datatype_clauses=_datatype_clauses(node, source) if introduces_name and kind in COLLECTION_KINDS else (),
            collection_initializers=_collection_initializers(node, source)
            if kind in (*COLLECTION_KINDS, "element") else (),
            **(_attachment(node, source) if introduces_name else {}),
            **(_declaration_syntax(node, source) if role == "declare" else {}),
        ))
        if verb == "rename":
            sites.append(_site(node.children[-1], source, "rename-to", kinds, table, verb))
    if handle is not None:
        token = handle.children[-1]
        spelling = str(token)
        base = 16 if spelling.lower().startswith("0x") else 8 if spelling.startswith("0") else 10
        selector_kind = "rule" if words[0] == "rule" else kind
        sites.append(Identifier(
            "handle", (selector_kind,), None, _span(token, source), table, verb,
            handle=int(spelling, base), family=family_name,
        ))
    return tuple(sites), table


def _literal_name(node):
    """Follow a simple expression to a literal without flattening operators."""
    while isinstance(node, Tree):
        if node.data == "variable_expr" or len(node.children) != 1:
            return None
        node = node.children[0]
    if node.type in {"IDENT", "STRING", "NAME"}:
        return node
    return None


def _target(expression, source, role, kind, table, *, chain_use=None):
    name = _literal_name(expression)
    if name is not None:
        spelling = str(name)[1:-1] if name.type == "STRING" else str(name)
        return Identifier(role, (kind,), spelling, _span(name, source), table, chain_use=chain_use)
    return Identifier(
        role, (kind,), None, _span(expression, source), table, chain_use=chain_use,
        target_expression=_element_value(expression, source),
    )


def _references(node, source, table):
    label = node.data
    identifier = _child(node, "identifier")
    if label in {"variable_expr", "delete_variable"}:
        return (_site(node.children[1], source, "variable", ("define",), variable_use=_variable_use(node)),)
    if label == "at_expr" and len(node.children) == 2:
        return (_site(identifier, source, "collection", COLLECTION_KINDS, table,
                      collection_use=_collection_use(node)),)
    if label in {"verdict_expr", "ct_stmt"}:
        if label == "verdict_expr":
            role = str(node.children[0])
            if role not in {"jump", "goto"}:
                return ()
            use = _chain_use(node, source)
            if use.anonymous is not None:
                return ()
            return (_target(node.children[-1], source, role, "chain", table, chain_use=use),)
        else:
            if str(node.children[1]) not in {"helper", "timeout", "expectation", "count"}:
                return ()
            role, kind = "object", f"ct {_name(node.children[1])}"
        return (_target(node.children[-1], source, role, kind, table),)
    if label in {"counter_stmt", "limit_stmt", "quota_stmt", "synproxy_stmt", "tunnel_stmt"}:
        named = _child(node, "named_object_ref", "named_stateful_object_ref")
        if named is not None:
            expression = named.children[-1]
            if isinstance(expression, Tree) and expression.data == "object_map_expr":
                return ()
            return (_target(expression, source, "object", str(_values(node)[0]), table),)
        if identifier is not None and len(node.children) == 2:
            return (_site(identifier, source, "object", (str(_values(node)[0]),), table),)
    if label == "set_stmt" and identifier is not None:
        return (_site(identifier, source, "set-update", ("set",), table),)
    return ()


def _collection_role(node):
    if node.data == "flow_stmt":
        return "flow-offload", ("flowtable",)
    if node.data != "map_stmt" or any(token.type == "MAP_UPDATE" for token in _values(node)):
        return "map-reference", ("map",)
    literal = _child(node, "set_literal")
    if literal is None:
        return "collection-update", COLLECTION_KINDS
    members = _child(literal, "set_elem_list")
    if members is not None and any(
        token.type == "COLON" for member in _trees(members) for token in _values(member)
    ):
        return "map-reference", ("map",)
    return "set-update", ("set",)


def _rule_facts(rule, source):
    for stmt in _trees(rule):
        label = stmt.data
        if label in {"comment_option", "chain_stmt"}:
            continue
        for payload in stmt.find_data("payload_expr"):
            header = _child(payload, "payload_header")
            yield ContextFact("header", _name(header), _span(header, source))
        if label == "payload_stmt":
            payload = _child(stmt, "payload_expr")
            header, field = (_name(child) for child in _trees(payload))
            if (header, field) in {("ip", "protocol"), ("ip6", "nexthdr")}:
                yield ContextFact("rewrite-protocol", field, _span(payload, source))
        if label in {"nat_stmt", "masq_stmt", "redir_stmt", "reject_stmt", "fwd_stmt", "flow_stmt"}:
            token = stmt.children[0]
            yield ContextFact("statement", str(token), _span(token, source))
        if label in {"nat_stmt", "masq_stmt", "redir_stmt"}:
            args = _child(stmt, "nat_args") if label == "nat_stmt" else stmt
            family = next((token for token in _values(args) if token.type in {"IP", "IP6"}), None)
            if family is not None:
                yield ContextFact("header", str(family), _span(family, source))
        if label != "match_stmt":
            continue
        relation = stmt.children[0]
        lhs = relation.children[0]
        operator = _child(relation, "relational_op")
        rhs = _child(relation, "rhs_expr")
        if rhs is None or (operator is not None and _name(operator) not in {"==", "eq"}):
            continue
        while len(lhs.children) == 1 and isinstance(lhs.children[0], Tree):
            lhs = lhs.children[0]
        if lhs.data in {"meta_expr", "payload_expr", "symbol_expr"}:
            selector = " ".join(str(token) for token in lhs.scan_values(lambda item: isinstance(item, Token)))
            if selector in {"meta nfproto", "meta l4proto", "nfproto", "l4proto", "ip protocol", "ip6 nexthdr"}:
                yield ContextFact(
                    "guard", selector, _span(rhs, source),
                    tuple(_element_value(value, source) for value in _trees(rhs)),
                )


def _rule_statements(rule):
    for stmt in _trees(rule):
        if stmt.data == "meter_stmt":
            yield from _rule_statements(stmt)
        elif stmt.data not in {"chain_stmt", "comment_option"}:
            yield stmt


def _rule_operations(statements, source):
    for index, stmt in enumerate(statements):
        if stmt.data == "match_stmt":
            relation = stmt.children[0]
            rhs = _child(relation, "rhs_expr")
            if rhs is None:
                continue
            lhs = _element_value(relation.children[0], source, operand=True)
            operator = _child(relation, "relational_op")
            for value in _trees(rhs):
                if value.data in {"map_rhs", "vmap_rhs"}:
                    kind = str(value.children[0])
                    yield RuleOperation(kind, kind, lhs, _element_value(value.children[1], source),
                                        statement_index=index)
                else:
                    yield RuleOperation("match", _name(operator) if operator is not None else "==",
                                        lhs, _element_value(value, source), statement_index=index)
        elif stmt.data in {"meta_stmt", "payload_stmt", "ct_stmt"}:
            rhs = _child(stmt, "assignment_expr")
            if rhs is None:
                continue
            if stmt.data == "payload_stmt":
                lhs = _element_value(stmt.children[0], source, operand=True)
            else:
                field = _child(stmt, "identifier")
                syntax = "meta_expr" if stmt.data == "meta_stmt" else "ct_expr"
                namespace = "meta" if syntax == "meta_expr" else "ct"
                lhs = ElementValue(syntax, (namespace, _name(field)), _span(field, source))
            key = _element_value(rhs.children[0], source, operand=True)
            target = _child(rhs, "map_rhs")
            map_target = _element_value(target.children[1], source) if target is not None else None
            yield RuleOperation("assignment", "set", lhs, key, map_target, index)


def _outer_expressions(node, source):
    for child in _trees(node):
        if child.data in {"concat_expr", "value_expr", "set_literal", "variable_expr", "object_map_expr"}:
            yield _element_value(child, source, operand=True)
        elif child.data not in {"chain_stmt", "rule"}:
            yield from _outer_expressions(child, source)


def _statement_operands(statements, source):
    for stmt in statements:
        if stmt.data == "match_stmt" and _child(stmt.children[0], "rhs_expr") is not None:
            continue
        if _child(stmt, "assignment_expr") is not None:
            continue
        name = str(stmt.data).removesuffix("_stmt")
        for expression in _outer_expressions(stmt, source):
            yield name, expression


_IMPLIED_VERDICTS = {
    "nat_stmt": "accept", "masq_stmt": "accept", "redir_stmt": "accept",
    "reject_stmt": "drop", "queue_stmt": "queue",
}


def _rule_actions(statements, source):
    for index, stmt in enumerate(statements):
        after = _span(statements[index + 1], source) if index + 1 < len(statements) else None
        if stmt.data == "verdict_stmt":
            value = _element_value(stmt.children[0], source)
            yield RuleAction(value.tokens[0], value.span, value, after)
        elif stmt.data == "match_stmt":
            rhs = _child(stmt.children[0], "rhs_expr")
            if rhs is not None:
                for vmap in (value for value in _trees(rhs) if value.data == "vmap_rhs"):
                    yield RuleAction("vmap", _span(vmap, source), _element_value(vmap.children[1], source), after)
        elif stmt.data in _IMPLIED_VERDICTS:
            yield RuleAction(_IMPLIED_VERDICTS[stmt.data], _span(stmt, source), following_statement=after)


def _lower(node, source, table=None, verb=None, chain=None, owner=None):
    source = getattr(node.meta, "source_name", source)
    label = node.data
    if label == "command":
        head, target = node.children
        yield from _lower(target, source, table, _name(head), chain, owner)
        return
    if label == "command_target":
        target = _child(node, "command_object")
        if target is not None:
            yield from _lower(target, source, table, verb, chain, owner)
        return

    if label == "command_object" or label == "implicit_rule" or _spec(node) is not None or (
        label in {"delete_cmd", "destroy_cmd", "reset_cmd"} and _selector(node) is not None
    ):
        sites, target_table = _command_sites(node, source, verb)
        yield from sites
        verb = verb or "add"
        table = target_table or table
        chain = next((site.name for site in sites if site.kinds == ("chain",) and site.name), chain)
        owner = next((site for site in reversed(sites)
                      if site.role == "declare" or site.collection_initializers), owner)
        command_target = True
    else:
        command_target = False

    if label in _NESTED_DECLARATIONS:
        kind = _NESTED_DECLARATIONS[label] or _kind(node)
        name = _child(node, "identifier")
        if kind == "chain":
            chain = _name(name)
        owner = _site(
            name, source, "declare", (kind,), table, verb,
            declaration_form="nested",
            datatype_clauses=_datatype_clauses(node, source) if kind in COLLECTION_KINDS else (),
            collection_initializers=_collection_initializers(node, source) if kind in COLLECTION_KINDS else (),
            **_attachment(node, source),
            **_declaration_syntax(node, source),
        )
        yield owner
    if label in {"chain_stmt", "anonymous_chain"}:
        chain = _anonymous_chain(node, source)
    if label == "rule" and table is not None:
        facts = tuple(_rule_facts(node, source))
        statements = tuple(_rule_statements(node))
        operations = tuple(_rule_operations(statements, source))
        operands = tuple(_statement_operands(statements, source))
        command = verb or "add"
        if command in {"add", "insert"} and str(next(node.scan_values(lambda value: isinstance(value, Token)))) in {
            "position", "index", "handle",
        }:
            command = f"positioned-{command}"
        owner = RuleContext(
            table, chain if isinstance(chain, str) else None, facts, operations, operands,
            _span(node, source), tuple(_rule_actions(statements, source)), command,
            chain if isinstance(chain, AnonymousChain) else None,
            tuple(str(stmt.data) for stmt in _trees(node) if stmt.data != "comment_option"),
            tuple(_syntax(stmt, source) for stmt in _trees(node)),
        )
        yield owner
    if label == "meter_stmt":
        yield _site(_child(node, "identifier"), source, "declare", ("meter",), table,
                    declaration_span=_span(node, source))
    if label in _DIRECTIVES:
        role = _DIRECTIVES[label]
        initializer = _child(node, "value_expr", "initializer_list")
        directive = _site(
            _child(node, "identifier"), source, role, ("define",),
            initializer=_element_value(initializer, source) if initializer is not None else None,
            declaration_span=_span(node, source),
        )
        if initializer is not None:
            yield from _lower(initializer, source, table, owner=directive)
        yield directive
        return
    if label == "include_cmd":
        yield _site(node.children[1], source, "include", ())
        return

    if label in {"flow_stmt", "map_stmt", "vmap_rhs", "map_rhs"}:
        target = _child(node, "at_expr")
        if target is not None and len(target.children) == 2:
            role, kinds = _collection_role(node)
            yield replace(_site(_child(target, "identifier"), source, role, kinds, table,
                                collection_use=_collection_use(target)), owner=owner)
            for child in _trees(node):
                if child is not target:
                    yield from _lower(child, source, table, verb, chain, owner)
            return

    references = tuple(replace(site, owner=owner) for site in _references(node, source, table))
    if label == "set_stmt" and references:
        for child in _trees(node):
            if child.data == "identifier":
                yield from references
            else:
                yield from _lower(child, source, table, verb, chain, owner)
        return
    yield from references
    items = (
        item for child in _trees(node)
        if not command_target or child.data not in _TABLE_SPECS | _CHILD_SPECS | _TARGET_WRAPPERS
        for item in _lower(child, source, table, verb, chain, owner)
    )
    if label in _SCOPES:
        scope = tuple(items)
        if scope:
            yield IdentifierScope(scope)
    else:
        yield from items


def lower_identifiers(tree, source_name):
    return tuple(_lower(tree, str(source_name) if source_name is not None else None))
