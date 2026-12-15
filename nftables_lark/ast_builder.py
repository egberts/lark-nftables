"""Build the shallow, source-located AST from upstream-named Lark rules."""
from __future__ import annotations

from lark import Token, Tree

from .ast import (
    Chain,
    ChainOption,
    Document,
    Flowtable,
    ObjectDecl,
    Rule,
    SetDecl,
    SourceSpan,
    Table,
    TokenStatement,
)
from .identifier_syntax import lower_identifiers


_COMMON_BLOCK_COMMANDS = ("define_cmd", "redefine_cmd", "undefine_cmd", "include_cmd")

def _span(obj):
    m = obj.meta
    return SourceSpan(m.line, m.column, m.end_line, m.end_column, getattr(m, "source_name", None))


def _tokens(obj):
    if isinstance(obj, Token):
        return [str(obj)]
    out = []
    for child in getattr(obj, "children", []):
        out.extend(_tokens(child))
    return out


def _first(tree, name):
    return next(x for x in tree.children if isinstance(x, Tree) and x.data == name)


def _maybe_first(tree, name):
    return next((x for x in tree.children if isinstance(x, Tree) and x.data == name), None)


def _name(tree):
    return _tokens(_first(tree, "identifier"))[0]


def _name_from(tree, container):
    """Return the identifier named inside a helper rule (e.g. table_spec)."""
    return _name(_first(tree, container))


def _family_from(tree):
    container = _maybe_first(tree, "table_spec")
    if container is None:
        container = tree
    family = _maybe_first(container, "family_spec")
    tokens = _tokens(family) if family is not None else []
    # nft's default family when the optional family_spec is omitted.
    return tokens[0] if tokens else "ip"


def _build_chain(node):
    chain = Chain(_name(node), span=_span(node))
    block = _first(node, "chain_block")
    for child in block.children:
        if not isinstance(child, Tree):
            continue
        if child.data == "rule":
            rule = Rule(_tokens(child), _span(child))
            chain.rules.append(rule)
            chain.items.append(rule)
        elif child.data == "hook_spec":
            option = ChainOption("type", _tokens(child), _span(child))
            chain.options.append(option)
            chain.items.append(option)
        elif child.data == "policy_spec":
            option = ChainOption("policy", _tokens(child), _span(child))
            chain.options.append(option)
            chain.items.append(option)
        elif child.data == "chain_flags_spec":
            option = ChainOption("flags", _tokens(child), _span(child))
            chain.options.append(option)
            chain.items.append(option)
        elif child.data == "devices_spec":
            option = ChainOption("devices", _tokens(child), _span(child))
            chain.options.append(option)
            chain.items.append(option)
        elif child.data == "comment_option":
            option = ChainOption("comment", _tokens(child), _span(child))
            chain.options.append(option)
            chain.items.append(option)
        elif child.data in _COMMON_BLOCK_COMMANDS:
            chain.items.append(TokenStatement(child.data, _tokens(child), _span(child)))
    return chain


def _options_and_items(node, block_name, option_name):
    options = []
    items = []
    block = _first(node, block_name)
    for child in block.children:
        if not isinstance(child, Tree):
            continue
        if child.data == option_name:
            tokens = _tokens(child)
            options.append(tokens)
            items.append(TokenStatement(option_name, tokens, _span(child)))
        elif child.data in _COMMON_BLOCK_COMMANDS:
            items.append(TokenStatement(child.data, _tokens(child), _span(child)))
    return options, items


def _build_set(node):
    options, items = _options_and_items(node, "set_block", "set_option")
    return SetDecl(
        node.data.removesuffix("_decl"),
        _name(node),
        options,
        _span(node),
        items,
    )


def _build_flowtable(node):
    options, items = _options_and_items(node, "flowtable_block", "flowtable_option")
    return Flowtable(_name(node), options, _span(node), items)


_OBJECT_BLOCKS = (
    ("object_block", "object_option"),
    ("ct_helper_block", "ct_helper_option"),
    ("ct_timeout_block", "ct_timeout_option"),
    ("ct_expect_block", "ct_expect_option"),
    ("connlimit_block", "connlimit_option"),
    ("secmark_block", "secmark_option"),
    ("synproxy_block", "synproxy_option"),
    ("tunnel_block", "tunnel_config"),
)


def _build_object(node):
    kind = " ".join(
        str(child)
        for child in node.children
        if isinstance(child, Token) and str(child) not in "{}"
    )
    options: list[list[str]] = []
    items: list[TokenStatement] = []
    for block_name, option_name in _OBJECT_BLOCKS:
        if _maybe_first(node, block_name) is not None:
            options, items = _options_and_items(node, block_name, option_name)
            break
    else:
        # Bare object forms such as ``secmark sm "label"``.
        for child in node.children:
            if isinstance(child, Tree) and child.data.endswith("_config"):
                tokens = _tokens(child)
                options.append(tokens)
                items.append(TokenStatement(child.data, tokens, _span(child)))
    return ObjectDecl(kind, _name(node), options, _span(node), items)


_TABLE_OPTIONS = ("table_option", "comment_option")


def _build_table(node):
    family = _family_from(node)
    table = Table(family, _name_from(node, "table_spec"), span=_span(node))
    block = _maybe_first(node, "table_block")
    for child in (block.children if block is not None else []):
        if not isinstance(child, Tree):
            continue
        if child.data == "chain_decl":
            item = _build_chain(child)
            table.chains.append(item)
        elif child.data in ("set_decl", "map_decl"):
            item = _build_set(child)
            table.sets.append(item)
        elif child.data == "flowtable_decl":
            item = _build_flowtable(child)
            table.flowtables.append(item)
        elif child.data == "object_decl":
            item = _build_object(child)
            table.objects.append(item)
        elif child.data in _TABLE_OPTIONS + _COMMON_BLOCK_COMMANDS:
            item = TokenStatement(child.data, _tokens(child), _span(child))
            if child.data in _TABLE_OPTIONS:
                table.options.append(item)
        else:
            continue
        table.items.append(item)
    return table


def _store_statement(doc, tree, kind=None):
    statement = TokenStatement(
        kind or tree.data, _tokens(tree), _span(tree),
        lower_identifiers(tree, doc.source_name),
    )
    doc.statements.append(statement)
    doc.entries.append(statement)


_TOP_LEVEL_IMPLICIT_COMMANDS = (
    "chain_cmd",
    "set_cmd",
    "map_cmd",
    "flowtable_cmd",
    "element_cmd",
    "rule_cmd",
    "object_cmd",
    "ct_object_cmd",
    "secmark_object_cmd",
    "synproxy_object_cmd",
    "tunnel_cmd",
    "implicit_rule",
)


def build_ast(parse_tree, source_name=None):
    doc = Document(source_name=source_name)
    for child in parse_tree.children:
        if not isinstance(child, Tree):
            continue
        if child.data == "table_cmd":
            table = _build_table(child)
            table.identifiers = lower_identifiers(child, source_name)
            doc.tables.append(table)
            doc.entries.append(table)
        elif child.data in _TOP_LEVEL_IMPLICIT_COMMANDS:
            # The ``?implicit_cmd`` rule is inlined by Lark, so these arrive
            # directly under ``input``.  Keep the full token sequence: the
            # family and table are part of the top-level statement.
            _store_statement(doc, child, kind=child.data)
        elif child.data == "command" or child.data in _COMMON_BLOCK_COMMANDS:
            _store_statement(doc, child)
    return doc
