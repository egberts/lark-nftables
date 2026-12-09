"""Build the deliberately small semantic AST from upstream-named Lark rules."""
from lark import Tree, Token
from .ast import Document, Table, Chain, SetDecl, Rule, ChainOption, SourceSpan


def _span(obj):
    m = obj.meta
    return SourceSpan(m.line, m.column, m.end_line, m.end_column)


def _tokens(obj):
    if isinstance(obj, Token):
        return [str(obj)]
    out = []
    for child in getattr(obj, "children", []):
        out.extend(_tokens(child))
    return out


def _direct(tree, name):
    return [x for x in tree.children if isinstance(x, Tree) and x.data == name]


def _first(tree, name):
    return next(x for x in tree.children if isinstance(x, Tree) and x.data == name)

def _descendants(tree, name):
    found = []
    for child in getattr(tree, "children", []):
        if isinstance(child, Tree):
            if child.data == name:
                found.append(child)
            found.extend(_descendants(child, name))
    return found


def build_ast(parse_tree, source_name=None):
    doc = Document(source_name=source_name)
    for t in _direct(parse_tree, "table_cmd"):
        family = _tokens(_first(t, "family_spec"))[0]
        # table_cmd direct identifier is the table name.
        ids = _direct(t, "identifier")
        table = Table(family, _tokens(ids[0])[0], span=_span(t))
        block = _first(t, "table_block")
        for item in block.children:
            if not isinstance(item, Tree):
                continue
            if item.data == "chain_decl":
                name = _tokens(_first(item, "identifier"))[0]
                chain = Chain(name, span=_span(item))
                cblock = _first(item, "chain_block")
                for ci in cblock.children:
                    if not isinstance(ci, Tree):
                        continue
                    if ci.data == "chain_config":
                        child = next(x for x in ci.children if isinstance(x, Tree))
                        kind = "type" if child.data == "type_spec" else "policy"
                        chain.options.append(ChainOption(kind, _tokens(child), _span(child)))
                    elif ci.data == "rule_stmt":
                        rt = _first(ci, "rule")
                        chain.rules.append(Rule(_tokens(rt), _span(rt)))
                table.chains.append(chain)
            elif item.data in ("set_decl", "map_decl"):
                name = _tokens(_first(item, "identifier"))[0]
                opts = []
                for opt in _descendants(_first(item, "set_block"), "set_option"):
                    opts.append(_tokens(opt))
                table.sets.append(SetDecl(item.data.removesuffix("_decl"), name, opts, _span(item)))
        doc.tables.append(table)
    return doc
