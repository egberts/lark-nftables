"""Opt-in modular CST and semantic projections for migrated productions."""
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from lark import Lark, Token, Tree

from .ast import ObjectDecl, SourceSpan, TokenStatement
from .context import _HOOKS
from .datatypes import parse_integer
from .scanner import ScopedLexer

GRAMMAR = Path(__file__).parent / "grammar"

# 10_base delegates stmt to the harness. Mirror doc/parser_bison.y's
# stmt alternatives without the scanner-only close_scope markers.
STMT = """
stmt: verdict_stmt | match_stmt | meter_stmt | payload_stmt | stateful_stmt
    | meta_stmt | log_stmt | reject_stmt | nat_stmt | tproxy_stmt | queue_stmt
    | ct_stmt | masq_stmt | redir_stmt | dup_stmt | fwd_stmt | set_stmt
    | map_stmt | synproxy_stmt | chain_stmt | optstrip_stmt | xt_stmt | objref_stmt
"""


@lru_cache(maxsize=1)
def build_parser():
    modules = sorted(GRAMMAR.glob("[0-9][0-9]_*.lark"))
    grammar = "\n".join(path.read_text(encoding="utf-8") for path in modules)
    return Lark(grammar + "\n" + STMT, parser="lalr", start="input", propagate_positions=True,
                _plugins={"ContextualLexer": ScopedLexer})


class SemanticError(ValueError):
    """A failed Bison action, with the location of the offending syntax."""

    def __init__(self, message, span):
        self.span = span
        super().__init__(f"{span.source_name or '<input>'}:{span.line}:{span.column}: {message}")


@dataclass(frozen=True)
class Variable:
    name: str
    datatype: str
    span: SourceSpan


@dataclass(frozen=True)
class BaseChainHook:
    chain: str
    chain_type: str
    name: str
    devices: tuple[str | Variable, ...] | None
    priority: int | str | Variable
    span: SourceSpan
    type_span: SourceSpan
    hook_span: SourceSpan
    priority_span: SourceSpan


@dataclass(frozen=True)
class FlowtablePriority:
    flowtable: str
    priority: int | str | Variable
    span: SourceSpan


@dataclass(frozen=True)
class Declaration:
    family: str
    table: str
    value: ObjectDecl | BaseChainHook | FlowtablePriority
    command: str


@dataclass(frozen=True)
class ModularResult:
    tree: Tree
    declarations: tuple[Declaration, ...]


_KINDS = {
    "ct_expect": "ct expectation", "connlimit": "ct count", "limit": "limit",
    "secmark": "secmark", "synproxy": "synproxy",
}
_HOOK_NAMES = frozenset().union(*_HOOKS.values())


def _tokens(node):
    return [str(t) for t in node.scan_values(lambda v: isinstance(v, Token))]


def _members(block):
    """Unwind the left-recursive block spine once, skipping its empty seed."""
    rows = []
    while block.children:
        block, *row = block.children
        rows.append(row)
    return reversed(rows)


def _child(row, *names):
    return next((v for v in row if isinstance(v, Tree) and v.data in names), None)


class _Actions:
    def __init__(self, source):
        self.source = source

    def span(self, node, end=None):
        start = node.meta if isinstance(node, Tree) else node
        last = start if end is None else (end.meta if isinstance(end, Tree) else end)
        return SourceSpan(start.line, start.column, last.end_line, last.end_column, self.source)

    def object(self, name, kind, node, span):
        obj = ObjectDecl(kind, name, [], span)
        seen_comment = False
        rows = _members(node) if node.data.endswith("_block") else [[node]]
        for row in rows:
            item = row[0]
            if item.data == "stmt_separator":
                continue
            tokens = _tokens(item)
            if tokens[-1] in {";", "\n", "\r\n"}:
                tokens.pop()
            if item.data == "comment_spec":
                if seen_comment:
                    raise SemanticError("comment already set", self.span(item))
                seen_comment = True
            if item.data != "common_block":
                obj.options.append(tokens)
            obj.items.append(TokenStatement(str(item.data), tokens, self.span(item)))
        return obj

    def number(self, token):
        try:
            value = parse_integer(str(token))
            if value < 1 << 64:
                return value
        except ValueError:
            pass
        raise SemanticError("invalid unsigned integer", self.span(token))

    def priority(self, node):
        expr, *offset = node.children
        if expr.data == "int_num":
            number = self.number(expr.children[-1])
            # Bison int_num is uint32_t. Interpret the resulting bits as
            # the signed hook priority used by the execution graph.
            signed = -number if len(expr.children) == 2 else number
            return (signed + 2**31) % 2**32 - 2**31
        if expr.data == "variable_expr":
            return Variable(_tokens(expr)[-1], "integer", self.span(expr))
        name = str(expr.children[0])
        if offset:
            # snprintf into char[NFT_NAME_MAXLEN] in extended_prio_spec.
            name = f"{name} {offset[0]} {self.number(offset[1])}"[:255]
        return name

    def devices(self, node):
        if not node.children:
            return None
        value = node.children[-1]
        if value.data == "flowtable_expr":
            if len(value.children) == 1:
                value = value.children[0]
            else:
                # Preorder preserves source order even for nested left-recursive
                # lists and ignores the optional trailing comma and newline.
                return tuple(
                    self.device(member.children[0])
                    for member in value.iter_subtrees_topdown()
                    if member.data == "flowtable_expr_member"
                )
        return (self.device(value),)

    def device(self, value):
        if value.data == "variable_expr":
            return Variable(_tokens(value)[-1], "ifname", self.span(value))
        name = str(value.children[0]).strip('"')
        if not name or len(name.encode()) >= 16:
            message = "interface name too long" if name else "empty interface name"
            raise SemanticError(message, self.span(value))
        return name

    def hook(self, chain, node):
        _, chain_type, _, hook, dev, priority = node.children
        if hook not in _HOOK_NAMES:
            raise SemanticError("unknown chain hook", self.span(hook))
        return BaseChainHook(
            chain, str(chain_type.children[0]), str(hook), self.devices(dev),
            self.priority(priority.children[1]), self.span(node), self.span(chain_type),
            self.span(hook), self.span(priority),
        )

    def declaration(self, row):
        spec = _child(row, "obj_spec", "obj_identifier", "chain_spec", "chain_identifier",
                      "flowtable_spec", "flowtable_identifier")
        if spec is None:
            return
        name = _tokens(spec)[-1]
        flowtable = _child(row, "flowtable_block")
        if flowtable is not None:
            for entry in _members(flowtable):
                priority = _child(entry, "prio_spec")
                if priority is not None:
                    yield FlowtablePriority(name, self.priority(priority.children[1]), self.span(priority))
            return
        block = _child(row, "chain_block")
        if block is not None:
            for entry in _members(block):
                hook = _child(entry, "hook_spec")
                if hook is not None:
                    yield self.hook(name, hook)
            return
        for prefix, kind in _KINDS.items():
            config = _child(row, prefix + "_block", prefix + "_config")
            if config is not None:
                end = next((v for v in row if isinstance(v, Token) and v.type == "RBRACE"), config)
                yield self.object(name, kind, config, self.span(row[0], end))
                return

    def collect(self, tree):
        for cmd in tree.iter_subtrees_topdown():
            if cmd.data not in {"add_cmd", "create_cmd", "delete_cmd", "destroy_cmd"}:
                continue
            spec = _child(cmd.children, "table_spec", "obj_spec", "chain_spec", "flowtable_spec")
            if spec is None:
                continue
            if spec.data != "table_spec":
                spec = spec.children[0]
            family, table = spec.children
            scope = (_tokens(family) or ["ip"])[0], _tokens(table)[0]
            block = _child(cmd.children, "table_block")
            rows = _members(block) if block is not None else [cmd.children]
            for row in rows:
                for value in self.declaration(row):
                    yield Declaration(*scope, value, cmd.data.removesuffix("_cmd"))


def parse_modular(text: str, source_name: str | None = None) -> ModularResult:
    """Parse all modules. Project migrated objects and hooks, retaining the full CST."""
    tree = build_parser().parse(text)
    return ModularResult(tree, tuple(_Actions(source_name).collect(tree)))
