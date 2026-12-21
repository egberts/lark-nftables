"""Opt-in modular CST and semantic projections for migrated productions."""
from __future__ import annotations

from collections import ChainMap
from dataclasses import dataclass
from difflib import get_close_matches
from functools import lru_cache
from pathlib import Path

from lark import Lark, Token, Tree

from .ast import DatatypeTerm, ObjectDecl, Rule, SourceSpan, TokenStatement
from .context import _HOOKS
from .datatypes import parse_integer, resolve_datatype
from .element_types import datatype_width
from .scanner import ScopedLexer

GRAMMAR = Path(__file__).parent / "grammar"
_COMMENT_MAX_BYTES = 128  # NFTNL_UDATA_COMMENT_MAXLEN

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
class VariableDefinition:
    name: str
    tokens: tuple[str, ...]
    span: SourceSpan


@dataclass(frozen=True)
class Variable:
    name: str
    datatype: str | None
    span: SourceSpan
    definition: VariableDefinition


@dataclass(frozen=True)
class DatatypeAtom:
    spelling: str
    datatype: str
    bits: int | None
    byteorder: str | None
    span: SourceSpan


@dataclass(frozen=True)
class CollectionType:
    name: str
    kind: str
    key: tuple[DatatypeAtom, ...]
    value: tuple[DatatypeAtom, ...] | None
    span: SourceSpan


@dataclass(frozen=True)
class ChainPolicy:
    chain: str
    value: int | Variable
    span: SourceSpan
    bits: int = 32
    byteorder: str = "host"


@dataclass(frozen=True)
class DeviceList:
    name: str
    kind: str
    devices: tuple[str | Variable, ...] | Variable
    span: SourceSpan


@dataclass(frozen=True)
class Operand:
    kind: str
    value: int | str | Variable
    span: SourceSpan


@dataclass(frozen=True)
class CoreExpression:
    """A core value before contextual datatype or set resolution."""

    kind: str
    value: str | bool | Variable
    span: SourceSpan
    datatype: str | None = None
    bits: int | None = None
    byteorder: str | None = None


@dataclass(frozen=True)
class Verdict:
    name: str
    code: int
    target: CoreExpression | None
    span: SourceSpan


# NF_ACCEPT, NF_DROP and the internal nftables control-flow verdicts.
_VERDICTS = {"accept": 1, "drop": 0, "continue": -1, "jump": -3, "goto": -4, "return": -5}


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
    value: ObjectDecl | BaseChainHook | FlowtablePriority | ChainPolicy | DeviceList | CollectionType
    command: str


@dataclass(frozen=True)
class RuleStatement:
    kind: str
    tokens: tuple[str, ...]
    span: SourceSpan
    rules: tuple[ModularRule, ...] = ()
    inner: RuleStatement | None = None
    operands: tuple[Operand, ...] = ()
    expressions: tuple[CoreExpression | Verdict, ...] = ()


@dataclass(slots=True)
class ModularRule(Rule):
    """An emitter-compatible rule. Anonymous chains have no chain name."""

    family: str
    table: str
    chain: str | None
    command: str
    statements: tuple[RuleStatement, ...]
    comment: str | None
    comment_span: SourceSpan | None

    @property
    def num_stmts(self) -> int:
        return len(self.statements)


@dataclass(frozen=True)
class ModularResult:
    tree: Tree
    declarations: tuple[Declaration, ...]
    rules: tuple[ModularRule, ...] = ()
    variables: tuple[Variable, ...] = ()
    expressions: tuple[CoreExpression | Verdict, ...] = ()


_KINDS = {
    "ct_expect": "ct expectation", "connlimit": "ct count", "limit": "limit",
    "secmark": "secmark", "synproxy": "synproxy",
}
_HOOK_NAMES = frozenset().union(*_HOOKS.values())

# Preserve native representation when known. Do not assign a machine
# byte order to a string or an opaque type.
_BYTEORDER = {
    **dict.fromkeys(("ipv4_addr", "ipv6_addr", "ether_addr", "ether_type", "inet_service",
                     "arp_op", "dscp", "ecn"), "big"),
    **dict.fromkeys(("mark", "tc_handle", "time", "uid", "gid", "iface_index",
                     "realm", "ct_state", "ct_status"), "host"),
}
_VARIABLE_TYPES = {
    "policy_expr": "policy", "extended_prio_spec": "integer",
    "flowtable_expr_member": "ifname", "flowtable_expr": "ifname",
    "dev_spec": "ifname", "queue_expr": "integer", "queue_stmt_expr_simple": "integer",
}


def _tokens(node):
    return [str(t) for t in node.scan_values(lambda v: isinstance(v, Token))]


def _text(node):
    """Bison identifier/string values. Only QUOTED_STRING loses delimiters."""
    token, = node.children
    return str(token)[1:-1] if token.type == "QUOTED_STRING" else str(token)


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
        self.variables: dict[int, Variable] = {}

    def span(self, node, end=None):
        start = node.meta if isinstance(node, Tree) else node
        last = start if end is None else (end.meta if isinstance(end, Tree) else end)
        return SourceSpan(start.line, start.column, last.end_line, last.end_column, self.source)

    def bind(self, tree):
        """Visit in source order. Bind a definition only after its initializer."""
        scopes = ChainMap()
        stack = [(tree, None, False)]
        while stack:
            node, parent, leaving = stack.pop()
            kind = node.data
            # Each left-recursive block spine represents a single scope.
            opens = kind in {"table_block", "chain_block", "subchain_block"} and kind != parent
            if leaving:
                if opens:
                    scopes = scopes.parents
                elif kind == "common_block":
                    self.directive(node, scopes)
                continue
            if opens:
                scopes = scopes.new_child()
            if opens or kind == "common_block":
                stack.append((node, parent, True))
            if kind == "variable_expr":
                self.reference(node, parent, scopes)
            elif kind == "comment_spec":
                value = node.children[1]
                if len(_text(value).encode("utf-8")) > _COMMENT_MAX_BYTES:
                    raise SemanticError(
                        f"comment too long, {_COMMENT_MAX_BYTES} bytes maximum allowed", self.span(value)
                    )
            stack.extend((child, kind, False) for child in reversed(node.children)
                         if isinstance(child, Tree))

    def directive(self, node, scopes):
        verb, ident = node.children[:2]
        if verb.type == "INCLUDE":
            return  # Include expansion belongs to the command layer.
        name = _text(ident)
        local = scopes.maps[0]
        if verb.type == "UNDEFINE":
            if name not in local:
                raise SemanticError(f"undefined symbol '{name}'", self.span(ident))
            del local[name]
            return
        if verb.type == "DEFINE" and name in local:
            raise SemanticError(f"redefinition of symbol '{name}'", self.span(ident))
        initializer = _child(node.children, "initializer_expr")
        local[name] = VariableDefinition(name, tuple(_tokens(initializer)), self.span(ident))

    def reference(self, node, parent, scopes):
        ident = node.children[1]
        name = _text(ident)
        if name not in scopes:
            message = f"unknown identifier '{name}'"
            matches = get_close_matches(name, scopes, n=1)
            if matches:
                message += f"; did you mean identifier '{matches[0]}'?"
            raise SemanticError(message, self.span(ident))
        datatype = _VARIABLE_TYPES.get(parent)
        self.variables[id(node)] = Variable(name, datatype, self.span(node), scopes[name])

    def core_value(self, node):
        span = self.span(node)
        first = node.children[0]
        if node.data == "variable_expr":
            return CoreExpression("variable", self.variables[id(node)], span)
        if node.data == "chain_expr":
            if first.data == "variable_expr":
                return self.core_value(first)
            name = _text(first)
            return CoreExpression("constant", name, span, "string", len(name.encode()) * 8, "host")
        if node.data == "verdict_expr":
            name = str(first)
            target = self.core_value(node.children[1]) if len(node.children) > 1 else None
            return Verdict(name, _VERDICTS[name], target, span)
        if node.data == "boolean_expr":
            return CoreExpression("constant", first.children[0].type == "EXISTS", span,
                                  "boolean", 8, "host")
        if node.data == "set_ref_symbol_expr":
            return CoreExpression("set", _text(node.children[1]), span)
        if node.data == "integer_expr":
            # Bison defers typing until evaluation, using decimal spelling.
            return CoreExpression("symbol", str(self.number(first)), span)
        if node.data == "keyword_expr":
            return CoreExpression("symbol", str(first), span)
        if node.data == "symbol_expr" and first.data == "string":
            return CoreExpression("symbol", _text(first), span)
        return None

    def project(self, tree):
        """Forward wrappers once and associate values with the nearest stmt."""
        self.by_statement = {}
        stack = [(tree, None)]
        while stack:
            node, owner = stack.pop()
            if node.data == "stmt":
                owner = self.by_statement[id(node)] = []
            if node.data in {"symbol_expr", "set_ref_symbol_expr", "integer_expr",
                             "boolean_expr", "keyword_expr", "verdict_expr", "variable_expr"}:
                value = self.core_value(node)
                if value is not None:
                    if owner is not None:
                        owner.append(value)
                    yield value
                    continue
            stack.extend((child, owner) for child in reversed(node.children) if isinstance(child, Tree))

    def operand(self, node):
        if isinstance(node, Token):
            return Operand("symbol", str(node), self.span(node))
        if node.data == "variable_expr":
            return Operand("variable", self.variables[id(node)], self.span(node))
        return Operand("integer", self.number(node.children[0]), self.span(node))

    def operands(self, body):
        if body.data == "reject_stmt":
            for expr in body.find_data("reject_with_expr"):
                yield self.operand(expr.children[0])
        elif body.data == "queue_stmt":
            for expr in body.iter_subtrees_topdown():
                if expr.data == "queue_stmt_expr_simple":
                    for item in expr.children:
                        if isinstance(item, Tree):
                            yield self.operand(item.children[0] if item.data == "queue_expr" else item)

    def statement(self, node, family, table, command):
        body, = node.children
        # These wrapper productions forward their selected statement.
        if body.data in {"stateful_stmt", "objref_stmt"}:
            body, = body.children
        block = _child(body.children, "subchain_block")
        nested = () if block is None else tuple(
            self.rule(child, family, table, None, command)
            for child in block.children if isinstance(child, Tree) and child.data == "rule"
        )
        # A meter owns a single stmt, not another member of stmt_list.
        child = _child(body.children, "stmt")
        inner = self.statement(child, family, table, command) if child is not None else None
        return RuleStatement(str(body.data), tuple(_tokens(body)), self.span(body), nested, inner,
                             tuple(self.operands(body)), tuple(self.by_statement[id(node)]))

    def rule(self, node, family, table, chain, command):
        # 10_base inlines rule_alloc. Only direct stmt children contribute
        # to this rule's count. Keep the comment in the raw emitter tokens.
        body, *suffix = node.children
        statements = tuple(self.statement(item, family, table, command) for item in body.children)
        comment = suffix[0].children[1] if suffix else None
        return ModularRule(
            _tokens(node), self.span(body), family, table, chain, command, statements,
            _text(comment) if comment is not None else None,
            self.span(comment) if comment is not None else None,
        )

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
            return self.variables[id(expr)]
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
            devices = self.flowtable(value)
            return (devices,) if isinstance(devices, Variable) else devices
        return (self.device(value),)

    def flowtable(self, node):
        if len(node.children) == 1:
            return self.variables[id(node.children[0])]
        # Preorder preserves the left-recursive list's source order and
        # ignores the optional trailing comma and newline.
        return tuple(self.device(member.children[0]) for member in node.iter_subtrees_topdown()
                     if member.data == "flowtable_expr_member")

    def datatype(self, node):
        atoms = []
        for atom in node.iter_subtrees_topdown():
            if atom.data != "data_type_atom_expr":
                continue
            spelling, = _tokens(atom)
            # The nftables classid spelling names the TC handle type.
            canonical = "tc_handle" if spelling == "classid" else spelling
            term = DatatypeTerm("type_identifier", (canonical,))
            name = resolve_datatype(term, "type", None, map_value=False)
            if name is None:
                raise SemanticError(f"unknown datatype {spelling}", self.span(atom))
            atoms.append(DatatypeAtom(
                spelling, name, datatype_width(name), _BYTEORDER.get(name), self.span(atom)
            ))
        return tuple(atoms)

    def collection(self, block, name):
        for row in _members(block):
            key = _child(row, "typeof_key_expr")
            parts = key.children if key is not None else row
            types = [item for item in parts if isinstance(item, Tree) and item.data == "data_type_expr"]
            if types:
                yield CollectionType(name, block.data.removesuffix("_block"), self.datatype(types[0]),
                                     self.datatype(types[1]) if len(types) > 1 else None,
                                     self.span(parts[0], types[-1]))

    def device(self, value):
        if value.data == "variable_expr":
            return self.variables[id(value)]
        name = _text(value)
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

    def declaration(self, row, family, table, command):
        def scoped(value):
            return Declaration(family, table, value, command)

        spec = _child(row, "obj_spec", "obj_identifier", "chain_spec", "chain_identifier",
                      "flowtable_spec", "flowtable_identifier", "set_spec", "set_identifier")
        if spec is None:
            return
        name = _text(spec.children[-1])
        collection = _child(row, "set_block", "map_block")
        if collection is not None:
            for clause in self.collection(collection, name):
                yield scoped(clause)
            return
        flowtable = _child(row, "flowtable_block")
        if flowtable is not None:
            for entry in _members(flowtable):
                devices = _child(entry, "flowtable_expr")
                if devices is not None:
                    yield scoped(DeviceList(name, "flowtable", self.flowtable(devices), self.span(devices)))
                priority = _child(entry, "prio_spec")
                if priority is not None:
                    yield scoped(FlowtablePriority(name, self.priority(priority.children[1]), self.span(priority)))
            return
        block = _child(row, "chain_block")
        if block is not None:
            for entry in _members(block):
                policy = _child(entry, "policy_spec")
                if policy is not None:
                    expr = policy.children[1]
                    item = expr.children[0]
                    value = (self.variables[id(item)] if item.data == "variable_expr"
                             else {"accept": 1, "drop": 0}[str(item.children[0])])
                    yield scoped(ChainPolicy(name, value, self.span(expr)))
                devices = _child(entry, "flowtable_expr")
                if devices is not None:
                    yield scoped(DeviceList(name, "chain", self.flowtable(devices), self.span(devices)))
                hook = _child(entry, "hook_spec")
                if hook is not None:
                    yield scoped(self.hook(name, hook))
                rule = _child(entry, "rule")
                if rule is not None:
                    yield self.rule(rule, family, table, name, command)
            return
        for prefix, kind in _KINDS.items():
            config = _child(row, prefix + "_block", prefix + "_config")
            if config is not None:
                end = next((v for v in row if isinstance(v, Token) and v.type == "RBRACE"), config)
                yield scoped(self.object(name, kind, config, self.span(row[0], end)))
                return

    def collect(self, tree):
        for cmd in tree.iter_subtrees_topdown():
            if cmd.data not in {"add_cmd", "create_cmd", "delete_cmd", "destroy_cmd",
                                "insert_cmd", "replace_cmd"}:
                continue
            command = cmd.data.removesuffix("_cmd")
            rule = _child(cmd.children, "rule")
            if rule is not None:
                position = _child(cmd.children, "rule_position", "ruleid_spec")
                chain = position.children[0]
                spec = chain.children[0]
            else:
                spec = _child(cmd.children, "table_spec", "obj_spec", "chain_spec", "flowtable_spec", "set_spec")
            if spec is None:
                continue
            if spec.data != "table_spec":
                spec = spec.children[0]
            family, table = spec.children
            scope = (_tokens(family) or ["ip"])[0], _text(table)
            if rule is not None:
                yield self.rule(rule, *scope, _text(chain.children[1]), command)
                continue
            block = _child(cmd.children, "table_block")
            rows = _members(block) if block is not None else [cmd.children]
            for row in rows:
                yield from self.declaration(row, *scope, command)


def parse_modular(text: str, source_name: str | None = None) -> ModularResult:
    """Parse the numbered grammar and bind variables in lexical source order.

    References require visible definitions in the supplied text. Includes
    are retained in the CST but are not expanded by this entry point.
    """
    tree = build_parser().parse(text)
    actions = _Actions(source_name)
    actions.bind(tree)
    expressions = tuple(actions.project(tree))
    declarations, rules = [], []
    for value in actions.collect(tree):
        if isinstance(value, ModularRule):
            rules.append(value)
        else:
            declarations.append(value)
    return ModularResult(tree, tuple(declarations), tuple(rules), tuple(actions.variables.values()),
                         expressions)
