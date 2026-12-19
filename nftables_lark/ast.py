"""Small, source-located AST for the supported nft command-file syntax.

The AST is intentionally shallow: structural declarations are modelled, while
rule bodies and block options are retained as lexical token sequences.  This
keeps the tree faithful to the input while the typed-expression layer grows.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Union


@dataclass(slots=True)
class SourceSpan:
    line: int
    column: int
    end_line: int
    end_column: int
    source_name: str | None = None


TableKey = tuple[str, str]
COLLECTION_KINDS = ("set", "map")


@dataclass(frozen=True, slots=True)
class SourceSyntax:
    kind: str
    tokens: tuple[str, ...]
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class DatatypeTerm:
    syntax: str
    tokens: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DatatypeClause:
    origin: str
    key: tuple[DatatypeTerm, ...]
    value: tuple[DatatypeTerm, ...] | None
    value_interval: bool
    span: SourceSpan


@dataclass(frozen=True, slots=True, eq=False)
class VariableUse:
    """Identity of a variable use shared by expression syntax and name binding."""

    name: str


@dataclass(frozen=True, slots=True, eq=False)
class CollectionUse:
    """Identity shared by a named lookup operand and its binding."""

    name: str


@dataclass(frozen=True, slots=True, eq=False)
class AnonymousChain:
    span: SourceSpan


@dataclass(frozen=True, slots=True, eq=False)
class ChainUse:
    anonymous: AnonymousChain | None = None


@dataclass(frozen=True, slots=True)
class ElementValue:
    syntax: str
    tokens: tuple[str, ...]
    span: SourceSpan
    parts: tuple[ElementValue, ...] = ()
    operators: tuple[str, ...] = ()
    members: tuple[CollectionElement, ...] = ()
    variable_use: VariableUse | None = field(default=None, metadata={"ast_json": False})
    collection_use: CollectionUse | None = field(default=None, metadata={"ast_json": False})
    chain_use: ChainUse | None = field(default=None, metadata={"ast_json": False})


@dataclass(frozen=True, slots=True)
class CollectionElement:
    key: ElementValue
    value: ElementValue | None
    has_options: bool = field(default=False, metadata={"ast_json": False})
    options: tuple[SourceSyntax, ...] = field(default=(), metadata={"ast_json": False})


@dataclass(frozen=True, slots=True)
class HookClause:
    chain_type: str | None
    name: str
    span: SourceSpan
    type_span: SourceSpan | None
    has_device: bool
    priority: tuple[str, ...] = field(default=(), metadata={"ast_json": False})
    priority_expression: ElementValue | None = field(default=None, metadata={"ast_json": False})


@dataclass(frozen=True, slots=True)
class ContextFact:
    kind: str
    name: str
    span: SourceSpan
    values: tuple[ElementValue, ...] = ()


@dataclass(frozen=True, slots=True)
class RuleOperation:
    kind: str
    operator: str
    left: ElementValue
    right: ElementValue
    map_target: ElementValue | None = None
    statement_index: int = 0


@dataclass(frozen=True, slots=True)
class RuleAction:
    kind: str
    span: SourceSpan
    value: ElementValue | None = None
    following_statement: SourceSpan | None = None


@dataclass(frozen=True, slots=True)
class RuleContext:
    table: TableKey
    chain: str | None
    facts: tuple[ContextFact, ...]
    operations: tuple[RuleOperation, ...] = ()
    statement_operands: tuple[tuple[str, ElementValue], ...] = ()
    span: SourceSpan | None = None
    actions: tuple[RuleAction, ...] = ()
    command: str = "add"
    anonymous: AnonymousChain | None = None
    statement_kinds: tuple[str, ...] = ()
    source_statements: tuple[SourceSyntax, ...] = ()


@dataclass(frozen=True, slots=True)
class Identifier:
    """A name or selector in a grammar position relevant to pre-compilation."""

    role: str
    kinds: tuple[str, ...]
    name: str | None
    span: SourceSpan | None
    table: TableKey | None = None
    command: str | None = None
    handle: int | None = None
    family: str | None = None
    declaration_form: str | None = None
    datatype_clauses: tuple[DatatypeClause, ...] = field(default=(), metadata={"ast_json": False})
    collection_initializers: tuple[ElementValue, ...] = field(default=(), metadata={"ast_json": False})
    initializer: ElementValue | None = field(default=None, metadata={"ast_json": False})
    variable_use: VariableUse | None = field(default=None, metadata={"ast_json": False})
    collection_use: CollectionUse | None = field(default=None, metadata={"ast_json": False})
    hooks: tuple[HookClause, ...] = ()
    policies: tuple[SourceSpan, ...] = ()
    policy: str | None = field(default=None, metadata={"ast_json": False})
    chain_use: ChainUse | None = field(default=None, metadata={"ast_json": False})
    owner: Identifier | RuleContext | None = field(
        default=None, repr=False, compare=False, metadata={"ast_json": False},
    )
    target_expression: ElementValue | None = field(default=None, metadata={"ast_json": False})
    declaration_span: SourceSpan | None = field(default=None, metadata={"ast_json": False})
    options: tuple[SourceSyntax, ...] = field(default=(), metadata={"ast_json": False})
    policy_expression: ElementValue | None = field(default=None, metadata={"ast_json": False})


@dataclass(frozen=True, slots=True)
class IdentifierScope:
    """Ordered identifier syntax inside a lexical block."""

    items: tuple[Identifier | IdentifierScope | RuleContext, ...]


_IDENTIFIER_SYNTAX = {"ast_json": False}


@dataclass(slots=True)
class TokenStatement:
    """A statement whose body is kept as a flat token sequence."""

    kind: str
    tokens: list[str]
    span: SourceSpan | None = None
    identifiers: tuple[Identifier | IdentifierScope | RuleContext, ...] | None = field(
        default=None, repr=False, compare=False, metadata=_IDENTIFIER_SYNTAX,
    )


@dataclass(slots=True)
class ChainOption:
    kind: str                 # "type", "policy", "flags", "devices", "comment"
    tokens: list[str]
    span: SourceSpan


@dataclass(slots=True)
class Rule:
    # Kept as lexical atoms for now; expression-level nodes are the next extension.
    tokens: list[str]
    span: SourceSpan


@dataclass(slots=True)
class Chain:
    name: str
    options: list[ChainOption] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)
    span: SourceSpan | None = None
    items: list["ChainOption | Rule | TokenStatement"] = field(default_factory=list)


@dataclass(slots=True)
class SetDecl:
    kind: str                 # "set" or "map"
    name: str
    options: list[list[str]]
    span: SourceSpan
    items: list[TokenStatement] = field(default_factory=list)


@dataclass(slots=True)
class Flowtable:
    name: str
    options: list[list[str]]
    span: SourceSpan
    items: list[TokenStatement] = field(default_factory=list)


@dataclass(slots=True)
class ObjectDecl:
    kind: str                 # "counter", "quota" or "limit"
    name: str
    options: list[list[str]]
    span: SourceSpan
    items: list[TokenStatement] = field(default_factory=list)


@dataclass(slots=True)
class Table:
    family: str
    name: str
    chains: list[Chain] = field(default_factory=list)
    sets: list[SetDecl] = field(default_factory=list)
    span: SourceSpan | None = None
    flowtables: list[Flowtable] = field(default_factory=list)
    objects: list[ObjectDecl] = field(default_factory=list)
    options: list[TokenStatement] = field(default_factory=list)
    items: list[object] = field(default_factory=list)
    identifiers: tuple[Identifier | IdentifierScope | RuleContext, ...] | None = field(
        default=None, repr=False, compare=False, metadata=_IDENTIFIER_SYNTAX,
    )


@dataclass(slots=True)
class Document:
    tables: list[Table] = field(default_factory=list)
    statements: list[TokenStatement] = field(default_factory=list)
    entries: list[object] = field(default_factory=list)
    source_name: str | None = None


Node = Union[
    Document, Table, Chain, SetDecl, Flowtable, ObjectDecl, Rule, ChainOption,
    TokenStatement,
]
