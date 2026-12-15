"""Source-ordered nftables IR records produced by Pass 8."""
from __future__ import annotations

from dataclasses import dataclass

from .ast import SourceSpan, TableKey


@dataclass(frozen=True, slots=True)
class IRReference:
    role: str
    name: str | None
    status: str
    target: str | None
    span: SourceSpan | None
    candidates: tuple[str, ...] = ()
    handle: int | None = None
    table: TableKey | None = None


@dataclass(frozen=True, slots=True)
class IROption:
    name: str
    tokens: tuple[str, ...]
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class IRExpression:
    kind: str
    text: str
    span: SourceSpan
    datatype: str | None = None
    value: int | str | None = None
    operands: tuple[IRExpression, ...] = ()
    operators: tuple[str, ...] = ()
    elements: tuple[IRElement, ...] = ()
    reference: IRReference | None = None
    folded: IRExpression | None = None


@dataclass(frozen=True, slots=True)
class IRElement:
    key: IRExpression
    value: IRExpression | None
    options: tuple[IROption, ...]


@dataclass(frozen=True, slots=True)
class IROperation:
    operator: str
    left: IRExpression
    right: tuple[IRExpression, ...]
    lookup: IRExpression | None = None


@dataclass(frozen=True, slots=True)
class IRVerdict:
    kind: str
    span: SourceSpan
    operand: IRExpression | None = None


@dataclass(frozen=True, slots=True)
class IRStatement:
    kind: str
    opcode: str
    span: SourceSpan
    tokens: tuple[str, ...]
    operations: tuple[IROperation, ...] = ()
    arguments: tuple[IRExpression, ...] = ()
    verdicts: tuple[IRVerdict, ...] = ()
    references: tuple[IRReference, ...] = ()


@dataclass(frozen=True, slots=True)
class IRRule:
    id: str
    command: str
    table: TableKey
    chain: str | None
    chain_id: str | None
    span: SourceSpan
    statements: tuple[IRStatement, ...]


@dataclass(frozen=True, slots=True)
class IRHook:
    name: str
    chain_type: str | None
    priority: int | str | None
    has_device: bool
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class IRDatatype:
    origin: str
    keys: tuple[str | None, ...]
    values: tuple[str | None, ...] | None
    value_interval: bool
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class IRDeclaration:
    entry: int
    command: str
    span: SourceSpan | None
    name_span: SourceSpan | None
    hooks: tuple[IRHook, ...]
    policy: str | None
    options: tuple[IROption, ...]
    datatypes: tuple[IRDatatype, ...]
    initializer: IRExpression | None
    elements: tuple[IRExpression, ...]
    references: tuple[IRReference, ...]


@dataclass(frozen=True, slots=True)
class IRSymbol:
    id: str
    kind: str
    name: str | None
    table: TableKey | None
    declarations: tuple[IRDeclaration, ...]
    anonymous_span: SourceSpan | None = None


@dataclass(frozen=True, slots=True)
class IRItem:
    kind: str
    id: str
    span: SourceSpan | None


@dataclass(frozen=True, slots=True)
class IREntry:
    index: int
    command: str
    span: SourceSpan | None
    tokens: tuple[str, ...]
    items: tuple[IRItem, ...]
    references: tuple[IRReference, ...]
    elements: tuple[IRExpression, ...]


@dataclass(frozen=True, slots=True)
class IRDiagnostic:
    code: str
    message: str
    span: SourceSpan | None
    identifier: int | None = None
    previous_span: SourceSpan | None = None


@dataclass(frozen=True, slots=True)
class IRProgram:
    symbols: tuple[IRSymbol, ...]
    rules: tuple[IRRule, ...]
    entries: tuple[IREntry, ...]
    diagnostics: tuple[IRDiagnostic, ...]
