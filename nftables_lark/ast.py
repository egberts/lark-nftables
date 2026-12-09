"""Small, source-located AST for the currently supported nft command subset."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Union

@dataclass(slots=True)
class SourceSpan:
    line: int
    column: int
    end_line: int
    end_column: int

@dataclass(slots=True)
class ChainOption:
    kind: str                 # "type" or "policy"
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

@dataclass(slots=True)
class SetDecl:
    kind: str                 # "set" or "map"
    name: str
    options: list[list[str]]
    span: SourceSpan

@dataclass(slots=True)
class Table:
    family: str
    name: str
    chains: list[Chain] = field(default_factory=list)
    sets: list[SetDecl] = field(default_factory=list)
    span: SourceSpan | None = None

@dataclass(slots=True)
class Document:
    tables: list[Table] = field(default_factory=list)
    source_name: str | None = None

Node = Union[Document, Table, Chain, SetDecl, Rule, ChainOption]
