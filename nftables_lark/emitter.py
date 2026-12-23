"""Canonical emitter for the shallow AST represented by ast.py."""
from __future__ import annotations

import re

from .ast import (
    Chain,
    ChainOption,
    Document,
    Flowtable,
    ObjectDecl,
    Rule,
    SetDecl,
    Table,
    TokenStatement,
)

_TIGHT_BEFORE = {",", ";", ")", "[", "]", "}", ":", "/", "+"}
_TIGHT_AFTER = {"(", "[", "{", ":", "@", "$", "/", "+"}
_NUMERICISH = re.compile(r"^[0-9][0-9A-Fa-fxX.:/]*$")


def _is_numericish(token: str) -> bool:
    return bool(_NUMERICISH.match(token))


def _join(tokens) -> str:
    """Join lexical tokens into canonical nft syntax."""
    items = [str(token) for token in tokens]
    out = ""
    previous = None
    for index, token in enumerate(items):
        following = items[index + 1] if index + 1 < len(items) else None
        range_dash = (
            token == "-"
            and previous is not None
            and following is not None
            and _is_numericish(previous)
            and _is_numericish(following)
        )
        negative_dash = previous == "-" and _is_numericish(token)
        if not out:
            out = token
        # A slash can be part of an identifier. Keep symbolic masks
        # separate so syn / syn,ack cannot become the name syn/syn.
        # Rate units, however, retain their compact bytes/second spelling.
        elif (
            token == "/"
            and re.search(r"\w$", previous)
            and not _is_numericish(previous)
            and not (previous in {"bytes", "kbytes", "mbytes"} and index >= 2
                     and _is_numericish(items[index - 2]))
        ):
            out += " / "
        elif (
            token in _TIGHT_BEFORE
            or previous in _TIGHT_AFTER
            or range_dash
            or negative_dash
        ):
            out += token
        else:
            out += " " + token
        previous = token
    return out


def _join_set_option(tokens) -> str:
    # Historical spelling keeps spaces around the type/map separator.
    if tokens and tokens[0] == "type":
        return " ".join(str(token) for token in tokens)
    return _join(tokens)


def _emit_chain(chain: Chain, indent: str) -> list[str]:
    lines = [f"{indent}chain {chain.name} {{"]
    items = chain.items or [*chain.options, *chain.rules]
    for item in items:
        if isinstance(item, (ChainOption, TokenStatement)):
            lines.append(f"{indent}    {_join(item.tokens)};")
        elif isinstance(item, Rule):
            lines.append(f"{indent}    {_join(item.tokens)}")
    lines.append(f"{indent}}}")
    return lines


def _emit_set(decl: SetDecl, indent: str) -> list[str]:
    lines = [f"{indent}{decl.kind} {decl.name} {{"]
    tokens_list = [item.tokens for item in decl.items] if decl.items else decl.options
    for tokens in tokens_list:
        lines.append(f'{indent}    {_join_set_option(tokens)};')
    lines.append(f"{indent}}}")
    return lines


def _emit_flowtable(decl: Flowtable, indent: str) -> list[str]:
    lines = [f"{indent}flowtable {decl.name} {{"]
    tokens_list = [item.tokens for item in decl.items] if decl.items else decl.options
    for tokens in tokens_list:
        lines.append(f"{indent}    {_join(tokens)};")
    lines.append(f"{indent}}}")
    return lines


def _emit_object(decl: ObjectDecl, indent: str) -> list[str]:
    lines = [f"{indent}{decl.kind} {decl.name} {{"]
    tokens_list = [item.tokens for item in decl.items] if decl.items else decl.options
    for tokens in tokens_list:
        lines.append(f"{indent}    {_join(tokens)};")
    lines.append(f"{indent}}}")
    return lines


def _emit_table(table: Table, indent: str = "") -> str:
    lines = [f"{indent}table {table.family} {table.name} {{"]
    inner = indent + "    "
    items = table.items or [
        *table.chains, *table.flowtables, *table.objects, *table.sets,
        *table.options,
    ]
    for item in items:
        if isinstance(item, Chain):
            lines.extend(_emit_chain(item, inner))
        elif isinstance(item, SetDecl):
            lines.extend(_emit_set(item, inner))
        elif isinstance(item, Flowtable):
            lines.extend(_emit_flowtable(item, inner))
        elif isinstance(item, ObjectDecl):
            lines.extend(_emit_object(item, inner))
        elif isinstance(item, TokenStatement):
            lines.append(f"{inner}{_join(item.tokens)};")
    lines.append(f"{indent}}}")
    return "\n".join(lines)


def emit(document: Document) -> str:
    chunks = []
    entries = document.entries or document.tables
    for entry in entries:
        if isinstance(entry, Table):
            chunks.append(_emit_table(entry))
        elif isinstance(entry, TokenStatement):
            chunks.append(_join(entry.tokens))
    return "\n\n".join(chunks) + ("\n" if chunks else "")
