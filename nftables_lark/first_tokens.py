"""First-token dispatch for nft command files.

The trickiest part of nftables syntax is deciding what a top-level line *is*
before parsing the rest of it.  In the authoritative Bison grammar this is the
single state you reach immediately after ``input`` (state 1 in
``doc/nftables-tokens-first-level.dot``): it accepts a fixed set of keywords and,
through the empty ``family_spec`` production, an arbitrary identifier.

The detector in this module mirrors that state.  It is deliberately independent
of Lark: it splits the input into top-level statements, ignoring comments,
quoted strings, line continuations and nested ``{ ... }`` blocks, and classifies
the first token of each statement.  The parser still owns syntax and semantics;
the detector is the fast, explainable dispatcher in front of it (and is exposed
by ``main.py --first-tokens``).

Important detail: ``identifier`` in the Bison grammar is ``STRING | LAST``, and
``family_spec`` may be empty.  Therefore *any* identifier is a legal first token
(``table chain rule`` may be written as ``tableNAME chainNAME ...``).  The
corresponding lookaheads in the LALR automaton are ``"string"`` and ``"last"``.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

# ---------------------------------------------------------------------------
# The complete first-token set from Bison state 1
# (doc/nftables-tokens-first-level.dot, nftables v1.1.7).
# ---------------------------------------------------------------------------
EOF_TOKEN = "end of file"

SEPARATOR_KEYWORDS = frozenset({"newline", "semicolon"})

# line: common_block
COMMON_BLOCK_KEYWORDS = frozenset(
    {"include", "define", "redefine", "undefine"}
)

# line: base_cmd -> ADD/REPLACE/... command
EXPLICIT_COMMAND_KEYWORDS = frozenset(
    {
        "add",
        "replace",
        "create",
        "insert",
        "delete",
        "get",
        "list",
        "reset",
        "flush",
        "rename",
        "describe",
        "import",
        "export",
        "destroy",
        "monitor",
    }
)

# line: base_cmd -> add_cmd with the implicit (empty) verb
IMPLICIT_COMMAND_KEYWORDS = frozenset(
    {
        "table",
        "chain",
        "rule",
        "set",
        "element",
        "map",
        "flowtable",
        "counter",
        "quota",
        "limit",
        "secmark",
        "synproxy",
        "tunnel",
        "ct",
    }
)

# family_spec_explicit keywords.  A line beginning with one of these is an
# implicit rule (add_cmd: /* empty */ rule_position rule).
FAMILY_KEYWORDS = frozenset({"inet", "netdev", "bridge", "arp", "ip", "ip6"})

# LALR lookaheads that reduce the empty family_spec: "string" is the Bison
# terminal for an identifier, and "last" is an identifier via identifier: LAST.
IDENTIFIER_LOOKAHEADS = frozenset({"string", "last"})

FIRST_TOKEN_KEYWORDS = frozenset(
    SEPARATOR_KEYWORDS
    | COMMON_BLOCK_KEYWORDS
    | EXPLICIT_COMMAND_KEYWORDS
    | IMPLICIT_COMMAND_KEYWORDS
    | FAMILY_KEYWORDS
)

# Kinds returned by classify_first_token().
KIND_SEPARATOR = "separator"
KIND_COMMON_BLOCK = "common_block"
KIND_EXPLICIT_COMMAND = "explicit_command"
KIND_IMPLICIT_COMMAND = "implicit_command"
KIND_FAMILY = "family"
KIND_IDENTIFIER = "identifier"
KIND_PUNCTUATION = "punctuation"
KIND_UNKNOWN = "unknown"

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


@dataclass(slots=True, frozen=True)
class FirstToken:
    """One classified top-level first token."""

    value: str
    kind: str
    line: int
    column: int
    offset: int
    is_identifier: bool = False

    @property
    def is_statement(self) -> bool:
        return self.kind != KIND_SEPARATOR


def classify_first_token(value: str, *, is_identifier: bool = False) -> str:
    """Classify a first token the way Bison state 1 dispatches it."""
    if value in SEPARATOR_KEYWORDS:
        return KIND_SEPARATOR
    if value in COMMON_BLOCK_KEYWORDS:
        return KIND_COMMON_BLOCK
    if value in EXPLICIT_COMMAND_KEYWORDS:
        return KIND_EXPLICIT_COMMAND
    if value in IMPLICIT_COMMAND_KEYWORDS:
        return KIND_IMPLICIT_COMMAND
    if value in FAMILY_KEYWORDS:
        return KIND_FAMILY
    if is_identifier:
        # Empty family_spec + identifier table_spec: an implicit rule with an
        # omitted family, e.g. "filter input accept".
        return KIND_IDENTIFIER
    return KIND_UNKNOWN


def is_valid_first_token(value: str, *, is_identifier: bool = False) -> bool:
    """Return True when *value* can begin a top-level line in nft state 1."""
    if value in FIRST_TOKEN_KEYWORDS:
        return True
    # "session" keywords are matched by the grammar but are not line starts.
    return is_identifier and not value.startswith("__")


def _advance(text: str, index: int, line: int, column: int) -> tuple[int, int, int]:
    """Advance one character, keeping 1-based line/column bookkeeping."""
    if text[index] == "\n":
        return index + 1, line + 1, 1
    return index + 1, line, column + 1


def iter_first_tokens(text: str, *, include_separators: bool = True):
    """Yield the first token of every top-level statement.

    Top-level statements end at a newline or semicolon outside ``{ ... }``.
    Comments, quoted strings and ``\\``-newline continuations are skipped.
    Separators are yielded as ``FirstToken("newline"|"semicolon", "separator",
    ...)`` unless *include_separators* is false.
    """
    index = 0
    line = 1
    column = 1
    depth = 0
    grouping_depth = 0
    statement_start = True
    length = len(text)

    while index < length:
        char = text[index]

        # Explicit line continuation: not a statement boundary.
        if char == "\\" and index + 1 < length and text[index + 1] in "\r\n":
            index, line, column = _advance(text, index, line, column)
            if index < length and text[index] == "\r":
                index, line, column = _advance(text, index, line, column)
            if index < length and text[index] == "\n":
                index, line, column = _advance(text, index, line, column)
            continue

        # Comment to end of line; the newline itself is handled normally.
        if char == "#":
            while index < length and text[index] not in "\r\n":
                index, line, column = _advance(text, index, line, column)
            continue

        # Quoted string, including escaped quotes.
        if char == '"':
            index, line, column = _advance(text, index, line, column)
            while index < length:
                current = text[index]
                if current == "\\" and index + 1 < length:
                    index, line, column = _advance(text, index, line, column)
                    index, line, column = _advance(text, index, line, column)
                    continue
                index, line, column = _advance(text, index, line, column)
                if current == '"':
                    break
            statement_start = False
            continue

        if char in " \t\f\r":
            index, line, column = _advance(text, index, line, column)
            continue

        if char == "\n":
            if depth == 0 and grouping_depth == 0:
                if include_separators:
                    yield FirstToken("newline", KIND_SEPARATOR, line, column, index)
                statement_start = True
            index, line, column = _advance(text, index, line, column)
            continue

        if char == ";" and depth == 0 and grouping_depth == 0:
            if include_separators:
                yield FirstToken("semicolon", KIND_SEPARATOR, line, column, index)
            statement_start = True
            index, line, column = _advance(text, index, line, column)
            continue

        if char == "{":
            depth += 1
            statement_start = False
            index, line, column = _advance(text, index, line, column)
            continue

        if char == "}":
            depth = max(0, depth - 1)
            statement_start = False
            index, line, column = _advance(text, index, line, column)
            continue

        if char in "([":
            grouping_depth += 1
            statement_start = False
            index, line, column = _advance(text, index, line, column)
            continue

        if char in ")]":
            grouping_depth = max(0, grouping_depth - 1)
            statement_start = False
            index, line, column = _advance(text, index, line, column)
            continue

        # Ordinary token.  Only the first one at depth zero is classified;
        # everything else is skipped without changing the statement state.
        match = _IDENT_RE.match(text, index)
        if match:
            value = match.group(0)
            if depth == 0 and statement_start:
                kind = classify_first_token(value, is_identifier=True)
                # A keyword loses its "identifier" status for dispatch.
                if value in FIRST_TOKEN_KEYWORDS:
                    kind = classify_first_token(value, is_identifier=False)
                yield FirstToken(
                    value,
                    kind,
                    line,
                    column,
                    index,
                    is_identifier=value not in FIRST_TOKEN_KEYWORDS,
                )
                statement_start = False
            while index < match.end():
                index, line, column = _advance(text, index, line, column)
            continue

        if depth == 0 and statement_start:
            yield FirstToken(
                char,
                KIND_PUNCTUATION,
                line,
                column,
                index,
            )
            statement_start = False
        index, line, column = _advance(text, index, line, column)


def first_token(text: str) -> FirstToken | None:
    """Return the first non-separator top-level token, or None."""
    for token in iter_first_tokens(text, include_separators=False):
        return token
    return None


def first_statement_tokens(text: str) -> list[FirstToken]:
    """Return all top-level statement-start tokens, excluding separators."""
    return list(iter_first_tokens(text, include_separators=False))
