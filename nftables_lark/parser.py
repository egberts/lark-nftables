from functools import lru_cache
from pathlib import Path
from lark import Lark
from lark.exceptions import UnexpectedToken
from .ast_builder import build_ast
from .includes import DEFAULT_MAX_INCLUDE_DEPTH, INCLUDE_BLOCKS, IncludeResolver

GRAMMAR = Path(__file__).parent / "grammar" / "nftables.lark"

def _check_unsigned_number(token):
    # Upstream emits NUM only when strtoull can represent the number.
    if token.lower().startswith("0x"):
        base = 16
    else:
        base = 8 if token.startswith("0") else 10
    try:
        value = int(token, base)
    except ValueError:
        value = 1 << 64
    if value >= 1 << 64:
        raise UnexpectedToken(token, {"unsigned 64-bit number"})
    return token


@lru_cache(maxsize=2)
def _build_parser(start):
    return Lark(
        GRAMMAR.read_text(encoding="utf-8"),
        parser="lalr",
        lexer="contextual",
        lexer_callbacks={
            "HANDLE_NUMBER": _check_unsigned_number,
            "TUNNEL_NUMBER": _check_unsigned_number,
        },
        start=start if isinstance(start, str) else list(start),
        propagate_positions=True,
        maybe_placeholders=False,
    )


def build_parser():
    return _build_parser("input")


def _parse_fragment(text, scope):
    if scope == "input":
        return build_parser().parse(text)
    return _build_parser(INCLUDE_BLOCKS).parse(text, start=scope)


def parse_tree(
    text: str, *, source_name=None, resolve_includes=False, include_paths=(),
    max_include_depth=DEFAULT_MAX_INCLUDE_DEPTH,
):
    """Return a concrete syntax tree, optionally expanding native include files."""
    tree = build_parser().parse(text)
    if resolve_includes:
        resolver = IncludeResolver(_parse_fragment, include_paths, max_include_depth)
        resolver.expand(tree, source_name)
    return tree


def parse(
    text: str, source_name=None, *, resolve_includes=False, include_paths=(),
    max_include_depth=DEFAULT_MAX_INCLUDE_DEPTH,
):
    """Parse native syntax into a source-located AST."""
    tree = parse_tree(
        text, source_name=source_name, resolve_includes=resolve_includes,
        include_paths=include_paths, max_include_depth=max_include_depth,
    )
    return build_ast(tree, source_name=source_name)
