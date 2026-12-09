from pathlib import Path
from lark import Lark
from .ast_builder import build_ast

GRAMMAR = Path(__file__).parent / "grammar" / "nftables.lark"
_PARSER = None

def build_parser():
    global _PARSER
    if _PARSER is None:
        _PARSER = Lark(
            GRAMMAR.read_text(encoding="utf-8"),
            parser="lalr",
            lexer="contextual",
            start="input",
            propagate_positions=True,
            maybe_placeholders=False,
        )
    return _PARSER

def parse_tree(text: str):
    """Return the upstream-production-named Lark concrete syntax tree."""
    return build_parser().parse(text)

def parse(text: str, source_name=None):
    """Parse the implemented native nft syntax subset into a source-located AST."""
    return build_ast(parse_tree(text), source_name=source_name)
