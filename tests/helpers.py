"""Shared round-trip assertions used by the test modules."""
from __future__ import annotations

from nftables_lark import emit, parse


def shape(document):
    """A formatting-independent view of the AST used to compare round trips."""
    def chain_shape(chain):
        return (
            chain.name,
            [option.tokens for option in chain.options],
            [rule.tokens for rule in chain.rules],
        )

    def table_shape(table):
        return (
            table.family,
            table.name,
            [chain_shape(chain) for chain in table.chains],
            [(decl.kind, decl.name, decl.options) for decl in table.sets],
            [(decl.name, decl.options) for decl in table.flowtables],
            [(decl.kind, decl.name, decl.options) for decl in table.objects],
            [option.tokens for option in table.options],
        )

    return (
        [table_shape(table) for table in document.tables],
        [statement.tokens for statement in document.statements],
    )


def assert_round_trip(source: str):
    ast = parse(source)
    generated = emit(ast)
    reparsed = parse(generated)
    assert shape(reparsed) == shape(ast)
    return ast, generated
