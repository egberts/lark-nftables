"""Parsing and native emission for the nft rename keyword."""
import pytest
from lark.exceptions import UnexpectedInput

from helpers import assert_round_trip
from nftables_lark import parse, parse_tree
from nftables_lark.ast import RuleContext


@pytest.mark.parametrize("reference", [
    "t old new",
    "ip t old new",
    "ip6 t old new",
    "arp t old new",
    "bridge t old new",
    "netdev t old new",
    "inet t.v2 old.name new.name",
    "inet t last renamed",
    "inet t old last",
])
def test_rename_chain_round_trips(reference):
    source = f"rename chain {reference}"
    assert len(list(parse_tree(source).find_data("rename_cmd"))) == 1
    ast, generated = assert_round_trip(source)
    statement, = ast.statements
    assert statement.kind == "command"
    assert statement.tokens == source.split()
    assert generated == source + "\n"


def test_last_chain_name_and_last_statement_round_trip_together():
    source = (
        "table inet t { chain last { last used never accept; } }\n"
        "add rule inet t last last accept\n"
        "rename chain inet t last renamed\n"
    )
    ast, generated = assert_round_trip(source)
    chain, = ast.tables[0].chains
    rule, = chain.rules
    assert chain.name == "last"
    assert rule.tokens == ["last", "used", "never", "accept"]

    add, rename = ast.statements
    context, = (item for item in add.identifiers if isinstance(item, RuleContext))
    assert context.chain == "last"
    assert [(item.kind, item.tokens) for item in context.source_statements] == [
        ("last_stmt", ("last",)),
        ("verdict_stmt", ("accept",)),
    ]
    assert [(site.role, site.name) for site in rename.identifiers] == [
        ("command-target", "t"),
        ("command-target", "last"),
        ("rename-to", "renamed"),
    ]
    assert "chain last {\n        last used never accept\n" in generated
    assert generated.splitlines()[-3:] == [
        "add rule inet t last last accept", "", "rename chain inet t last renamed",
    ]


@pytest.mark.parametrize("source", [
    "rename",
    "rename ruleset",
    "rename table inet t new",
    "rename set inet t s new",
    "rename map inet t m new",
    "rename flowtable inet t f new",
    "rename counter inet t c new",
    "rename quota inet t q new",
    "rename limit inet t l new",
    "rename chain inet t",
    "rename chain inet t old",
    "rename chain inet t old to new",
    "rename chain inet t handle 12 new",
    'rename chain inet t old "new"',
    "rename chain inet t old new { }",
    "rename chain inet t old new extra tokens accept",
])
def test_rename_rejects_invalid_arguments(source):
    with pytest.raises(UnexpectedInput):
        parse(source)


def test_rename_emits_native_syntax_in_a_command_file():
    source = (
        "table inet last { chain old { accept } }\n"
        "rename  chain inet last old new; list chain inet last new\n"
        "rename chain inet last new newer"
    )
    _, generated = assert_round_trip(source)
    assert generated == (
        "table inet last {\n    chain old {\n        accept\n    }\n}\n\n"
        "rename chain inet last old new\n\n"
        "list chain inet last new\n\n"
        "rename chain inet last new newer\n"
    )
