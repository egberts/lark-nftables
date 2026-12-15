"""Parsing and native emission for the nft rename keyword."""
import pytest
from lark.exceptions import UnexpectedInput

from helpers import assert_round_trip
from nftables_lark import parse, parse_tree


@pytest.mark.parametrize("reference", [
    "t old new",
    "ip t old new",
    "ip6 t old new",
    "arp t old new",
    "bridge t old new",
    "netdev t old new",
    "inet t.v2 old.name new.name",
    "inet t last renamed",
])
def test_rename_chain_round_trips(reference):
    source = f"rename chain {reference}"
    assert len(list(parse_tree(source).find_data("rename_cmd"))) == 1
    ast, generated = assert_round_trip(source)
    statement, = ast.statements
    assert statement.kind == "command"
    assert statement.tokens == source.split()
    assert generated == source + "\n"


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
