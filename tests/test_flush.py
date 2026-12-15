"""Parsing and native emission for the nft flush keyword."""
import pytest
from lark.exceptions import UnexpectedInput

from helpers import assert_round_trip
from nftables_lark import parse, parse_tree


@pytest.mark.parametrize("family", ["", " arp", " bridge", " inet", " ip", " ip6", " netdev"])
def test_flush_ruleset_round_trips(family):
    source = f"flush ruleset{family}"
    ast, generated = assert_round_trip(source)
    statement, = ast.statements
    assert statement.kind == "command"
    assert statement.tokens == source.split()
    assert generated == source + "\n"


@pytest.mark.parametrize("arguments", ["table t", "table inet t.v2"])
def test_flush_table_round_trips(arguments):
    source = f"flush {arguments}"
    _, generated = assert_round_trip(source)
    assert generated == source + "\n"


@pytest.mark.parametrize("target", ["chain", "set", "map", "meter", "flow table"])
@pytest.mark.parametrize("reference", ["t item", "netdev t.v2 item.v2"])
def test_flush_named_target_round_trips(target, reference):
    source = f"flush {target} {reference}"
    assert len(list(parse_tree(source).find_data("flush_cmd"))) == 1
    _, generated = assert_round_trip(source)
    assert generated == source + "\n"


@pytest.mark.parametrize("source", [
    "flush",
    "flush tables",
    "flush table",
    "flush table inet",
    "flush table inet t handle 4",
    "flush table inet t {}",
    "flush ruleset t",
    "flush ruleset inet t",
    "flush chain inet t",
    "flush chain inet t handle 4",
    "flush chain inet t c { accept }",
    "flush set inet t s { 1 }",
    "flush map inet t m handle 2",
    "flush flow",
    "flush flow tables inet",
    "flush flowtable inet t f",
    "flush flow table inet t",
    "flush meter inet t",
    "flush meters inet",
    "flush counter inet t c",
    "flush rule inet t c handle 2",
    "flush element inet t s { 1 }",
    "flush ruleset inet unexpected tokens accept",
    "flush ruleset list ruleset",
])
def test_flush_rejects_invalid_arguments(source):
    with pytest.raises(UnexpectedInput):
        parse(source)


def test_flush_emits_native_syntax_in_a_command_file():
    source = (
        "# command-file comment\n"
        "flush  ruleset ip6; flush chain inet t input\n"
        "flushed input accept\n"
        "list ruleset\n"
        "flush flow table inet t m"
    )
    ast, generated = assert_round_trip(source)
    assert [statement.kind for statement in ast.statements] == [
        "command", "command", "implicit_rule", "command", "command",
    ]
    assert generated == (
        "flush ruleset ip6\n\n"
        "flush chain inet t input\n\n"
        "flushed input accept\n\n"
        "list ruleset\n\n"
        "flush flow table inet t m\n"
    )
