"""Immediate target dispatch and native emission for the nft insert keyword."""
import pytest
from lark.exceptions import UnexpectedInput

from helpers import assert_round_trip
from nftables_lark import parse, parse_tree
from nftables_lark.parser import build_parser


def test_insert_dispatches_only_to_rule():
    parser = build_parser().parse_interactive("insert ")
    parser.exhaust_lexer()
    assert parser.accepts() == {"RULE"}


@pytest.mark.parametrize("source", [
    "insert rule t c accept",
    "insert rule inet t c counter",
    "insert rule ip6 t c position 0 drop",
])
def test_insert_rule_round_trips(source):
    tree = parse_tree(source)
    command, = tree.find_data("insert_cmd")
    assert command.children[0].type == "RULE"
    ast, generated = assert_round_trip(source)
    statement, = ast.statements
    assert statement.kind == "command"
    assert statement.tokens[:2] == ["insert", "rule"]
    assert generated == source + "\n"


@pytest.mark.parametrize("source", [
    "insert",
    "insert rule",
    "insert rule inet t c",
    "insert table inet t",
    "insert chain inet t c",
    "insert element inet t s { 1 }",
    "insert ruleset",
])
def test_insert_rejects_incomplete_commands_and_other_targets(source):
    with pytest.raises(UnexpectedInput):
        parse(source)


def test_insert_and_delete_emit_in_a_command_file():
    source = "insert  rule inet t c accept; delete rule inet t c handle 7"
    ast, generated = assert_round_trip(source)
    assert [statement.tokens[:2] for statement in ast.statements] == [
        ["insert", "rule"],
        ["delete", "rule"],
    ]
    assert generated == "insert rule inet t c accept\n\ndelete rule inet t c handle 7\n"
