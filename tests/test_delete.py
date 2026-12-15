"""Parsing and native emission for the nft delete keyword."""
import pytest
from lark.exceptions import UnexpectedInput

from nftables_lark import parse, parse_tree
from nftables_lark.parser import build_parser

from helpers import assert_round_trip


@pytest.mark.parametrize("source", [
    "delete table t",
    "delete table ip handle 0xff",
    "delete chain ip6 t c",
    "delete chain arp t handle 42",
    'delete chain netdev t c { type filter hook ingress device "eth0" priority filter - 5; '
    'policy $policy; flags offload; comment old; accept; }',
    "delete rule bridge t c handle 42",
    "delete rule inet t.v2 c.v2 handle 18446744073709551615",
    "delete table handle 077",
    "delete set t s",
    "delete set inet t handle 0x20",
    "delete map inet t m",
    "delete map inet t handle 16",
    "delete element inet t s $expired",
    """delete element inet t s {\n        192.0.2.1 . 80 timeout 1h30m counter packets 1,
        192.0.2.2 . 81 timeout never last used never,
    }""",
    'delete element inet t m { 1 comment "old" : jump c, 2 : drop }',
    "delete flowtable inet t f",
    "delete flowtable inet t handle 12",
    'delete flowtable inet t f { hook ingress priority $priority; '
    'devices = { "eth0", $other, }; counter; flags offload; }',
    "delete ct helper inet t h",
    "delete ct timeout inet t timer",
    "delete ct expectation inet t exp",
    "delete ct count inet t conn",
    "delete ct count inet t handle 20",
    "delete element inet t s { 1 expires 1d2h ct count over 3 }",
])
def test_delete_target_round_trips(source):
    ast, _ = assert_round_trip(source)
    assert len(ast.statements) == 1
    assert ast.statements[0].kind == "command"
    assert ast.statements[0].tokens[0] == "delete"


@pytest.mark.parametrize("target", ["counter", "quota", "limit", "secmark", "synproxy", "tunnel"])
@pytest.mark.parametrize("selector", ["object_name", "handle 20"])
def test_delete_named_object_round_trips(target, selector):
    assert_round_trip(f"delete {target} inet t {selector}")


@pytest.mark.parametrize("source", [
    "delete",
    "delete ruleset",
    "delete tables",
    "delete table inet",
    "delete table inet t { }",
    "delete table inet t handle 9",
    "delete chain inet t handle 9 { }",
    "delete rule inet t c",
    "delete rule inet t c accept",
    "delete rule inet t c position 2",
    "delete rule inet t c handle -2",
    "delete rule inet t c handle 18446744073709551616",
    "delete rule inet t c handle 0x10000000000000000",
    "delete rule inet t c handle 09",
    "delete rule inet t c handle 0x",
    "delete rule inet t c handle name",
    "delete rule inet t c handle 2 extra tokens accept",
    "delete ct helper inet t handle 1",
    "delete ct timeout inet t timer { }",
    "delete ct expectation inet t handle 8",
    "delete ct state inet t x",
    "delete counter inet t c { }",
    "delete flowtable inet t handle 4 { }",
    "delete flowtable inet t f { comment old; }",
    "delete flowtable inet t f { flags invalid; }",
    "delete element inet t handle 10 { 1 }",
    "delete element inet t s",
    "delete element inet t s { }",
    "delete element inet t s { 1; 2 }",
    "delete element inet t s { 1 expires never }",
])
def test_delete_rejects_invalid_arguments(source):
    with pytest.raises(UnexpectedInput):
        parse(source)


def test_delete_dispatches_to_the_vendored_targets():
    parser = build_parser().parse_interactive("delete ")
    parser.exhaust_lexer()
    assert parser.accepts() == {
        "TABLE", "CHAIN", "RULE", "SET", "MAP", "ELEMENT", "FLOWTABLE",
        "COUNTER", "QUOTA", "CT", "LIMIT", "SECMARK", "SYNPROXY", "TUNNEL",
    }


def test_delete_rule_emits_native_syntax():
    source = "delete  rule inet t c handle 0x2a"
    command, = parse_tree(source).find_data("delete_cmd")
    assert command.children[0].type == "RULE"
    _, generated = assert_round_trip(source)
    assert generated == "delete rule inet t c handle 0x2a\n"


def test_delete_command_boundaries_and_rule_statements():
    ast, _ = assert_round_trip(
        "delete table inet t; delete chain t c\n"
        "table t { chain c { delete @set_name { 1 } } }"
    )
    assert len(ast.statements) == 2
    assert ast.tables[0].chains[0].rules[0].tokens[0] == "delete"
