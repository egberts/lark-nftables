"""Parsing and native emission for the nft destroy keyword."""
import pytest
from lark.exceptions import UnexpectedInput

from nftables_lark import emit, parse, parse_tree
from helpers import assert_round_trip


@pytest.mark.parametrize("target, arguments", [
    ("table", "t"),
    ("table", "ip handle 0xff"),
    ("chain", "ip6 t c"),
    ("chain", "arp t handle 42"),
    ("rule", "bridge t c handle 42"),
    ("rule", "inet t.v2 c.v2 handle 18446744073709551615"),
    ("set", "t s"),
    ("set", "inet t handle 0x20"),
    ("map", "inet t m"),
    ("element", "inet t s $expired"),
    ("flowtable", "netdev t f"),
    ("flowtable", "inet t handle 12"),
    ("ct helper", "inet t h"),
    ("ct timeout", "inet t timer"),
    ("ct expectation", "inet t exp"),
    ("ct count", "inet t conn"),
    ("ct count", "inet t handle 20"),
])
def test_destroy_target_round_trips(target, arguments):
    source = f"destroy {target} {arguments}"
    ast, generated = assert_round_trip(source)
    statement, = ast.statements
    assert statement.kind == "command"
    command_tokens = ["destroy", *target.split()]
    assert statement.tokens[:len(command_tokens)] == command_tokens
    assert generated == source + "\n"


@pytest.mark.parametrize("target", ["counter", "quota", "limit", "secmark", "synproxy", "tunnel"])
@pytest.mark.parametrize("selector", ["object_name", "handle 20"])
def test_destroy_named_object_round_trips(target, selector):
    source = f"destroy {target} inet t {selector}"
    _, generated = assert_round_trip(source)
    assert generated == source + "\n"


@pytest.mark.parametrize("source, expected", [
    (
        'destroy flowtable inet t f { hook ingress priority $prio; '
        'devices = { "eth0", $other, }; counter; flags offload; }',
        'destroy flowtable inet t f {hook ingress priority $prio; '
        'devices = {"eth0", $other,}; counter; flags offload;}\n',
    ),
    (
        'destroy element inet t m { 1 comment "old" : jump c, 2 : drop }',
        'destroy element inet t m {1 comment "old":jump c, 2:drop}\n',
    ),
    (
        "destroy element inet t s { 192.0.2.1 . 80 timeout never, }",
        "destroy element inet t s {192.0.2.1 . 80 timeout never,}\n",
    ),
])
def test_destroy_blocks_emit_native_syntax(source, expected):
    _, generated = assert_round_trip(source)
    assert generated == expected


@pytest.mark.parametrize("source", [
    "destroy",
    "destroy ruleset",
    "destroy tables",
    "destroy table inet",
    "destroy table inet t {}",
    "destroy table inet t handle 8",
    "destroy chain inet t c {}",
    "destroy chain inet t handle 4 {}",
    "destroy map inet t handle 9",
    "destroy rule inet t c",
    "destroy rule inet t c position 2",
    "destroy rule inet t c handle -1",
    "destroy rule inet t c handle 18446744073709551616",
    "destroy rule inet t c handle 8 extra tokens accept",
    "destroy element inet t s",
    "destroy element inet t s {}",
    "destroy element inet t s { 1; 2 }",
    "destroy flowtable inet t handle 4 {}",
    "destroy flowtable inet t f { flags invalid; }",
    "destroy counter inet t c {}",
    "destroy ct helper inet t handle 1",
    "destroy ct timeout inet t handle 1",
    "destroy ct expectation inet t handle 1",
    "destroy ct count inet t c {}",
    "destroy ct state inet t c",
])
def test_destroy_rejects_invalid_arguments(source):
    with pytest.raises(UnexpectedInput):
        parse(source)


def test_destroy_command_boundaries_and_contextual_keyword():
    source = (
        "destroy table inet t; delete chain t c\n"
        "destroy set t s\n"
        'table inet t { chain c { ct event destroy accept } }'
    )
    ast, generated = assert_round_trip(source)
    assert [statement.tokens[0] for statement in ast.statements] == [
        "destroy", "delete", "destroy",
    ]
    assert ast.tables[0].chains[0].rules[0].tokens == ["ct", "event", "destroy", "accept"]
    assert emit(parse(generated)) == generated
    assert len(list(parse_tree(source).find_data("destroy_cmd"))) == 2
