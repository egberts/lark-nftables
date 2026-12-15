"""Parsing and native emission for the nft reset keyword."""
import pytest
from lark.exceptions import UnexpectedInput

from helpers import assert_round_trip
from nftables_lark import parse, parse_tree


@pytest.mark.parametrize("target", ["counters", "quotas", "rules"])
@pytest.mark.parametrize("scope", [
    "", " arp", " bridge", " inet", " ip", " ip6", " netdev",
    " t", " inet t.v2", " table t", " table inet t",
])
def test_reset_collection_round_trips(target, scope):
    source = f"reset {target}{scope}"
    _, generated = assert_round_trip(source)
    assert generated == source + "\n"


@pytest.mark.parametrize("target", ["counter", "quota", "set", "map"])
@pytest.mark.parametrize("reference", ["t item", "inet t.v2 item.v2"])
def test_reset_named_target_round_trips(target, reference):
    source = f"reset {target} {reference}"
    _, generated = assert_round_trip(source)
    assert generated == source + "\n"


@pytest.mark.parametrize("arguments", [
    "rules t c",
    "rules ip6 t c",
    "rules chain t c",
    "rules chain inet t.v2 c.v2",
    "rule t c handle 7",
    "rule inet t c handle 0x2a",
    "rule ip6 t c handle 077",
    "rule bridge t c handle 18446744073709551615",
    "element t s $keys",
    "element inet t.v2 s.v2 $keys.v2",
])
def test_reset_chain_rule_and_element_selectors_round_trip(arguments):
    source = f"reset {arguments}"
    assert len(list(parse_tree(source).find_data("reset_cmd"))) == 1
    ast, generated = assert_round_trip(source)
    statement, = ast.statements
    assert statement.kind == "command"
    assert statement.tokens[:2] == ["reset", arguments.split()[0]]
    assert generated == source + "\n"


@pytest.mark.parametrize("source, expected", [
    (
        "reset element inet t s { 192.0.2.0/24, 198.51.100.21 }",
        "reset element inet t s {192.0.2.0/24, 198.51.100.21}\n",
    ),
    (
        "reset element inet t s { 192.0.2.1 . 80 timeout never, }",
        "reset element inet t s {192.0.2.1 . 80 timeout never,}\n",
    ),
    (
        'reset element ip t m { 1 comment "old" : 42 }',
        'reset element ip t m {1 comment "old":42}\n',
    ),
])
def test_reset_element_lists_emit_native_syntax(source, expected):
    _, generated = assert_round_trip(source)
    assert generated == expected


@pytest.mark.parametrize("source", [
    "reset",
    "reset ruleset",
    "reset table inet t",
    "reset chain inet t c",
    "reset ct count inet t c",
    "reset counter inet t",
    "reset counter inet t handle 2",
    "reset quota inet t q { }",
    "reset counters table inet",
    "reset quotas chain inet t c",
    "reset rules chain inet t",
    "reset rules table inet t c",
    "reset rules inet t c unexpected tokens",
    "reset rule inet t c",
    "reset rule inet t c position 3",
    "reset rule inet t c handle -3",
    "reset rule inet t c handle 09",
    "reset rule inet t c handle 18446744073709551616",
    "reset rule inet t c handle 1 extra tokens accept",
    "reset rule inet t c accept",
    "reset element inet t s",
    "reset element inet t handle 2 { 1 }",
    "reset element inet t s { }",
    "reset element inet t s { 1; 2 }",
    "reset map inet t m { }",
    "reset set inet t s { }",
])
def test_reset_rejects_invalid_arguments(source):
    with pytest.raises(UnexpectedInput):
        parse(source)


def test_reset_emits_native_syntax_in_a_command_file():
    source = (
        "reset  rules chain inet t c; list counters inet\n"
        "define word = reset\n"
        "table inet reset { chain rules { accept } }\n"
        "reset rule inet t c handle 9"
    )
    ast, generated = assert_round_trip(source)
    assert [statement.tokens[0] for statement in ast.statements] == [
        "reset", "list", "define", "reset",
    ]
    assert ast.tables[0].name == "reset"
    assert ast.tables[0].chains[0].name == "rules"
    assert generated == (
        "reset rules chain inet t c\n\n"
        "list counters inet\n\n"
        "define word = reset\n\n"
        "table inet reset {\n"
        "    chain rules {\n"
        "        accept\n"
        "    }\n"
        "}\n\n"
        "reset rule inet t c handle 9\n"
    )
