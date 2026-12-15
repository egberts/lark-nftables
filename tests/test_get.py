"""Parsing and native emission for the nft get keyword."""
import pytest
from lark.exceptions import UnexpectedInput

from helpers import assert_round_trip
from nftables_lark import parse, parse_tree


@pytest.mark.parametrize("scope", ["", "arp ", "bridge ", "inet ", "ip ", "ip6 ", "netdev "])
def test_get_element_reference_round_trips(scope):
    source = f"get element {scope}t.v2 s.v2 $keys.v2"
    tree = parse_tree(source)
    assert len(list(tree.find_data("get_cmd"))) == 1
    ast, generated = assert_round_trip(source)
    statement, = ast.statements
    assert statement.kind == "command"
    assert statement.tokens[:2] == ["get", "element"]
    assert generated == source + "\n"


@pytest.mark.parametrize("selector", [
    "192.0.2.1",
    "2001:db8::/64",
    "192.0.2.1-192.0.2.10",
    "192.0.2.1 . 80, 192.0.2.2 . 443",
    "*",
    "$key",
    "42,",
    "1:accept, 2:drop",
    '1 timeout never comment "old":42',
])
def test_get_element_selectors_emit_native_syntax(selector):
    _, generated = assert_round_trip(f"get element inet t s {{ {selector} }}")
    assert generated == f"get element inet t s {{{selector}}}\n"


def test_get_element_multiline_list_round_trips():
    source = "get element inet t s {\n    192.0.2.1,\n    192.0.2.2,\n}"
    _, generated = assert_round_trip(source)
    assert generated.startswith("get element inet t s {")
    assert generated.rstrip().endswith("}")


@pytest.mark.parametrize("source", [
    "get",
    "get ruleset",
    "get table inet t",
    "get chain inet t c",
    "get set inet t s",
    "get map inet t m",
    "get rule inet t c handle 2",
    "get elements inet t s { 1 }",
    "get element inet t",
    "get element inet t s",
    "get element inet t handle 1 { 2 }",
    "get element inet t s 1",
    "get element inet t s {}",
    "get element inet t s { 1 2 }",
    "get element inet t s { 1; 2 }",
    "get element inet t s { 1,, 2 }",
    "get element inet t s $",
    "get element inet t s { 1 } extra tokens accept",
    "get element inet t s $keys list ruleset",
])
def test_get_rejects_invalid_arguments(source):
    with pytest.raises(UnexpectedInput):
        parse(source)


def test_get_emits_native_syntax_in_a_command_file():
    source = (
        "get  element t m { 80, 443 }; list map t m\n"
        "reset element t s { 2 }\n"
        "get element t s $keys"
    )
    ast, generated = assert_round_trip(source)
    assert [statement.tokens[0] for statement in ast.statements] == [
        "get", "list", "reset", "get",
    ]
    assert generated == (
        "get element t m {80, 443}\n\n"
        "list map t m\n\n"
        "reset element t s {2}\n\n"
        "get element t s $keys\n"
    )
