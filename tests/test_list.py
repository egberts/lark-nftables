"""Parsing and native emission for the nft list keyword."""
import pytest
from lark.exceptions import UnexpectedInput

from helpers import assert_round_trip
from nftables_lark import parse, parse_tree


@pytest.mark.parametrize("target", [
    "chain", "set", "counter", "quota", "limit", "secmark", "synproxy",
    "meter", "flow table", "flowtable", "map", "tunnel",
    "ct helper", "ct timeout", "ct expectation", "ct count",
])
@pytest.mark.parametrize("reference", ["t item", "inet t.v2 item.v2"])
def test_list_named_target_round_trips(target, reference):
    source = f"list {target} {reference}"
    _, generated = assert_round_trip(source)
    assert generated == source + "\n"


@pytest.mark.parametrize("target", [
    "chains", "sets", "counters", "quotas", "limits", "secmarks", "synproxys",
    "flowtables", "maps", "tunnels", "ct counts",
])
@pytest.mark.parametrize("scope", ["", " ip6", " t", " inet t", " table t", " table inet t"])
def test_list_collection_round_trips(target, scope):
    source = f"list {target}{scope}"
    _, generated = assert_round_trip(source)
    assert generated == source + "\n"


@pytest.mark.parametrize("target", ["tables", "ruleset", "meters", "flow tables", "hooks"])
@pytest.mark.parametrize("family", ["", " arp", " bridge", " inet", " ip", " ip6", " netdev"])
def test_list_family_scope_round_trips(target, family):
    source = f"list {target}{family}"
    _, generated = assert_round_trip(source)
    assert generated == source + "\n"


@pytest.mark.parametrize("arguments", [
    "table t",
    "table inet t.v2",
    "hooks device eth0",
    "hooks netdev device eth0.100",
    "ct helpers table inet t",
    "ct timeout table t",
    "ct expectation table bridge t",
])
def test_list_table_and_device_selectors_round_trip(arguments):
    source = f"list {arguments}"
    tree = parse_tree(source)
    assert len(list(tree.find_data("list_cmd"))) == 1
    ast, generated = assert_round_trip(source)
    statement, = ast.statements
    assert statement.kind == "command"
    assert statement.tokens == source.split()
    assert generated == source + "\n"


@pytest.mark.parametrize("source", [
    "list",
    "list table",
    "list table inet",
    "list table inet t handle 2",
    "list table inet t { }",
    "list chain inet t",
    "list chain inet t c { }",
    "list rule inet t c handle 1",
    "list element inet t s { 1 }",
    "list tables inet t",
    "list ruleset table inet t",
    "list sets table inet",
    "list counters inet t unexpected tokens",
    "list meter inet t",
    "list meters table inet t",
    "list flow",
    "list flow tables inet t",
    "list flowtables inet t unexpected tokens",
    "list ct",
    "list ct helper inet t",
    "list ct helpers inet t",
    "list ct helpers table inet",
    "list ct timeouts table inet t",
    "list ct expectations table inet t",
    "list ct count table inet t",
    "list hooks device",
    'list hooks inet device "eth0"',
    "list hooks table inet t",
])
def test_list_rejects_invalid_arguments(source):
    with pytest.raises(UnexpectedInput):
        parse(source)


def test_list_emits_native_syntax_in_a_command_file():
    source = (
        "# command-file comment\n"
        "list  chains table inet t; list hooks netdev device eth0.100\n"
        "delete table inet t\n"
        "table inet list { chain hooks { accept } }\n"
        "list ct timeout table inet list"
    )
    ast, generated = assert_round_trip(source)
    assert [statement.tokens[:2] for statement in ast.statements] == [
        ["list", "chains"], ["list", "hooks"], ["delete", "table"], ["list", "ct"],
    ]
    assert ast.tables[0].name == "list"
    assert ast.tables[0].chains[0].name == "hooks"
    assert generated == (
        "list chains table inet t\n\n"
        "list hooks netdev device eth0.100\n\n"
        "delete table inet t\n\n"
        "table inet list {\n"
        "    chain hooks {\n"
        "        accept\n"
        "    }\n"
        "}\n\n"
        "list ct timeout table inet list\n"
    )
