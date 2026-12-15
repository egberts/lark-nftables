"""Parsing and native emission for the nft export keyword."""
import pytest
from lark.exceptions import UnexpectedInput

from helpers import assert_round_trip
from nftables_lark import parse, parse_tree


@pytest.mark.parametrize("scope", ["", "ruleset "])
@pytest.mark.parametrize("markup", ["json", "vm json", "xml"])
def test_export_markup_round_trips(scope, markup):
    source = f"export {scope}{markup}"
    assert len(list(parse_tree(source).find_data("export_cmd"))) == 1
    ast, generated = assert_round_trip(source)
    statement, = ast.statements
    assert statement.kind == "command"
    assert statement.tokens == source.split()
    assert generated == source + "\n"


@pytest.mark.parametrize("source", [
    "export",
    "export ruleset",
    "export vm",
    "export ruleset vm",
    "export vm xml",
    "export table inet t",
    "export ruleset inet json",
    'export "json"',
    "export ruleset yaml",
    "export jsonx",
    'export json "output.json"',
    "export json extra tokens accept",
])
def test_export_rejects_invalid_arguments(source):
    with pytest.raises(UnexpectedInput):
        parse(source)


def test_export_formats_remain_usable_as_identifiers_elsewhere():
    source = "export  vm json; rename chain inet json xml vm\nexport ruleset json"
    _, generated = assert_round_trip(source)
    assert generated == "export vm json\n\nrename chain inet json xml vm\n\nexport ruleset json\n"
