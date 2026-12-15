"""Parsing and native emission for the nft import keyword."""
import pytest
from lark.exceptions import UnexpectedInput

from helpers import assert_round_trip
from nftables_lark import parse, parse_tree


@pytest.mark.parametrize("scope", ["", "ruleset "])
@pytest.mark.parametrize("markup", ["json", "vm json", "xml"])
def test_import_markup_round_trips(scope, markup):
    source = f"import {scope}{markup}"
    assert len(list(parse_tree(source).find_data("import_cmd"))) == 1
    ast, generated = assert_round_trip(source)
    statement, = ast.statements
    assert statement.kind == "command"
    assert statement.tokens == source.split()
    assert generated == source + "\n"


@pytest.mark.parametrize("source", [
    "import",
    "import ruleset",
    "import vm",
    "import ruleset vm",
    "import vm xml",
    "import table inet t",
    "import ruleset inet json",
    'import "json"',
    "import ruleset yaml",
    "import jsonx",
    'import json "input.json"',
    "import json extra tokens accept",
])
def test_import_rejects_invalid_arguments(source):
    with pytest.raises(UnexpectedInput):
        parse(source)


def test_import_emits_native_syntax_in_a_command_file():
    source = "import  ruleset vm json; export json\nimport xml"
    _, generated = assert_round_trip(source)
    assert generated == "import ruleset vm json\n\nexport json\n\nimport xml\n"
