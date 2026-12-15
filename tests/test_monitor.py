"""Parsing and native emission for the nft monitor keyword."""
import pytest
from lark.exceptions import UnexpectedInput

from helpers import assert_round_trip
from nftables_lark import parse, parse_tree


@pytest.mark.parametrize("event", ["", "new", "destroy"])
@pytest.mark.parametrize("target", ["", "tables", "chains", "sets", "rules", "elements", "ruleset", "trace"])
@pytest.mark.parametrize("markup", ["", "json", "vm json", "xml"])
def test_monitor_round_trips(event, target, markup):
    source = " ".join(word for word in ("monitor", event, target, markup) if word)
    tree = parse_tree(source)
    assert len(list(tree.find_data("monitor_cmd"))) == 1
    ast, generated = assert_round_trip(source)
    statement, = ast.statements
    assert statement.kind == "command"
    assert statement.tokens == source.split()
    assert generated == source + "\n"


@pytest.mark.parametrize("source", [
    "monitor add",
    "monitor delete",
    "monitor new destroy",
    "monitor table",
    "monitor maps",
    "monitor ip",
    "monitor rules inet",
    "monitor tables chains",
    "monitor json rules",
    "monitor rules new json",
    "monitor vm",
    "monitor vm xml",
    "monitor rules yaml",
    "monitor json extra tokens accept",
    'monitor json "output.json"',
])
def test_monitor_rejects_invalid_arguments(source):
    with pytest.raises(UnexpectedInput):
        parse(source)


def test_monitor_event_and_destroy_command_round_trip():
    source = "monitor  destroy rules json; destroy rule inet t c handle 9\nmonitor trace"
    _, generated = assert_round_trip(source)
    assert generated == "monitor destroy rules json\n\ndestroy rule inet t c handle 9\n\nmonitor trace\n"
