"""Tests for the Bison state-1 top-level first-token detector."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from nftables_lark import parse
from nftables_lark.first_tokens import (
    COMMON_BLOCK_KEYWORDS,
    EXPLICIT_COMMAND_KEYWORDS,
    FAMILY_KEYWORDS,
    FIRST_TOKEN_KEYWORDS,
    IDENTIFIER_LOOKAHEADS,
    IMPLICIT_COMMAND_KEYWORDS,
    KIND_COMMON_BLOCK,
    KIND_EXPLICIT_COMMAND,
    KIND_FAMILY,
    KIND_IDENTIFIER,
    KIND_IMPLICIT_COMMAND,
    KIND_SEPARATOR,
    SEPARATOR_KEYWORDS,
    classify_first_token,
    first_statement_tokens,
    first_token,
    iter_first_tokens,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MAIN = REPO_ROOT / "main.py"
FIRST_TOKENS_TOOL = REPO_ROOT / "tools" / "first_tokens.py"

# Every literal token leaving Bison state 1, with one minimal line that is
# accepted by the Lark grammar.  ``newline`` and ``semicolon`` are separators
# and are covered by the scanner tests.
FIRST_TOKEN_LINES = {
    "include": 'include "x.nft"',
    "define": "define x = 1",
    "redefine": "redefine x = 2",
    "undefine": "undefine x",
    "synproxy": "synproxy inet t s mss 1460",
    "table": "table inet t",
    "chain": "chain inet t c",
    "rule": "rule inet t c accept",
    "set": "set inet t s { type ipv4_addr; }",
    "element": "element inet t s { 1.2.3.4 }",
    "map": "map inet t m { type ipv4_addr : verdict; }",
    "flowtable": (
        "flowtable inet t f { hook ingress priority 0; devices = { eth0 }; }"
    ),
    "inet": "inet t c accept",
    "netdev": "netdev t c accept",
    "add": "add table inet t",
    "replace": "replace table inet t",
    "create": "create table inet t",
    "insert": "insert rule inet t c accept",
    "delete": "delete table inet t",
    "get": "get element inet t s { 1.2.3.4 }",
    "list": "list ruleset",
    "reset": "reset counters",
    "flush": "flush ruleset",
    "rename": "rename chain inet t c c2",
    "describe": "describe table inet t",
    "import": "import ruleset",
    "export": "export ruleset",
    "destroy": "destroy table inet t",
    "monitor": "monitor",
    "bridge": "bridge t c accept",
    "arp": "arp t c accept",
    "ip": "ip t c accept",
    "ip6": "ip6 t c accept",
    "ct": "ct helper inet t h",
    "counter": "counter inet t c",
    "limit": "limit inet t l",
    "quota": "quota inet t q",
    "secmark": 'secmark inet t s "x"',
}


def test_keyword_sets_match_bison_state_1():
    """The runtime sets must match doc/nftables-tokens-first-level.dot."""
    completed = subprocess.run(
        [sys.executable, str(FIRST_TOKENS_TOOL), "--check"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr


def test_keyword_sets_are_partitioned():
    groups = (
        SEPARATOR_KEYWORDS,
        COMMON_BLOCK_KEYWORDS,
        EXPLICIT_COMMAND_KEYWORDS,
        IMPLICIT_COMMAND_KEYWORDS,
        FAMILY_KEYWORDS,
    )
    assert set().union(*groups) == FIRST_TOKEN_KEYWORDS
    for index, group in enumerate(groups):
        for other in groups[index + 1 :]:
            assert not group & other
    assert IDENTIFIER_LOOKAHEADS == {"string", "last"}


@pytest.mark.parametrize("value", sorted(FIRST_TOKEN_LINES))
def test_literal_first_token_parses(value):
    parse(FIRST_TOKEN_LINES[value])


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("newline", KIND_SEPARATOR),
        ("semicolon", KIND_SEPARATOR),
        ("include", KIND_COMMON_BLOCK),
        ("redefine", KIND_COMMON_BLOCK),
        ("add", KIND_EXPLICIT_COMMAND),
        ("destroy", KIND_EXPLICIT_COMMAND),
        ("table", KIND_IMPLICIT_COMMAND),
        ("ct", KIND_IMPLICIT_COMMAND),
        ("inet", KIND_FAMILY),
        ("ip6", KIND_FAMILY),
    ],
)
def test_keyword_classification(value, expected):
    assert classify_first_token(value) == expected


def test_keyword_remains_an_identifier_in_other_positions():
    # In nft, keywords are contextual: "table" can also name a table.
    assert classify_first_token("my_table", is_identifier=True) == KIND_IDENTIFIER


def test_arbitrary_identifier_can_start_a_shorthand_rule():
    detected = first_token("filter input accept")
    assert detected is not None
    assert detected.kind == KIND_IDENTIFIER
    assert detected.value == "filter"


def test_scanner_ignores_comments_strings_and_nested_blocks():
    source = """\
# table comment, not a statement
table inet filter {
    chain input {
        ip daddr 1.2.3.4 accept
        comment "set add delete"
    }
}
define message = "table chain rule"
include "ruleset.nft"
"""
    assert [token.value for token in first_statement_tokens(source)] == [
        "table",
        "define",
        "include",
    ]


def test_scanner_handles_semicolons_and_continuations():
    source = "define x = 1; table inet t; \\\n  include \"x.nft\"\n"
    assert [token.value for token in first_statement_tokens(source)] == [
        "define",
        "table",
        "include",
    ]


def test_separators_are_optional():
    values = [token.value for token in iter_first_tokens("table t\n")]
    assert values[0] == "table"
    assert "newline" in values
    assert "newline" not in [token.value for token in first_statement_tokens("table t\n")]


def test_cli_first_tokens_mode():
    completed = subprocess.run(
        [sys.executable, str(MAIN), "-", "--first-tokens"],
        input="table inet t\ninet t c accept\n",
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    lines = completed.stdout.splitlines()
    assert lines == [
        "1:1\timplicit_command\ttable",
        "2:1\tfamily\tinet",
    ]


def test_cli_first_tokens_json_mode():
    completed = subprocess.run(
        [sys.executable, str(MAIN), "-", "--first-tokens", "--json"],
        input="table inet t\nunknown thing\n",
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["source_name"] == "<stdin>"
    assert [entry["kind"] for entry in payload["first_tokens"]] == [
        KIND_IMPLICIT_COMMAND,
        KIND_IDENTIFIER,
    ]
