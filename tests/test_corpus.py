"""Round-trip tests for the curated syntax corpus.

``syntax_corpus.json`` is the 79-snippet corpus used while expanding the
grammar.  Each snippet exercises one construct group.  The tests assert only
syntax acceptance and AST/emitter stability; semantic validity is a separate
concern (see ``test_nft_fidelity.py``).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from nftables_lark import emit, parse

from helpers import assert_round_trip

CORPUS_PATH = Path(__file__).with_name("syntax_corpus.json")
CORPUS = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", sorted(CORPUS))
def test_corpus_snippet_round_trips(name):
    source = CORPUS[name]
    ast, generated = assert_round_trip(source)
    if source.strip():
        assert generated.strip()
        assert ast.tables or ast.statements
    else:
        assert not ast.tables
        assert not ast.statements
        assert generated == ""


def test_corpus_is_not_vacuous():
    # Guard against accidentally shipping an empty corpus file.
    assert len(CORPUS) >= 70
    assert all(isinstance(source, str) for source in CORPUS.values())
