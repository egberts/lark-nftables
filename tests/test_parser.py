from pathlib import Path
import pytest
from lark.exceptions import UnexpectedInput
from nftables_lark import parse, parse_tree, emit

SAMPLE = Path(__file__).with_name("sample.nft").read_text()

def test_sample_parses_to_ast():
    ast = parse(SAMPLE)
    assert len(ast.tables) == 1
    table = ast.tables[0]
    assert (table.family, table.name) == ("inet", "filter")
    chain = table.chains[0]
    assert chain.name == "input"
    assert [o.kind for o in chain.options] == ["type", "policy"]
    assert len(chain.rules) == 3
    assert chain.rules[0].tokens == ["iifname", '"lo"', "accept"]

def test_tree_retains_bison_production_names():
    tree = parse_tree(SAMPLE)
    assert tree.data == "input"
    assert "table_cmd" in tree.pretty()
    assert "table_block" in tree.pretty()
    assert "chain_decl" in tree.pretty()
    assert "rule" in tree.pretty()

def test_emit_reparses():
    generated = emit(parse(SAMPLE))
    reparsed = parse(generated)
    assert reparsed.tables[0].chains[0].rules[1].tokens == [
        "ct", "state", "established", ",", "related", "accept"
    ]


def test_rule_comments_stay_with_rules_in_blocks_and_commands():
    source = '''table inet t {
    chain c {
        comment "chain comment";
        accept comment "rule comment";
    }
}
add rule inet t c drop comment "command rule comment"
'''
    ast = parse(emit(parse(source)))
    chain = ast.tables[0].chains[0]
    assert [option.tokens for option in chain.options] == [["comment", '"chain comment"']]
    assert chain.rules[0].tokens == ["accept", "comment", '"rule comment"']
    assert ast.statements[0].tokens[-3:] == ["drop", "comment", '"command rule comment"']


def test_unquoted_log_prefix_and_rule_comment_round_trip():
    source = "add rule inet t c log prefix ingress counter drop comment ingress\n"
    tokens = ["log", "prefix", "ingress", "counter", "drop", "comment", "ingress"]
    ast = parse(source)
    assert ast.statements[0].tokens[-len(tokens):] == tokens
    assert emit(ast) == source


def test_unknown_match_is_accepted_but_not_validated():
    # Phase 3 deliberately separates syntax acceptance from semantic
    # validation.  An unknown match is preserved as a generic relational
    # expression rather than rejected by the grammar.
    ast = parse("table inet filter { chain input { totally_unknown syntax } }")
    assert ast.tables[0].chains[0].rules[0].tokens == [
        "totally_unknown", "syntax"
    ]
    parse(emit(ast))


def test_structurally_invalid_input_is_rejected():
    with pytest.raises(UnexpectedInput):
        parse("table inet filter { chain input {")
    with pytest.raises(UnexpectedInput):
        parse("table inet filter { chain input { %%% } }")

def test_set_and_map_blocks_round_trip():
    source = '''table inet filter {
 set trusted { type ipv4_addr; flags interval; }
 map ports { type inet_service : verdict; }
}
'''
    ast = parse(source)
    assert [(x.kind, x.name) for x in ast.tables[0].sets] == [
        ("set", "trusted"), ("map", "ports")
    ]
    generated = emit(ast)
    assert "type inet_service : verdict;" in generated
    parse(generated)
