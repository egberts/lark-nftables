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

def test_unknown_chain_option_rejected():
    with pytest.raises(UnexpectedInput):
        parse("table inet filter { chain input { totally_unknown syntax } }")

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
