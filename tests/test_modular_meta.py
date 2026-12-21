"""Batch 16-02 initializers and packet metadata."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, parse_modular


@pytest.mark.parametrize("word,key,datatype,bits,order", [
    ("length", "LEN", "integer", 32, "host"),
    ("protocol", "PROTOCOL", "ether_type", 16, "big"),
    ("priority", "PRIORITY", "tc_handle", 32, "host"),
    ("random", "PRANDOM", "integer", 32, "big"),
    ("secmark", "SECMARK", "integer", 32, "host"),
    ("nfproto", "NFPROTO", "nf_proto", 8, "host"),
    ("l4proto", "L4PROTO", "inet_proto", 8, "host"),
    ("iifkind", "IIFKIND", "ifname", 128, "host"),
    ("oifkind", "OIFKIND", "ifname", 128, "host"),
    ("ibrpvid", "BRI_IIFPVID", "integer", 16, "host"),
    ("ibrvproto", "BRI_IIFVPROTO", "ether_type", 16, "big"),
    ("sdif", "SDIF", "iface_index", 32, "host"),
    ("sdifname", "SDIFNAME", "ifname", 128, "host"),
    ("broute", "BRI_BROUTE", "integer", 1, "host"),
    ("ibrhwaddr", "BRI_IIFHWADDR", "ether_addr", 48, "big"),
])
def test_qualified_key(word, key, datatype, bits, order):
    result = parse_modular(f"rule bridge t c meta {word} 1", "meta.nft")
    selector, rhs = result.expressions
    assert selector.key == "NFT_META_" + key
    assert selector.qualified and selector.spelling == word
    assert (selector.datatype, selector.bits, selector.byteorder) == (datatype, bits, order)
    assert selector.span.source_name == "meta.nft" and selector.span.column == 17
    assert result.rules[0].statements[0].expressions == (selector, rhs)


@pytest.mark.parametrize("spelling,expected", [
    ("-1", -1), ("- 010", -8), ("-0x80000000", -2147483648),
    ("-2147483649", 2147483647), ("-4294967296", 0), ("-0xffffffffffffffff", 1),
])
def test_negative_initializer_narrows_to_signed_int32(spelling, expected):
    result = parse_modular(f"define x = {spelling}; rule t c queue num $x")
    value, ref = result.expressions
    assert (value.kind, value.value) == ("constant", expected)
    assert (value.datatype, value.bits, value.byteorder) == ("integer", 32, "host")
    assert ref.value.definition.initializer is value
    assert value.span.column == 12 and value.span.end_column == 12 + len(spelling)


def test_empty_set_initializer_survives_redefinition():
    result = parse_modular('''define pool = {}
add element t s $pool
redefine pool = -2
rule t c queue num $pool''')
    empty, use, negative, second = result.expressions
    assert (empty.kind, empty.value) == ("set", ())
    assert use.value.definition.initializer is empty
    assert use.value.definition.tokens == ("{", "}")
    assert second.value.definition.initializer is negative
    assert negative.value == -2


@pytest.mark.parametrize("rhs,kind", [("123", "rhs_expr"), ("one,two", "list_rhs_expr")])
def test_other_initializers_forward_their_original_tree(rhs, kind):
    result = parse_modular(f"define x = {rhs}; rule t c queue num $x")
    assert result.variables[0].definition.initializer.data == kind
    assert result.expressions[-1].value is result.variables[0]


def test_negative_initializer_checks_unsigned_token_before_narrowing():
    with pytest.raises(SemanticError, match="invalid unsigned integer") as caught:
        parse_modular("define x = -18446744073709551616;")
    assert caught.value.span.column == 13


@pytest.mark.parametrize("bad", ["define x = -;", "define x = -foo;", "rule t c meta bogus 1"])
def test_nearby_invalid_forms(bad):
    with pytest.raises(UnexpectedInput):
        parse_modular(bad)


@pytest.mark.parametrize("word,key", [("mark", "MARK"), ("iifname", "IIFNAME"),
                                      ("ibriport", "BRI_IIFNAME")])
def test_meta_prefix_preserves_key_identity(word, key):
    explicit, _, bare, _ = parse_modular(f"rule t c meta {word} 1 {word} 2").expressions
    assert explicit.key == bare.key == "NFT_META_" + key
    assert explicit.qualified and not bare.qualified
    assert explicit.datatype == bare.datatype


def test_typeof_and_rule_share_metadata_templates():
    result = parse_modular("set t s { typeof meta random . meta ibrhwaddr; }")
    assert len(result.expressions) == 2
    for atom, expr in zip(result.declarations[0].value.key, result.expressions):
        assert (atom.datatype, atom.bits, atom.byteorder) == (expr.datatype, expr.bits, expr.byteorder)


@pytest.mark.parametrize("text,key", [
    ("meta priority set 1", "NFT_META_PRIORITY"), ("mark set 2", "NFT_META_MARK"),
    ("meta mark set 3", "NFT_META_MARK"), ("notrack", None), ("flow add @ft", None),
])
def test_meta_statement_target(text, key):
    rule, = parse_modular(f"rule t c {text}").rules
    assert rule.statements[0].meta_key == key


def test_anonymous_chain_meta_selector_round_trip():
    from nftables_lark import emit
    from nftables_lark.ast import Chain, Document, Table

    rule, = parse_modular("rule ip t c jump { meta length 128 accept; }").rules
    table = Table("ip", "t", chains=[Chain("c", rules=[rule])])
    result = parse_modular(emit(Document(tables=[table])))
    outer, = result.rules[0].statements
    assert not outer.expressions
    selector, value = outer.rules[0].statements[0].expressions
    assert selector.key == "NFT_META_LEN" and value.value == "128"


def test_qualified_only_word_outside_meta_is_a_symbol():
    word, number = parse_modular("rule t c ibrpvid 1").expressions
    assert (word.kind, word.value, number.value) == ("symbol", "ibrpvid", "1")
