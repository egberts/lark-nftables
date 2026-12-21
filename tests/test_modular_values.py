"""Batch 15-02 core values on the numbered grammar path."""
import pytest

from nftables_lark import SemanticError, parse_modular


def test_symbol_values_and_set_names_are_distinct():
    result = parse_modular('rule ip t c iifname "lan" ip saddr @lan meta mark 0xff')
    iif, literal, address, ref, mark, number = result.expressions
    assert address.key == "IPHDR_SADDR"
    assert (iif.key, mark.key) == ("NFT_META_IIFNAME", "NFT_META_MARK")
    assert [(e.kind, e.value) for e in (literal, ref, number)] == [
        ("symbol", "lan"), ("set", "lan"), ("symbol", "255")]
    assert ref.span.column == 36


def test_integer_overflow_in_initializer():
    with pytest.raises(SemanticError, match="invalid unsigned integer"):
        parse_modular("define big = 18446744073709551616;")


@pytest.mark.parametrize("word", "ether ip ip6 vlan arp dnat snat ecn reset destroy original reply label last".split())
def test_keyword_symbols(word):
    _, value = parse_modular(f"rule ip t c meta mark {word}").expressions
    assert (value.kind, value.value) == ("symbol", word)


@pytest.mark.parametrize("word, expected", [("exists", True), ("missing", False)])
def test_boolean_constants(word, expected):
    _, value = parse_modular(f"rule ip t c meta mark {word}").expressions
    assert value.value is expected
    assert (value.kind, value.datatype, value.bits, value.byteorder) == ("constant", "boolean", 8, "host")


@pytest.mark.parametrize("word, code", [
    ("accept", 1), ("drop", 0), ("continue", -1), ("return", -5),
    ("jump last", -3), ("goto target", -4),
])
def test_verdict_and_chain_target(word, code):
    result = parse_modular(f"rule ip t c {word}", "verdict.nft")
    verdict, = result.expressions
    assert result.rules[0].statements[0].expressions == (verdict,)
    assert (verdict.name, verdict.code) == (word.split()[0], code)
    if " " in word:
        target = verdict.target
        assert target.value == word.split()[1]
        assert (target.datatype, target.bits, target.byteorder) == ("string", len(target.value) * 8, "host")
        assert target.span.source_name == "verdict.nft" and target.span.column == 18
    else:
        assert verdict.target is None


def test_forwarded_variables_and_verdict_target_keep_binding():
    result = parse_modular('define destination_name = "target"\nrule ip t c iifname $destination_name jump $destination_name')
    literal, _, use, verdict = result.expressions
    assert literal.value == "target"
    assert use.value is result.variables[0]
    assert verdict.target.value is result.variables[1]
    assert use.value.definition is verdict.target.value.definition


def test_set_reference_forwarding():
    result = parse_modular('define myset = @addresses\nrule ip t c add $myset { ip saddr }')
    name, use, address = result.expressions
    assert address.key == "IPHDR_SADDR"
    assert (name.kind, name.value) == ("set", "addresses")
    assert use.value is result.variables[0]


def test_statement_symbol_list():
    result = parse_modular('rule ip t c ct mark set ip,foo')
    assert [v.value for v in result.expressions] == ["ip", "foo"]


def test_nested_statement_owns_its_verdict():
    result = parse_modular('rule ip t c jump { drop; }')
    outer, = result.rules[0].statements
    assert outer.expressions == ()
    assert outer.rules[0].statements[0].expressions == result.expressions
    assert result.expressions[0].name == "drop"


def test_integer_symbols_round_trip_with_original_spelling():
    from nftables_lark import emit
    from nftables_lark.ast import Chain, Document, Table

    rule, = parse_modular('rule ip t c meta mark 017 jump dest').rules
    table = Table("ip", "t", chains=[Chain("c", rules=[rule])])
    result = parse_modular(emit(Document(tables=[table])))
    assert result.rules[0].tokens == rule.tokens
    _, number, verdict = result.expressions
    assert (number.value, verdict.target.value) == ("15", "dest")


@pytest.mark.parametrize("word", ["original", "reply", "label"])
def test_ct_context_keywords(word):
    result = parse_modular(f"rule ip t c ct direction {word}")
    selector, value = result.expressions
    assert selector.key == "NFT_CT_DIRECTION"
    assert (value.kind, value.value) == ("symbol", word)


def test_max_integer_is_an_untyped_decimal_symbol():
    value, = parse_modular("define big = 0xffffffffffffffff;").expressions
    assert value.value == str(2**64 - 1)
    assert value.datatype is None


def test_unknown_chain_variable_reports_identifier():
    with pytest.raises(SemanticError, match="unknown identifier") as error:
        parse_modular("rule ip t c goto $unknown")
    assert error.value.span.column == 19
