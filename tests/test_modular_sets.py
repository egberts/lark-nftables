"""Batch 50-03 set literals, element mappings and lookup expressions."""
import pytest
from lark import Tree, UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import (
    ConcatExpression, MapExpression, MappingExpression, PrefixExpression, RangeExpression,
    SetElementExpression, SetExpression, SymbolRangeExpression, Verdict,
)


def element_command(literal):
    return parse_modular("add element inet t s " + literal, "sets.nft")


@pytest.mark.parametrize("literal,expected", [
    ("{ 80 }", ["80"]),
    ("{ 80, 443, 80, }", ["80", "443", "80"]),
    ("{\n1,\n2,\n3,\n}", ["1", "2", "3"]),
    ("{ 0x10, 010, 0 }", ["16", "8", "0"]),
])
def test_order_duplicates_and_trailing_comma(literal, expected):
    result = element_command(literal)
    value, = result.set_expressions
    assert isinstance(value, SetExpression)
    assert [e.key.value for e in value.elements] == expected
    assert all(isinstance(e, SetElementExpression) for e in value.elements)
    assert all(e.key is leaf for e, leaf in zip(value.elements, result.expressions, strict=True))
    assert value.span.source_name == "sets.nft"
    assert value.span.column == len("add element inet t s ") + 1
    assert value.span.end_line == literal.count("\n") + 1
    assert isinstance(result.set_blocks[0], Tree)


def test_nested_sets_wrap_members_without_flattening():
    result = element_command("{ { 1, 2 }, 3, { { 4 }, 5 } }")
    outer, first, last, inner = result.set_expressions
    a, b, c = outer.elements
    assert a.key is first and c.key is last and b.key.value == "3"
    assert last.elements[0].key is inner
    assert [e.key.value for e in first.elements] == ["1", "2"]
    assert inner.elements[0].key.value == "4"
    assert a.key_span == first.span


def test_set_definition_reference_and_literal_are_separate():
    result = parse_modular("define ports = { 80, 443 }\n"
                           "set inet t s { type inet_service; elements = $ports; }\n"
                           "add element inet t s { 8080 }")
    defined, added = result.set_expressions
    assert [e.key.value for e in defined.elements] == ["80", "443"]
    assert added.elements[0].key.value == "8080"
    assert result.set_blocks[0] is result.variables[0]


@pytest.mark.parametrize("length,expected", [("0", 0), ("24", 24), ("0x100000018", 24)])
def test_prefix_in_element_command(length, expected):
    result = element_command("{ 192.0.2.0/" + length + " }")
    key = result.set_expressions[0].elements[0].key
    assert isinstance(key, PrefixExpression)
    assert key.prefix is result.expressions[0] and key.prefix_len == expected


def test_prefix_overflow_is_checked_outside_rule():
    text = "add element inet t s { 192.0.2.0/18446744073709551616 }"
    with pytest.raises(SemanticError, match="invalid unsigned integer") as error:
        parse_modular(text, "sets.nft")
    span = error.value.span
    assert span.source_name == "sets.nft"
    assert text[span.column - 1:span.end_column - 1] == str(2**64)


def test_symbolic_and_computed_ranges():
    value, = element_command("{ 80-90, (1 | 2) - 7 }").set_expressions
    symbolic, computed = (e.key for e in value.elements)
    assert isinstance(symbolic, SymbolRangeExpression)
    assert (symbolic.left.value, symbolic.right.value) == ("80", "90")
    assert type(computed) is RangeExpression
    assert computed.left.op == "OP_OR" and computed.right.value == "7"


def test_mapping_retains_key_metadata_and_both_statement_lists():
    text = ("add element inet t s { 80 counter packets 2 timeout 1s last used 2s"
            " quota 3 bytes : jump web, * : drop }")
    result = parse_modular(text)
    first, fallback = result.set_expressions[0].elements
    assert isinstance(first.key, MappingExpression)
    assert first.key.key is result.expressions[0]
    assert isinstance(first.key.value, Verdict) and first.key.value.target.value == "web"
    assert first.options.data == "set_elem_expr_options"
    assert first.stateful == result.stateful
    counter, last, quota = first.stateful
    assert (counter.packets, last.used, quota.bytes) == (2, 2000, 3)
    assert first.key.span == first.span
    assert text[first.key_span.column - 1:first.key_span.end_column - 1] == "80"
    assert text[first.span.column - 1:first.span.end_column - 1].endswith("quota 3 bytes")
    assert fallback.key.key.kind == "wildcard" and fallback.key.value.name == "drop"
    assert not fallback.stateful and fallback.options is None


def test_concatenated_keys_and_values():
    value, = element_command("{ 1 . 2 : 3 . 4, 5 . 6 : 7 . 8 }").set_expressions
    assert [[p.value for p in e.key.key.parts] for e in value.elements] == [["1", "2"], ["5", "6"]]
    assert [[p.value for p in e.key.value.parts] for e in value.elements] == [["3", "4"], ["7", "8"]]


def test_lookup_concatenation_spans_and_entry_ownership():
    body = "ip saddr . tcp dport . meta mark map { 192.0.2.1 . 80 . 2 : 7, * : 0 } == 7"
    text = "rule inet t c " + body
    result = parse_modular(text)
    stmt, = result.rules[0].statements
    lookup = stmt.match.left
    assert isinstance(lookup, MapExpression) and isinstance(lookup.key, ConcatExpression)
    assert lookup.key.parts == stmt.expressions[:3]
    assert [text[s.column-1:s.end_column-1] for s in lookup.key.part_spans] == [
        "ip saddr", "tcp dport", ". meta mark"]
    assert lookup.mappings is result.set_expressions[0]
    assert len(lookup.mappings.elements[0].key.key.parts) == 3
    assert stmt.match.right.value == "7"


def test_named_map_and_inline_assignment():
    result = parse_modular("rule inet t c meta mark map @marks 3\n"
                           "rule inet t c ct mark set meta mark map { 1 : 2 }")
    named, inline = (rule.statements[0] for rule in result.rules)
    assert named.match.left.mappings is named.expressions[1]
    assert named.match.left.mappings.value == "marks"
    assert inline.statement_values[0].mappings is result.set_expressions[0]


@pytest.mark.parametrize("literal", ["{ }", "{ , 1 }", "{ 1 : }", "{ : 2 }", "{ 1 . }", "{ 1/ }"])
def test_invalid_members(literal):
    with pytest.raises(UnexpectedInput):
        element_command(literal)


def test_included_anonymous_set_round_trip(tmp_path):
    child = tmp_path / "inline.nft"
    child.write_text("jump { tcp dport { 22, 80-90, 443 } accept; }")
    result = parse_modular('chain inet t c { include "inline.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    outer, = result.rules[0].statements
    value = outer.rules[0].statements[0].match.right
    assert value is result.set_expressions[0] and not outer.expressions
    assert value.span.source_name == value.elements[1].key.span.source_name == str(child)
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    again = parse_modular(emit(Document(tables=[table])))
    low, middle, high = again.set_expressions[0].elements
    assert (low.key.value, middle.key.left.value, middle.key.right.value, high.key.value) == (
        "22", "80", "90", "443")


def test_definition_values_preserve_raw_binding_and_structured_literals():
    result = parse_modular("define net = 192.0.2.0/24\ndefine ports = 80-90\n"
                           "define choices = { 1, 2 }\nrule inet t c ip saddr $net")
    prefix, ports, choices = result.initializer_values
    assert isinstance(prefix, PrefixExpression) and prefix.prefix_len == 24
    assert isinstance(ports, SymbolRangeExpression)
    assert choices is result.set_expressions[0]
    assert result.variables[0].definition.initializer.data == "rhs_expr"


def test_definition_prefix_length_overflow():
    with pytest.raises(SemanticError, match="invalid unsigned integer") as error:
        parse_modular("define net = 192.0.2.0/18446744073709551616\n")
    assert error.value.span.column == len("define net = 192.0.2.0/") + 1
