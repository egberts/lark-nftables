"""Batch 16-10 DCCP header and option selector actions."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table


@pytest.mark.parametrize("spec,key,offset,bits,datatype", [
    ("dccp sport", "DCCPHDR_SPORT", 0, 16, "inet_service"),
    ("dccp dport", "DCCPHDR_DPORT", 16, 16, "inet_service"),
    ("dccp type", "DCCPHDR_TYPE", 67, 4, "dccp_pkttype"),
])
def test_dccp_header_fields(spec, key, offset, bits, datatype):
    source = "describe " + spec
    expr, = parse_modular(source, "dccp.nft").expressions
    assert expr.protocol == "proto_dccp"
    assert (expr.key, expr.offset, expr.bits, expr.datatype) == (key, offset, bits, datatype)
    assert (expr.byteorder, expr.is_raw) == ("big", False)
    assert expr.span.source_name == "dccp.nft"
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("type,kind", [
    (0, 0), (1, 1), (2, 2), (3, 3), (31, 3),
    (32, 32), (42, 42), (44, 44), (45, 45), (127, 45),
    (128, 128), (255, 128),
])
def test_dccp_option_descriptor_folding(type, kind):
    source = f"describe dccp option {type}"
    expr, = parse_modular(source).expressions
    assert (expr.type, expr.kind) == (type, kind)
    assert (expr.field, expr.offset, expr.bits) == ("DCCPOPT_FIELD_TYPE", 0, 8)
    assert (expr.datatype, expr.flags, expr.byteorder) == ("integer", 1, "big")
    assert source[expr.span.column - 1:expr.span.end_column - 1] == f"dccp option {type}"


@pytest.mark.parametrize("spelling,type", [("42", 42), ("052", 42), ("0x2a", 42)])
def test_dccp_option_numeric_spellings_and_span(spelling, type):
    source = "describe dccp option " + spelling
    expr, = parse_modular(source).expressions
    assert expr.type == type
    assert source[expr.span.column - 1:expr.span.end_column - 1] == "dccp option " + spelling


@pytest.mark.parametrize("spelling", ["256", "0x100"])
def test_dccp_option_type_limit_reports_header_token(spelling):
    text = "describe dccp option " + spelling
    with pytest.raises(SemanticError, match="value too large") as caught:
        parse_modular(text)
    span = caught.value.span
    assert text[span.column - 1:span.end_column - 1] == "dccp"


def test_dccp_option_invalid_unsigned_integer_reports_number():
    text = "describe dccp option 18446744073709551616"
    with pytest.raises(SemanticError, match="invalid unsigned integer") as caught:
        parse_modular(text)
    span = caught.value.span
    assert text[span.column - 1:span.end_column - 1] == "18446744073709551616"


@pytest.mark.parametrize("spec", [
    "dccp", "dccp option", "dccp option -1", "dccp option type",
    "dccp sport type", "dccp option 42 extra", "dccp type extra",
])
def test_invalid_dccp_selector_syntax(spec):
    with pytest.raises(UnexpectedInput):
        parse_modular("describe " + spec)


@pytest.mark.parametrize("tunnel,spec", [
    ("gre", "dccp option 42"),
    ("gretap", "dccp sport"),
    ("vxlan", "dccp type"),
    ("geneve", "dccp dport"),
])
def test_inner_dccp_headers_and_options(tunnel, spec):
    source = f"rule inet t c {tunnel} {spec} 1"
    expr, rhs = parse_modular(source).expressions
    assert rhs.value == "1"
    if " option " in spec:
        assert (expr.type, expr.kind, expr.field) == (42, 42, "DCCPOPT_FIELD_TYPE")
    else:
        assert expr.protocol == "proto_dccp"
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


def test_typeof_preserves_dccp_fields_and_option_presence():
    result = parse_modular(
        "map inet t m { typeof dccp sport . dccp type : dccp option 42 . dccp option 255; }")
    clause = result.declarations[0].value
    atoms = clause.key + clause.value
    assert [(atom.datatype, atom.bits, atom.byteorder) for atom in atoms] == [
        ("inet_service", 16, "big"), ("dccp_pkttype", 4, "big"),
        ("boolean", 1, None), ("boolean", 1, None),
    ]
    assert [atom.span for atom in atoms] == [expr.span for expr in result.expressions]
    assert atoms[0].selector.tokens == ("dccp", "sport")
    assert atoms[2].selector.tokens == ("dccp", "option", "42")
    assert [expr.type for expr in result.expressions if hasattr(expr, "type") and
            expr.__class__.__name__ == "DccpOptionExpression"] == [42, 255]


def test_dccp_statement_ownership_and_assignments():
    result = parse_modular(
        "rule ip t c dccp sport set 1234 dccp type 1 dccp option 42 exists accept")
    statements = result.rules[0].statements
    assert [stmt.kind for stmt in statements] == [
        "payload_stmt", "match_stmt", "match_stmt", "verdict_stmt"]
    assignment, type_match, option_match, _ = statements
    sport, value = assignment.expressions
    assert (sport.protocol, sport.key, value.value) == ("proto_dccp", "DCCPHDR_SPORT", "1234")
    assert (type_match.expressions[0].key, type_match.expressions[1].value) == (
        "DCCPHDR_TYPE", "1")
    assert (option_match.expressions[0].type, option_match.expressions[1].value) == (42, True)
    assert result.expressions[0] == sport


def test_included_dccp_selectors_and_emitter_round_trip(tmp_path):
    child = tmp_path / "dccp.nft"
    child.write_text(
        "jump { dccp sport set 1234 dccp option 42 exists accept; }")
    result = parse_modular('chain inet t c { include "dccp.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    assert result.expressions[0].span.source_name == str(child)
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    reparsed = parse_modular(emit(Document(tables=[table])))
    assert reparsed.rules[0].tokens == result.rules[0].tokens
    outer, = reparsed.rules[0].statements
    assert not outer.expressions
    assignment, match, _ = outer.rules[0].statements
    assert assignment.kind == "payload_stmt"
    assert assignment.expressions[0].key == "DCCPHDR_SPORT"
    assert match.expressions[0].type == 42


def test_included_dccp_option_errors_report_file(tmp_path):
    path = tmp_path / "bad.nft"
    path.write_text("rule t c dccp option 256 1")
    with pytest.raises(SemanticError, match="value too large") as caught:
        parse_modular('include "bad.nft";', resolve_includes=True, include_paths=[tmp_path])
    assert caught.value.span.source_name == str(path)
    assert path.read_text()[caught.value.span.column - 1:caught.value.span.end_column - 1] == "dccp"
