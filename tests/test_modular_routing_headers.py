"""Batch 16-12 transport and IPv6 extension header projections."""
import pytest
from lark import UnexpectedInput

from nftables_lark import emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import HeaderExpression, SemanticError


@pytest.mark.parametrize("spec,protocol,key,offset,bits,datatype", [
    ("th sport", "proto_th", "THDR_SPORT", 0, 16, "inet_service"),
    ("th dport", "proto_th", "THDR_DPORT", 16, 16, "inet_service"),
    ("hbh nexthdr", "exthdr_hbh", "HBHHDR_NEXTHDR", 0, 8, "inet_proto"),
    ("hbh hdrlength", "exthdr_hbh", "HBHHDR_HDRLENGTH", 8, 8, "integer"),
    ("rt nexthdr", "exthdr_rt", "RTHDR_NEXTHDR", 0, 8, "inet_proto"),
    ("rt hdrlength", "exthdr_rt", "RTHDR_HDRLENGTH", 8, 8, "integer"),
    ("rt type", "exthdr_rt", "RTHDR_TYPE", 16, 8, "integer"),
    ("rt seg-left", "exthdr_rt", "RTHDR_SEG_LEFT", 24, 8, "integer"),
    ("rt0 addr[0]", "exthdr_rt0", "RT0HDR_RESERVED", 32, 8, "integer"),
    ("rt0 addr[257]", "exthdr_rt0", "RT0HDR_ADDR_1", 64, 128, "ipv6_addr"),
    ("rt0 addr[1]", "exthdr_rt0", "RT0HDR_ADDR_1", 64, 128, "ipv6_addr"),
    ("rt0 addr[0x2]", "exthdr_rt0", "RT0HDR_ADDR_1 + 1", 192, 128, "ipv6_addr"),
    ("rt2 addr", "exthdr_rt2", "RT2HDR_ADDR", 64, 128, "ipv6_addr"),
])
def test_transport_and_extension_fields(spec, protocol, key, offset, bits, datatype):
    text = "describe " + spec
    expr, = parse_modular(text, "headers.nft").expressions
    assert isinstance(expr, HeaderExpression)
    assert (expr.protocol, expr.key, expr.offset, expr.bits) == (protocol, key, offset, bits)
    assert (expr.datatype, expr.byteorder, expr.is_raw) == (datatype, "big", protocol == "proto_th")
    assert expr.span.source_name == "headers.nft"
    assert text[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("index", ["3", "0xff"])
def test_rt0_index_error(index):
    text = f"describe rt0 addr[{index}]"
    with pytest.raises(SemanticError, match="address index") as error:
        parse_modular(text)
    span = error.value.span
    assert text[span.column - 1:span.end_column - 1] == index


@pytest.mark.parametrize("spec", ["th type", "hbh type", "rt0 addr", "rt2 addr[1]"])
def test_invalid_extension_fields(spec):
    with pytest.raises(UnexpectedInput):
        parse_modular("describe " + spec)


def test_extension_typeof_and_transport():
    result = parse_modular("map inet t m { typeof th sport . hbh nexthdr : rt0 addr[2] . rt type; }")
    clause = result.declarations[0].value
    atoms = clause.key + clause.value
    assert [(a.datatype, a.bits) for a in atoms] == [
        ("inet_service", 16), ("inet_proto", 8), ("ipv6_addr", 128), ("integer", 8)]
    assert [a.span for a in atoms] == [e.span for e in result.expressions]


def test_sctp_transport_and_routing_rule_ownership():
    result = parse_modular("rule inet t c th sport 80 rt type 0 sctp chunk init exists accept")
    port, route, chunk, _ = result.rules[0].statements
    assert port.expressions[0].is_raw
    assert route.expressions[0].key == "RTHDR_TYPE"
    assert (chunk.expressions[0].type, chunk.expressions[0].flags) == (1, 1)


def test_included_extension_header_round_trip(tmp_path):
    child = tmp_path / "routing.nft"
    child.write_text("jump { th dport 80 rt seg-left 1 accept; }")
    result = parse_modular('chain inet t c { include "routing.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    headers = [e for e in result.expressions if isinstance(e, HeaderExpression)]
    assert [e.span.source_name for e in headers] == [str(child), str(child)]
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    reparsed = parse_modular(emit(Document(tables=[table])))
    outer, = reparsed.rules[0].statements
    assert not outer.expressions
    port, route, _ = outer.rules[0].statements
    assert port.expressions[0].key == "THDR_DPORT"
    assert route.expressions[0].key == "RTHDR_SEG_LEFT"
