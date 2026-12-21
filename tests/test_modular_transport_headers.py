"""Batch 16-08 AH, ESP, IPComp, UDP and UDP-Lite header actions."""
import pytest
from lark import UnexpectedInput

from nftables_lark import emit, parse_modular
from nftables_lark.ast import Chain, Document, Table


@pytest.mark.parametrize("spec,key,offset,bits,datatype", [
    ("ah nexthdr", "AHHDR_NEXTHDR", 0, 8, "inet_proto"),
    ("ah hdrlength", "AHHDR_HDRLENGTH", 8, 8, "integer"),
    ("ah reserved", "AHHDR_RESERVED", 16, 16, "integer"),
    ("ah spi", "AHHDR_SPI", 32, 32, "integer"),
    ("ah sequence", "AHHDR_SEQUENCE", 64, 32, "integer"),
    ("esp spi", "ESPHDR_SPI", 0, 32, "integer"),
    ("esp sequence", "ESPHDR_SEQUENCE", 32, 32, "integer"),
    ("comp nexthdr", "COMPHDR_NEXTHDR", 0, 8, "inet_proto"),
    ("comp flags", "COMPHDR_FLAGS", 8, 8, "bitmask"),
    ("comp cpi", "COMPHDR_CPI", 16, 16, "integer"),
    ("udp sport", "UDPHDR_SPORT", 0, 16, "inet_service"),
    ("udp dport", "UDPHDR_DPORT", 16, 16, "inet_service"),
    ("udp length", "UDPHDR_LENGTH", 32, 16, "integer"),
    ("udp checksum", "UDPHDR_CHECKSUM", 48, 16, "integer"),
    ("udplite sport", "UDPHDR_SPORT", 0, 16, "inet_service"),
    ("udplite dport", "UDPHDR_DPORT", 16, 16, "inet_service"),
    ("udplite csumcov", "UDPHDR_LENGTH", 32, 16, "integer"),
    ("udplite checksum", "UDPHDR_CHECKSUM", 48, 16, "integer"),
])
def test_header_layout(spec, key, offset, bits, datatype):
    source = "describe " + spec
    expr, = parse_modular(source, "transport.nft").expressions
    assert expr.protocol == "proto_" + spec.split()[0]
    assert (expr.key, expr.offset, expr.bits) == (key, offset, bits)
    assert (expr.datatype, expr.byteorder, expr.is_raw) == (datatype, "big", False)
    assert expr.span.source_name == "transport.nft"
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("spec", [
    "ah cpi", "esp nexthdr", "comp spi", "udp csumcov", "udplite length",
])
def test_field_requires_its_own_header(spec):
    with pytest.raises(UnexpectedInput):
        parse_modular("describe " + spec)


def test_typeof_preserves_field_types_and_shared_udp_layout():
    result = parse_modular('''map inet t m {
        typeof ah reserved . esp spi . comp flags : udp length . udplite csumcov;
    }''')
    clause = result.declarations[0].value
    assert [(a.datatype, a.bits) for a in clause.key] == [
        ("integer", 16), ("integer", 32), ("bitmask", 8)]
    udp, lite = result.expressions[-2:]
    assert udp.key == lite.key == "UDPHDR_LENGTH"
    assert (udp.protocol, lite.protocol) == ("proto_udp", "proto_udplite")
    assert [a.spelling for a in clause.value] == ["udp length", "udplite csumcov"]
    assert [a.span for a in clause.key + clause.value] == [e.span for e in result.expressions]


@pytest.mark.parametrize("spec,offset", [
    ("ah sequence", 64), ("esp spi", 0), ("comp cpi", 16),
    ("udp checksum", 48), ("udplite dport", 16),
])
def test_gre_keeps_inner_header_offset_and_source_span(spec, offset):
    source = f"rule t c gre {spec} 1"
    header, rhs = parse_modular(source).expressions
    assert header.offset == offset and rhs.value == "1"
    assert source[header.span.column - 1:header.span.end_column - 1] == spec


def test_anonymous_chain_assignment_round_trip(tmp_path):
    child = tmp_path / "ports.nft"
    child.write_text("jump { udp dport set 53 udplite csumcov 8 accept; }")
    result = parse_modular('chain inet t c { include "ports.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    assert result.expressions[0].span.source_name == str(child)
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    parsed = parse_modular(emit(Document(tables=[table])))
    assert parsed.rules[0].tokens == result.rules[0].tokens
    outer, = parsed.rules[0].statements
    assert outer.expressions == ()
    assignment, match, _ = outer.rules[0].statements
    assert assignment.kind == "payload_stmt"
    assert assignment.expressions[0].key == "UDPHDR_DPORT"
    assert match.expressions[0].protocol == "proto_udplite"


def test_icmpv6_and_transport_fields_keep_distinct_owners():
    result = parse_modular("rule ip6 t c icmpv6 sequence 1 ah sequence 2 esp sequence 3")
    assert [(s.expressions[0].key, s.expressions[0].bits) for s in result.rules[0].statements] == [
        ("ICMP6HDR_SEQ", 16), ("AHHDR_SEQUENCE", 32), ("ESPHDR_SEQUENCE", 32)]
