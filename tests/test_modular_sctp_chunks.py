"""Batch 16-11 SCTP chunk enum actions and selector expressions."""
import pytest
from lark import UnexpectedInput

from nftables_lark import emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import HeaderExpression, SctpChunkExpression


CHUNK_TYPES = [
    ("data", 0),
    ("init", 1),
    ("init-ack", 2),
    ("sack", 3),
    ("heartbeat", 4),
    ("heartbeat-ack", 5),
    ("abort", 6),
    ("shutdown", 7),
    ("shutdown-ack", 8),
    ("error", 9),
    ("cookie-echo", 10),
    ("cookie-ack", 11),
    ("ecne", 12),
    ("cwr", 13),
    ("shutdown-complete", 14),
    ("asconf-ack", 128),
    ("forward-tsn", 192),
    ("asconf", 193),
]


@pytest.mark.parametrize("spelling,value", CHUNK_TYPES)
def test_sctp_chunk_type_presence(spelling, value):
    spec = "sctp chunk " + spelling
    source = "describe " + spec
    expr, = parse_modular(source, "chunks.nft").expressions
    assert isinstance(expr, SctpChunkExpression)
    assert (expr.type, expr.field) == (value, "SCTP_CHUNK_COMMON_TYPE")
    assert (expr.offset, expr.bits, expr.datatype) == (0, 8, "integer")
    assert (expr.flags, expr.byteorder) == (1, "big")
    assert expr.span.source_name == "chunks.nft"
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("chunk,spelling,field,offset,bits", [
    ("data", "type", "SCTP_CHUNK_COMMON_TYPE", 0, 8),
    ("init", "flags", "SCTP_CHUNK_COMMON_FLAGS", 8, 8),
    ("init-ack", "length", "SCTP_CHUNK_COMMON_LENGTH", 16, 16),
])
def test_sctp_chunk_common_fields(chunk, spelling, field, offset, bits):
    spec = f"sctp chunk {chunk} {spelling}"
    source = "describe " + spec
    expr, = parse_modular(source).expressions
    assert (expr.type, expr.field) == (dict(CHUNK_TYPES)[chunk], field)
    assert (expr.offset, expr.bits, expr.datatype) == (offset, bits, "integer")
    assert (expr.flags, expr.byteorder) == (0, "big")
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("spelling", [
    "heartbeat", "heartbeat-ack", "abort", "shutdown-ack", "error",
    "cookie-echo", "cookie-ack", "shutdown-complete",
])
def test_sctp_common_fields_on_common_only_chunks(spelling):
    spec = f"sctp chunk {spelling} flags"
    expr, = parse_modular("describe " + spec).expressions
    assert (expr.type, expr.field) == (dict(CHUNK_TYPES)[spelling], "SCTP_CHUNK_COMMON_FLAGS")
    assert (expr.offset, expr.bits, expr.flags) == (8, 8, 0)


@pytest.mark.parametrize("spelling,field,offset,bits", [
    ("tsn", "SCTP_CHUNK_DATA_TSN", 32, 32),
    ("stream", "SCTP_CHUNK_DATA_STREAM", 64, 16),
    ("ssn", "SCTP_CHUNK_DATA_SSN", 80, 16),
    ("ppid", "SCTP_CHUNK_DATA_PPID", 96, 32),
])
def test_sctp_chunk_data_fields(spelling, field, offset, bits):
    spec = f"sctp chunk data {spelling}"
    source = "describe " + spec
    expr, = parse_modular(source, "data.nft").expressions
    assert (expr.type, expr.field) == (0, field)
    assert (expr.offset, expr.bits, expr.datatype) == (offset, bits, "integer")
    assert (expr.flags, expr.byteorder) == (0, "big")
    assert expr.span.source_name == "data.nft"
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("chunk,chunk_type", [("init", 1), ("init-ack", 2)])
@pytest.mark.parametrize("spelling,field,offset,bits", [
    ("init-tag", "SCTP_CHUNK_INIT_TAG", 32, 32),
    ("a-rwnd", "SCTP_CHUNK_INIT_RWND", 64, 32),
    ("num-outbound-streams", "SCTP_CHUNK_INIT_OSTREAMS", 96, 16),
    ("num-inbound-streams", "SCTP_CHUNK_INIT_ISTREAMS", 112, 16),
    ("initial-tsn", "SCTP_CHUNK_INIT_TSN", 128, 32),
])
def test_sctp_chunk_init_fields(chunk, chunk_type, spelling, field, offset, bits):
    spec = f"sctp chunk {chunk} {spelling}"
    source = "describe " + spec
    expr, = parse_modular(source).expressions
    assert (expr.type, expr.field) == (chunk_type, field)
    assert (expr.offset, expr.bits, expr.datatype) == (offset, bits, "integer")
    assert (expr.flags, expr.byteorder) == (0, "big")
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("spelling,field,offset,bits", [
    ("cum-tsn-ack", "SCTP_CHUNK_SACK_CTSN_ACK", 32, 32),
    ("a-rwnd", "SCTP_CHUNK_SACK_RWND", 64, 32),
    ("num-gap-ack-blocks", "SCTP_CHUNK_SACK_GACK_BLOCKS", 96, 16),
    ("num-dup-tsns", "SCTP_CHUNK_SACK_DUP_TSNS", 112, 16),
])
def test_sctp_chunk_sack_fields(spelling, field, offset, bits):
    spec = f"sctp chunk sack {spelling}"
    source = "describe " + spec
    expr, = parse_modular(source).expressions
    assert (expr.type, expr.field) == (3, field)
    assert (expr.offset, expr.bits, expr.datatype) == (offset, bits, "integer")
    assert (expr.flags, expr.byteorder) == (0, "big")
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("chunk,chunk_type,spelling,field", [
    ("shutdown", 7, "cum-tsn-ack", "SCTP_CHUNK_SHUTDOWN_CTSN_ACK"),
    ("ecne", 12, "lowest-tsn", "SCTP_CHUNK_ECNE_CWR_MIN_TSN"),
    ("cwr", 13, "lowest-tsn", "SCTP_CHUNK_ECNE_CWR_MIN_TSN"),
    ("asconf-ack", 128, "seqno", "SCTP_CHUNK_ASCONF_SEQNO"),
    ("forward-tsn", 192, "new-cum-tsn", "SCTP_CHUNK_FORWARD_TSN_NCTSN"),
    ("asconf", 193, "seqno", "SCTP_CHUNK_ASCONF_SEQNO"),
])
def test_sctp_chunk_special_fields(chunk, chunk_type, spelling, field):
    spec = f"sctp chunk {chunk} {spelling}"
    source = "describe " + spec
    expr, = parse_modular(source).expressions
    assert (expr.type, expr.field) == (chunk_type, field)
    assert (expr.offset, expr.bits, expr.datatype) == (32, 32, "integer")
    assert (expr.flags, expr.byteorder) == (0, "big")
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("spec,key,offset,bits,datatype", [
    ("sctp sport", "SCTPHDR_SPORT", 0, 16, "inet_service"),
    ("sctp dport", "SCTPHDR_DPORT", 16, 16, "inet_service"),
    ("sctp vtag", "SCTPHDR_VTAG", 32, 32, "integer"),
    ("sctp checksum", "SCTPHDR_CHECKSUM", 64, 32, "integer"),
])
def test_sctp_header_fields(spec, key, offset, bits, datatype):
    source = "describe " + spec
    expr, = parse_modular(source, "sctp.nft").expressions
    assert isinstance(expr, HeaderExpression)
    assert expr.protocol == "proto_sctp"
    assert (expr.key, expr.offset, expr.bits, expr.datatype) == (key, offset, bits, datatype)
    assert (expr.byteorder, expr.is_raw) == ("big", False)
    assert expr.span.source_name == "sctp.nft"
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("spec", [
    "sctp",
    "sctp chunk",
    "sctp chunk unknown",
    "sctp chunk data size",
    "sctp chunk data init-tag",
    "sctp chunk data type flags",
    "sctp chunk data tsn extra",
    "sctp chunk init stream",
    "sctp chunk sack init-tag",
    "sctp chunk heartbeat tsn",
    "sctp chunk shutdown seqno",
    "sctp chunk ecne new-cum-tsn",
    "sctp chunk asconf new-cum-tsn",
    "sctp sport extra",
    "sctp vtag flags",
])
def test_invalid_sctp_selector_syntax(spec):
    with pytest.raises(UnexpectedInput):
        parse_modular("describe " + spec)


@pytest.mark.parametrize("tunnel,spec,expected", [
    ("gre", "sctp chunk init flags", (1, "SCTP_CHUNK_COMMON_FLAGS", 8, 8)),
    ("gretap", "sctp chunk data tsn", (0, "SCTP_CHUNK_DATA_TSN", 32, 32)),
    ("vxlan", "sctp chunk sack cum-tsn-ack", (3, "SCTP_CHUNK_SACK_CTSN_ACK", 32, 32)),
    ("geneve", "sctp chunk shutdown cum-tsn-ack", (7, "SCTP_CHUNK_SHUTDOWN_CTSN_ACK", 32, 32)),
])
def test_inner_sctp_chunk_selectors(tunnel, spec, expected):
    source = f"rule inet t c {tunnel} {spec} 1"
    chunk, rhs = parse_modular(source).expressions
    assert isinstance(chunk, SctpChunkExpression)
    assert (chunk.type, chunk.field, chunk.offset, chunk.bits) == expected
    assert (chunk.flags, chunk.datatype, chunk.byteorder) == (0, "integer", "big")
    assert rhs.value == "1"
    assert source[chunk.span.column - 1:chunk.span.end_column - 1] == spec


@pytest.mark.parametrize("tunnel,spec,key,offset,bits,datatype", [
    ("gre", "sctp sport", "SCTPHDR_SPORT", 0, 16, "inet_service"),
    ("gretap", "sctp dport", "SCTPHDR_DPORT", 16, 16, "inet_service"),
    ("vxlan", "sctp vtag", "SCTPHDR_VTAG", 32, 32, "integer"),
    ("geneve", "sctp checksum", "SCTPHDR_CHECKSUM", 64, 32, "integer"),
])
def test_inner_sctp_header_fields(tunnel, spec, key, offset, bits, datatype):
    source = f"rule inet t c {tunnel} {spec} 1"
    header, rhs = parse_modular(source).expressions
    assert isinstance(header, HeaderExpression)
    assert (header.protocol, header.key) == ("proto_sctp", key)
    assert (header.offset, header.bits, header.datatype) == (offset, bits, datatype)
    assert rhs.value == "1"
    assert source[header.span.column - 1:header.span.end_column - 1] == spec


def test_typeof_preserves_sctp_fields_and_presence():
    result = parse_modular(
        "map inet t m { typeof sctp sport . sctp chunk data . sctp chunk data tsn"
        " : sctp chunk init flags . sctp chunk init-ack initial-tsn . sctp vtag; }")
    clause = result.declarations[0].value
    atoms = clause.key + clause.value
    assert [(atom.datatype, atom.bits, atom.byteorder) for atom in atoms] == [
        ("inet_service", 16, "big"), ("boolean", 1, None),
        ("integer", 32, "big"), ("integer", 8, "big"),
        ("integer", 32, "big"), ("integer", 32, "big"),
    ]
    assert [atom.span for atom in atoms] == [expr.span for expr in result.expressions]
    assert atoms[0].selector.tokens == ("sctp", "sport")
    assert atoms[1].selector.tokens == ("sctp", "chunk", "data")
    assert atoms[2].selector.tokens == ("sctp", "chunk", "data", "tsn")
    assert [expr.type for expr in result.expressions
            if isinstance(expr, SctpChunkExpression)] == [0, 0, 1, 2]

    declared, = parse_modular("set t s { typeof sctp chunk data; }").declarations
    atom, = declared.value.key
    assert (atom.datatype, atom.bits, atom.byteorder) == ("boolean", 1, None)


def test_sctp_statement_ownership_and_assignments():
    result = parse_modular(
        "rule ip t c sctp sport set 1234 sctp chunk data tsn 42"
        " sctp chunk init exists accept")
    statements = result.rules[0].statements
    assert [stmt.kind for stmt in statements] == [
        "payload_stmt", "match_stmt", "match_stmt", "verdict_stmt"]
    assignment, tsn, exists, _ = statements
    sport, value = assignment.expressions
    assert (sport.protocol, sport.key, value.value) == ("proto_sctp", "SCTPHDR_SPORT", "1234")
    chunk, number = tsn.expressions
    assert (chunk.type, chunk.field, number.value) == (
        0, "SCTP_CHUNK_DATA_TSN", "42")
    presence, boolean = exists.expressions
    assert (presence.type, presence.field, presence.flags) == (
        1, "SCTP_CHUNK_COMMON_TYPE", 1)
    assert boolean.value is True
    assert result.expressions[0] == sport


def test_included_sctp_selectors_and_emitter_round_trip(tmp_path):
    child = tmp_path / "sctp.nft"
    child.write_text(
        "jump { sctp sport set 1234 sctp chunk data tsn 42 accept; }")
    result = parse_modular('chain inet t c { include "sctp.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    assert result.expressions[0].span.source_name == str(child)
    chunks = [expr for expr in result.expressions if isinstance(expr, SctpChunkExpression)]
    assert chunks and chunks[0].span.source_name == str(child)
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    reparsed = parse_modular(emit(Document(tables=[table])))
    assert reparsed.rules[0].tokens == result.rules[0].tokens
    outer, = reparsed.rules[0].statements
    assert not outer.expressions
    assignment, match, _ = outer.rules[0].statements
    assert assignment.kind == "payload_stmt"
    assert assignment.expressions[0].protocol == "proto_sctp"
    assert assignment.expressions[0].key == "SCTPHDR_SPORT"
    assert isinstance(match.expressions[0], SctpChunkExpression)
    assert match.expressions[0].field == "SCTP_CHUNK_DATA_TSN"
