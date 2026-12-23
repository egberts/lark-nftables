"""Batch 16-09 TCP header and option selector actions."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table


@pytest.mark.parametrize("spec,key,offset,bits,datatype", [
    ("tcp sport", "TCPHDR_SPORT", 0, 16, "inet_service"),
    ("tcp dport", "TCPHDR_DPORT", 16, 16, "inet_service"),
    ("tcp sequence", "TCPHDR_SEQ", 32, 32, "integer"),
    ("tcp ackseq", "TCPHDR_ACKSEQ", 64, 32, "integer"),
    ("tcp doff", "TCPHDR_DOFF", 96, 4, "integer"),
    ("tcp reserved", "TCPHDR_RESERVED", 100, 4, "integer"),
    ("tcp flags", "TCPHDR_FLAGS", 104, 8, "tcp_flag"),
    ("tcp window", "TCPHDR_WINDOW", 112, 16, "integer"),
    ("tcp checksum", "TCPHDR_CHECKSUM", 128, 16, "integer"),
    ("tcp urgptr", "TCPHDR_URGPTR", 144, 16, "integer"),
])
def test_tcp_header_fields(spec, key, offset, bits, datatype):
    source = "describe " + spec
    expr, = parse_modular(source, "tcp.nft").expressions
    assert expr.protocol == "proto_tcp"
    assert (expr.key, expr.offset, expr.bits, expr.datatype) == (key, offset, bits, datatype)
    assert (expr.byteorder, expr.is_raw) == ("big", False)
    assert expr.span.source_name == "tcp.nft"
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("word,kind,field", [
    ("echo", 8, "TCPOPT_TS_KIND"),
    ("eol", 0, "TCPOPT_COMMON_KIND"),
    ("fastopen", 34, "TCPOPT_COMMON_KIND"),
    ("md5sig", 19, "TCPOPT_COMMON_KIND"),
    ("mptcp", 30, "TCPOPT_MPTCP_KIND"),
    ("mss", 2, "TCPOPT_MAXSEG_KIND"),
    ("maxseg", 2, "TCPOPT_MAXSEG_KIND"),
    ("nop", 1, "TCPOPT_COMMON_KIND"),
    ("sack-permitted", 4, "TCPOPT_COMMON_KIND"),
    ("sack-perm", 4, "TCPOPT_COMMON_KIND"),
    ("timestamp", 8, "TCPOPT_TS_KIND"),
    ("window", 3, "TCPOPT_WINDOW_KIND"),
    ("sack", 5, "TCPOPT_SACK_KIND"),
    ("sack0", 5, "TCPOPT_SACK_KIND"),
    ("sack1", 5, "TCPOPT_SACK_KIND"),
    ("sack2", 5, "TCPOPT_SACK_KIND"),
    ("sack3", 5, "TCPOPT_SACK_KIND"),
    ("42", 42, "TCPOPT_COMMON_KIND"),
    ("0x2a", 42, "TCPOPT_COMMON_KIND"),
])
@pytest.mark.parametrize("strip", [False, True], ids=["presence", "strip"])
def test_tcp_option_kind(word, kind, field, strip):
    spec = "tcp option " + word
    if strip:
        spec = "reset " + spec
    source = ("rule inet t c " if strip else "describe ") + spec
    result = parse_modular(source, "options.nft")
    expr, = result.expressions
    if strip:
        stmt, = result.rules[0].statements
        assert stmt.optstrip.expr is expr is stmt.expressions[0]
        assert stmt.optstrip.span == stmt.span == expr.span
    assert (expr.kind, expr.field) == (kind, field)
    assert (expr.offset, expr.bits, expr.datatype) == (0, 8, "integer")
    assert (expr.flags, expr.byteorder, expr.is_raw) == (0 if strip else 1, "big", False)
    assert expr.span.source_name == "options.nft"
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("kind_word,field_word,kind,field,offset,bits", [
    ("maxseg", "size", 2, "TCPOPT_MAXSEG_SIZE", 16, 16),
    ("mss", "size", 2, "TCPOPT_MAXSEG_SIZE", 16, 16),
    ("maxseg", "length", 2, "TCPOPT_MAXSEG_LENGTH", 8, 8),
    ("mss", "length", 2, "TCPOPT_MAXSEG_LENGTH", 8, 8),
    ("sack", "left", 5, "TCPOPT_SACK_LEFT", 16, 32),
    ("sack0", "left", 5, "TCPOPT_SACK_LEFT", 16, 32),
    ("sack", "right", 5, "TCPOPT_SACK_RIGHT", 48, 32),
    ("sack1", "left", 5, "TCPOPT_SACK_LEFT1", 80, 32),
    ("sack1", "right", 5, "TCPOPT_SACK_RIGHT1", 112, 32),
    ("sack2", "left", 5, "TCPOPT_SACK_LEFT2", 144, 32),
    ("sack2", "right", 5, "TCPOPT_SACK_RIGHT2", 176, 32),
    ("sack3", "left", 5, "TCPOPT_SACK_LEFT3", 208, 32),
    ("sack3", "right", 5, "TCPOPT_SACK_RIGHT3", 240, 32),
    ("window", "count", 3, "TCPOPT_WINDOW_COUNT", 16, 8),
    ("window", "length", 3, "TCPOPT_WINDOW_LENGTH", 8, 8),
    ("timestamp", "tsval", 8, "TCPOPT_TS_TSVAL", 16, 32),
    ("timestamp", "tsecr", 8, "TCPOPT_TS_TSECR", 48, 32),
    ("timestamp", "length", 8, "TCPOPT_TS_LENGTH", 8, 8),
    ("mptcp", "subtype", 30, "TCPOPT_MPTCP_SUBTYPE", 16, 4),
    ("mptcp", "length", 30, "TCPOPT_MPTCP_LENGTH", 8, 8),
    ("sack1", "length", 5, "TCPOPT_SACK_LENGTH", 8, 8),
    ("sack-permitted", "length", 4, "TCPOPT_COMMON_LENGTH", 8, 8),
    ("echo", "length", 8, "TCPOPT_TS_LENGTH", 8, 8),
    ("fastopen", "length", 34, "TCPOPT_COMMON_LENGTH", 8, 8),
    ("md5sig", "length", 19, "TCPOPT_COMMON_LENGTH", 8, 8),
    ("42", "length", 42, "TCPOPT_COMMON_LENGTH", 8, 8),
])
def test_tcp_option_kind_and_field(kind_word, field_word, kind, field, offset, bits):
    spec = f"tcp option {kind_word} {field_word}"
    source = "describe " + spec
    expr, = parse_modular(source).expressions
    assert (expr.kind, expr.field) == (kind, field)
    assert (expr.offset, expr.bits, expr.datatype) == (offset, bits, "integer")
    assert (expr.flags, expr.byteorder, expr.is_raw) == (0, "big", False)
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("option", ["eol", "nop"])
def test_tcp_option_without_length_template(option):
    text = f"rule ip t c tcp option {option} length 1"
    with pytest.raises(SemanticError, match="Could not find a tcp option template") as caught:
        parse_modular(text)
    span = caught.value.span
    assert text[span.column - 1:span.end_column - 1] == "tcp"


@pytest.mark.parametrize("spec", ["@mss,0,8", "@ 2 , 16 , 16"])
def test_tcp_raw_option_matches_template(spec):
    source = "describe tcp option " + spec
    expr, = parse_modular(source).expressions
    if spec == "@mss,0,8":
        expected = (2, "TCPOPT_MAXSEG_KIND", 0, 8)
    else:
        expected = (2, "TCPOPT_MAXSEG_SIZE", 16, 16)
    assert (expr.kind, expr.field, expr.offset, expr.bits) == expected
    assert (expr.datatype, expr.byteorder, expr.flags, expr.is_raw) == (
        "integer", "big", 0, True)
    assert source[expr.span.column - 1:expr.span.end_column - 1] == "tcp option " + spec


@pytest.mark.parametrize("spec,kind,field,offset,bits", [
    ("@timestamp,16,32", 8, "TCPOPT_TS_TSVAL", 16, 32),
    ("@mptcp,16,4", 30, "TCPOPT_MPTCP_SUBTYPE", 16, 4),
    ("@mss,24,4", 2, "TCPOPT_UNKNOWN", 24, 4),
    ("@ 42 , 24 , 32", 42, "TCPOPT_UNKNOWN", 24, 32),
])
def test_tcp_raw_option_template_lookup(spec, kind, field, offset, bits):
    expr, = parse_modular("describe tcp option " + spec).expressions
    assert (expr.kind, expr.field, expr.offset, expr.bits) == (kind, field, offset, bits)
    assert (expr.datatype, expr.is_raw) == ("integer", True)


@pytest.mark.parametrize("length", [0, 513])
def test_tcp_raw_option_rejects_invalid_width_at_length_token(length):
    text = f"describe tcp option @ 255 , 0 , {length}"
    with pytest.raises(SemanticError, match="raw payload length") as caught:
        parse_modular(text)
    span = caught.value.span
    assert (span.column, span.end_column) == (text.rindex(str(length)) + 1, len(text) + 1)


def test_tcp_raw_option_accepts_maximum_kind_and_width():
    expr, = parse_modular("describe tcp option @ 255 , 0 , 512").expressions
    assert (expr.kind, expr.field, expr.bits, expr.is_raw) == (255, "TCPOPT_UNKNOWN", 512, True)


def test_tcp_raw_option_offset_and_length_validation():
    narrow, = parse_modular("describe tcp option @mss,0x100000010,16").expressions
    assert (narrow.offset, narrow.bits, narrow.field) == (16, 16, "TCPOPT_MAXSEG_SIZE")
    text = "describe tcp option @ 300 , 0 , 0"
    with pytest.raises(SemanticError, match="value too large") as caught:
        parse_modular(text)
    span = caught.value.span
    assert text[span.column - 1:span.end_column - 1] == "300"
    assert narrow.span.source_name is None


@pytest.mark.parametrize("spec", [
    "tcp option 0x100", "tcp option @ 256 , 0 , 8",
])
def test_tcp_option_numeric_kind_limit(spec):
    text = "describe " + spec
    with pytest.raises(SemanticError, match="value too large") as caught:
        parse_modular(text)
    token = spec.split()[-1] if "@" not in spec else "256"
    span = caught.value.span
    assert text[span.column - 1:span.end_column - 1] == token


@pytest.mark.parametrize("spec", [
    "tcp cpi", "tcp sport size", "tcp option", "tcp option maxseg count",
    "tcp option timestamp size", "tcp option sack4 left", "tcp option eol size",
    "tcp option @mss,0", "tcp option @mss,0,8,9",
])
def test_invalid_tcp_selector_syntax(spec):
    with pytest.raises(UnexpectedInput):
        parse_modular("describe " + spec)


@pytest.mark.parametrize("tunnel,spec,protocol,key,offset,bits,datatype", [
    ("gretap", "ether type", "proto_eth", "ETHHDR_TYPE", 96, 16, "ether_type"),
    ("vxlan", "vlan id", "proto_vlan", "VLANHDR_VID", 4, 12, "integer"),
    ("geneve", "arp operation", "proto_arp", "ARPHDR_OP", 48, 16, "arp_op"),
    ("gretap", "tcp sport", "proto_tcp", "TCPHDR_SPORT", 0, 16, "inet_service"),
])
def test_inner_eth_expr_and_inner_tcp_headers(tunnel, spec, protocol, key,
                                               offset, bits, datatype):
    source = f"rule inet t c {tunnel} {spec} 1"
    header, rhs = parse_modular(source).expressions
    assert (header.protocol, header.key) == (protocol, key)
    assert (header.offset, header.bits, header.datatype) == (offset, bits, datatype)
    assert rhs.value == "1"
    assert source[header.span.column - 1:header.span.end_column - 1] == spec


@pytest.mark.parametrize("tunnel,spec,field,offset,bits", [
    ("gre", "tcp option maxseg size", "TCPOPT_MAXSEG_SIZE", 16, 16),
    ("gretap", "tcp option sack2 right", "TCPOPT_SACK_RIGHT2", 176, 32),
    ("vxlan", "tcp option timestamp tsecr", "TCPOPT_TS_TSECR", 48, 32),
])
def test_inner_inet_tcp_options(tunnel, spec, field, offset, bits):
    source = f"rule inet t c {tunnel} {spec} 1"
    option, rhs = parse_modular(source).expressions
    assert (option.field, option.offset, option.bits) == (field, offset, bits)
    assert rhs.value == "1"
    assert source[option.span.column - 1:option.span.end_column - 1] == spec


def test_typeof_preserves_tcp_fields_and_options():
    result = parse_modular(
        "map inet t m { typeof tcp sport . tcp ackseq . tcp option maxseg . tcp option maxseg size"
        " : tcp flags . tcp option sack3 right . tcp option timestamp tsecr"
        " . tcp option mptcp subtype . tcp option @ 2 , 16 , 16; }")
    clause = result.declarations[0].value
    atoms = clause.key + clause.value
    assert [(atom.datatype, atom.bits, atom.byteorder) for atom in atoms] == [
        ("inet_service", 16, "big"), ("integer", 32, "big"),
        ("boolean", 1, None), ("integer", 16, "big"),
        ("tcp_flag", 8, "big"), ("integer", 32, "big"),
        ("integer", 32, "big"), ("integer", 4, "big"),
        ("integer", 16, "big"),
    ]
    assert [atom.span for atom in atoms] == [expr.span for expr in result.expressions]
    assert atoms[2].selector.tokens == ("tcp", "option", "maxseg",)
    assert atoms[8].selector.tokens == ("tcp", "option", "@", "2", ",", "16", ",", "16")


def test_tcp_statement_ownership_and_assignments():
    result = parse_modular(
        "rule ip t c tcp sport set 80 tcp option maxseg size 1400 tcp flags syn accept")
    statements = result.rules[0].statements
    assert [stmt.kind for stmt in statements] == [
        "payload_stmt", "match_stmt", "match_stmt", "verdict_stmt"]
    assignment, maxseg, flags, _ = statements
    sport, value = assignment.expressions
    assert (sport.protocol, sport.key, value.value) == ("proto_tcp", "TCPHDR_SPORT", "80")
    assert (maxseg.expressions[0].field, maxseg.expressions[1].value) == (
        "TCPOPT_MAXSEG_SIZE", "1400")
    assert flags.expressions[0].key == "TCPHDR_FLAGS"
    assert result.expressions[0] == sport


def test_included_tcp_selectors_and_emitter_round_trip(tmp_path):
    child = tmp_path / "tcp.nft"
    child.write_text(
        "jump { tcp sport set 1234 tcp option maxseg size 1460 accept; }")
    result = parse_modular('chain inet t c { include "tcp.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    assert result.expressions[0].span.source_name == str(child)
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    reparsed = parse_modular(emit(Document(tables=[table])))
    assert reparsed.rules[0].tokens == result.rules[0].tokens
    outer, = reparsed.rules[0].statements
    assert not outer.expressions
    assignment, match, _ = outer.rules[0].statements
    assert assignment.kind == "payload_stmt"
    assert assignment.expressions[0].key == "TCPHDR_SPORT"
    assert match.expressions[0].field == "TCPOPT_MAXSEG_SIZE"


def test_included_tcp_option_errors_report_file(tmp_path):
    path = tmp_path / "bad.nft"
    path.write_text("set t s { typeof tcp option eol length; }")
    with pytest.raises(SemanticError, match="Could not find a tcp option template") as caught:
        parse_modular('include "bad.nft";', resolve_includes=True, include_paths=[tmp_path])
    assert caught.value.span.source_name == str(path)

    path.write_text("rule t c tcp option @mss,0,513 1")
    with pytest.raises(SemanticError, match="raw payload length 513 exceeds") as caught:
        parse_modular('include "bad.nft";', resolve_includes=True, include_paths=[tmp_path])
    assert caught.value.span.source_name == str(path)


@pytest.mark.parametrize("word", ["256", "0x100", "18446744073709551615"])
def test_optstrip_kind_limit(word):
    source = f"rule inet t c reset tcp option {word}"
    with pytest.raises(SemanticError, match="value too large") as caught:
        parse_modular(source)
    span = caught.value.span
    assert source[span.column - 1:span.end_column - 1] == word


def test_optstrip_included_chain_round_trip(tmp_path):
    child = tmp_path / "strip.nft"
    child.write_text("jump { reset tcp option 255 counter reset tcp option sack3; }")
    result = parse_modular('chain inet t c { include "strip.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    outer, = result.rules[0].statements
    assert outer.optstrip is None and not outer.expressions
    first, counter, last = outer.rules[0].statements
    assert first.optstrip.span.source_name == last.optstrip.expr.span.source_name == str(child)
    assert counter.optstrip is None
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    again = parse_modular(emit(Document(tables=[table])))
    first, counter, last = again.rules[0].statements[0].rules[0].statements
    assert (first.optstrip.expr.kind, last.optstrip.expr.kind) == (255, 5)
    assert counter.kind == "counter_stmt"
