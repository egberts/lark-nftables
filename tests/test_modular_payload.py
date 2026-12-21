"""Batch 16-05 connection-tracking keys and raw payload selectors."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table


@pytest.mark.parametrize("word,suffix", [
    ("l3proto", "L3PROTOCOL"), ("protocol", "PROTOCOL"), ("mark", "MARK"),
    ("state", "STATE"), ("direction", "DIRECTION"), ("status", "STATUS"),
    ("expiration", "EXPIRATION"), ("helper", "HELPER"), ("saddr", "SRC"),
    ("daddr", "DST"), ("proto-src", "PROTO_SRC"), ("proto-dst", "PROTO_DST"),
    ("label", "LABELS"), ("event", "EVENTMASK"), ("secmark", "SECMARK"), ("id", "ID"),
])
def test_ct_key(word, suffix):
    expr, = parse_modular("describe ct " + word).expressions
    assert (expr.key, expr.direction) == ("NFT_CT_" + suffix, -1)


@pytest.mark.parametrize("word,suffix", [
    ("saddr", "SRC"), ("daddr", "DST"), ("l3proto", "L3PROTOCOL"),
    ("protocol", "PROTOCOL"), ("proto-src", "PROTO_SRC"), ("proto-dst", "PROTO_DST"),
    ("ip saddr", "SRC_IP"), ("ip daddr", "DST_IP"),
    ("ip6 saddr", "SRC_IP6"), ("ip6 daddr", "DST_IP6"),
])
def test_directed_ct_key(word, suffix):
    expr, = parse_modular("describe ct reply " + word).expressions
    assert (expr.key, expr.direction) == ("NFT_CT_" + suffix, 1)


@pytest.mark.parametrize("word,suffix", [
    ("bytes", "BYTES"), ("packets", "PKTS"), ("avgpkt", "AVGPKT"), ("zone", "ZONE"),
])
def test_optional_direction_for_reads_and_assignments(word, suffix):
    for prefix, direction in [("", -1), ("original ", 0), ("reply ", 1)]:
        spec = "ct " + prefix + word
        expr, = parse_modular("describe " + spec).expressions
        assert (expr.key, expr.direction) == ("NFT_CT_" + suffix, direction)
        rule, = parse_modular(f"rule t c {spec} set ct mark").rules
        stmt, = rule.statements
        assert (stmt.ct_key, stmt.ct_direction) == (expr.key, expr.direction)
        rhs, = stmt.expressions
        assert rhs.key == "NFT_CT_MARK"


@pytest.mark.parametrize("base,suffix", [
    ("ll", "LL_HDR"), ("nh", "NETWORK_HDR"), ("th", "TRANSPORT_HDR"), ("ih", "INNER_HDR"),
])
def test_raw_base_and_bit_fields(base, suffix):
    source = f"rule t c @{base},0x10,010 1"
    result = parse_modular(source, "raw.nft")
    raw, rhs = result.expressions
    assert raw.base == "PROTO_BASE_" + suffix
    assert (raw.offset, raw.bits, raw.byteorder, raw.is_raw) == (16, 8, "big", True)
    assert raw.span.source_name == "raw.nft"
    assert source[raw.span.column - 1:raw.span.end_column - 1] == f"@{base},0x10,010"
    assert result.rules[0].statements[0].expressions == (raw, rhs)


@pytest.mark.parametrize("prefix", ["@nh,0,", "tcp option @maxseg,0,"])
@pytest.mark.parametrize("length,message", [
    ("0", "raw payload length cannot be 0"),
    ("0x201", "raw payload length 513 exceeds upper limit of 512"),
    ("18446744073709551616", "invalid unsigned integer"),
])
def test_shared_raw_length_errors(prefix, length, message):
    text = "describe " + prefix + length
    with pytest.raises(SemanticError, match=message) as error:
        parse_modular(text)
    span = error.value.span
    assert text[span.column - 1:span.end_column - 1] == length


@pytest.mark.parametrize("bits", [1, 7, 512])
def test_raw_length_is_in_bits_and_parser_accepts_both_limits(bits):
    result = parse_modular(f"set t s {{ typeof @ih,3,{bits}; }}")
    expr, = result.expressions
    atom, = result.declarations[0].value.key
    assert (expr.offset, expr.bits) == (3, bits)
    assert (atom.datatype, atom.bits, atom.byteorder) == ("integer", bits, "big")


@pytest.mark.parametrize("base", ["bad", "IH", "inner"])
def test_unknown_base_is_located_before_length_check(base):
    text = f"rule t c @{base},0,0 1"
    with pytest.raises(SemanticError, match="unknown raw payload base") as error:
        parse_modular(text)
    span = error.value.span
    assert text[span.column - 1:span.end_column - 1] == base


@pytest.mark.parametrize("spec", ["@nh,0", "@nh,-1,8", "@nh,0,-8", "ct reply mark"])
def test_invalid_syntax_neighbors(spec):
    with pytest.raises(UnexpectedInput):
        parse_modular("describe " + spec)


def test_offset_is_checked_before_narrowing():
    expr, = parse_modular("describe @ll,0x100000003,1").expressions
    assert expr.offset == 3
    with pytest.raises(SemanticError, match="invalid unsigned integer"):
        parse_modular("describe @ll,18446744073709551616,1")


def test_raw_assignment_and_nested_ct_target_round_trip():
    result = parse_modular("rule inet t c jump { @nh,8,8 set 3 ct original zone set @th,0,16; }")
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    reparsed = parse_modular(emit(Document(tables=[table])))
    assert reparsed.rules[0].tokens == result.rules[0].tokens
    outer, = reparsed.rules[0].statements
    assert not outer.expressions
    payload, ct = outer.rules[0].statements
    raw, number = payload.expressions
    assert (raw.offset, raw.bits, number.value) == (8, 8, "3")
    assert (ct.ct_key, ct.ct_direction) == ("NFT_CT_ZONE", 0)
    assert ct.expressions[0].base == "PROTO_BASE_TRANSPORT_HDR"


def test_included_length_error_and_set_reference_disambiguation(tmp_path):
    address, ref = parse_modular("rule t c ip saddr @addresses").expressions
    assert address.key == "IPHDR_SADDR"
    assert (ref.kind, ref.value) == ("set", "addresses")
    path = tmp_path / "raw.nft"
    path.write_text("rule t c @nh,0,513 1")
    with pytest.raises(SemanticError, match="upper limit") as error:
        parse_modular('include "raw.nft";', resolve_includes=True, include_paths=[tmp_path])
    assert error.value.span.source_name == str(path)
