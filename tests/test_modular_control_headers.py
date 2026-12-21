"""Batch 16-07 IPv4 options and ICMP, IGMP, IPv6 and ICMPv6 selectors."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table


@pytest.mark.parametrize("spec,key,offset,bits,datatype", [
    ("icmp type", "ICMPHDR_TYPE", 0, 8, "icmp_type"),
    ("icmp code", "ICMPHDR_CODE", 8, 8, "icmp_code"),
    ("icmp checksum", "ICMPHDR_CHECKSUM", 16, 16, "integer"),
    ("icmp id", "ICMPHDR_ID", 32, 16, "integer"),
    ("icmp sequence", "ICMPHDR_SEQ", 48, 16, "integer"),
    ("icmp gateway", "ICMPHDR_GATEWAY", 32, 32, "integer"),
    ("icmp mtu", "ICMPHDR_MTU", 48, 16, "integer"),
    ("igmp type", "IGMPHDR_TYPE", 0, 8, "igmp_type"),
    ("igmp checksum", "IGMPHDR_CHECKSUM", 16, 16, "integer"),
    ("igmp mrt", "IGMPHDR_MRT", 8, 8, "integer"),
    ("igmp group", "IGMPHDR_GROUP", 32, 32, "integer"),
    ("ip6 version", "IP6HDR_VERSION", 0, 4, "integer"),
    ("ip6 dscp", "IP6HDR_DSCP", 4, 6, "dscp"),
    ("ip6 ecn", "IP6HDR_ECN", 10, 2, "ecn"),
    ("ip6 flowlabel", "IP6HDR_FLOWLABEL", 12, 20, "integer"),
    ("ip6 length", "IP6HDR_LENGTH", 32, 16, "integer"),
    ("ip6 nexthdr", "IP6HDR_NEXTHDR", 48, 8, "inet_proto"),
    ("ip6 hoplimit", "IP6HDR_HOPLIMIT", 56, 8, "integer"),
    ("ip6 saddr", "IP6HDR_SADDR", 64, 128, "ipv6_addr"),
    ("ip6 daddr", "IP6HDR_DADDR", 192, 128, "ipv6_addr"),
    ("icmpv6 type", "ICMP6HDR_TYPE", 0, 8, "icmpv6_type"),
    ("icmpv6 code", "ICMP6HDR_CODE", 8, 8, "icmpv6_code"),
    ("icmpv6 checksum", "ICMP6HDR_CHECKSUM", 16, 16, "integer"),
    ("icmpv6 param-problem", "ICMP6HDR_PPTR", 32, 32, "integer"),
    ("icmpv6 mtu", "ICMP6HDR_MTU", 32, 32, "integer"),
    ("icmpv6 id", "ICMP6HDR_ID", 32, 16, "integer"),
    ("icmpv6 sequence", "ICMP6HDR_SEQ", 48, 16, "integer"),
    ("icmpv6 max-delay", "ICMP6HDR_MAXDELAY", 32, 16, "integer"),
    ("icmpv6 taddr", "ICMP6HDR_TADDR", 64, 128, "ipv6_addr"),
    ("icmpv6 daddr", "ICMP6HDR_DADDR", 192, 128, "ipv6_addr"),
])
def test_control_header_fields(spec, key, offset, bits, datatype):
    source = "describe " + spec
    expr, = parse_modular(source, "control.nft").expressions
    header = spec.split()[0]
    assert expr.protocol == "proto_" + ("icmp6" if header == "icmpv6" else header)
    assert (expr.key, expr.offset, expr.bits, expr.datatype) == (key, offset, bits, datatype)
    assert expr.byteorder == "big" and not expr.is_raw
    assert expr.span.source_name == "control.nft"
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("option", ["lsrr", "rr", "ssrr", "ra"])
@pytest.mark.parametrize("field,key", [
    ("type", "TYPE"), ("length", "LENGTH"), ("value", "VALUE"),
    ("ptr", "PTR"), ("addr", "ADDR_0"),
])
def test_option_type_and_field_matrix(option, field, key):
    text = f"describe ip option {option} {field}"
    allowed = {"type", "length"} | ({"value"} if option == "ra" else {"ptr", "addr"})
    if field not in allowed:
        with pytest.raises(SemanticError, match="unknown ip option type/field"):
            parse_modular(text)
        return
    expr, = parse_modular(text).expressions
    assert (expr.option, expr.key) == ("IPOPT_" + option.upper(), "IPOPT_FIELD_" + key)
    assert expr.flags == int(field == "type")


@pytest.mark.parametrize("spec", [
    "icmp hoplimit", "igmp code", "ip6 ttl", "icmpv6 gateway", "ip option rr mtu",
])
def test_invalid_field_for_protocol(spec):
    with pytest.raises(UnexpectedInput):
        parse_modular("describe " + spec)


def test_typeof_retains_code_types_and_bit_widths():
    result = parse_modular(
        "map inet t m { typeof ip6 flowlabel . icmpv6 code : icmp code . igmp group; }")
    clause = result.declarations[0].value
    atoms = clause.key + clause.value
    assert [(atom.datatype, atom.bits) for atom in atoms] == [
        ("integer", 20), ("icmpv6_code", 8), ("icmp_code", 8), ("integer", 32)]
    assert [a.span for a in atoms] == [e.span for e in result.expressions]


def test_included_anonymous_chain_round_trip(tmp_path):
    child = tmp_path / "control.nft"
    child.write_text("jump { ip6 hoplimit set 64 icmpv6 type echo-request accept; }")
    result = parse_modular('chain ip6 t c { include "control.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    assert result.expressions[0].span.source_name == str(child)
    table = Table("ip6", "t", chains=[Chain("c", rules=list(result.rules))])
    reparsed = parse_modular(emit(Document(tables=[table])))
    assert reparsed.rules[0].tokens == result.rules[0].tokens
    outer, = reparsed.rules[0].statements
    assert not outer.expressions
    assignment, match, _ = outer.rules[0].statements
    assert assignment.expressions[0].key == "IP6HDR_HOPLIMIT"
    assert match.expressions[0].key == "ICMP6HDR_TYPE"
    assert match.expressions[1].value == "echo-request"


@pytest.mark.parametrize("inner,key", [
    ("icmp sequence", "ICMPHDR_SEQ"), ("igmp mrt", "IGMPHDR_MRT"),
    ("ip6 dscp", "IP6HDR_DSCP"), ("icmpv6 mtu", "ICMP6HDR_MTU"),
])
def test_gre_inner_fields_keep_header_relative_locations(inner, key):
    source = f"rule t c gre {inner} 1"
    header, _ = parse_modular(source).expressions
    assert header.key == key
    assert source[header.span.column - 1:header.span.end_column - 1] == inner
