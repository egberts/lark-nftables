"""Batch 16-06 named header fields and IPv4 option selectors."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table


@pytest.mark.parametrize("spec,key,offset,bits,datatype", [
    ("ether saddr", "ETHHDR_SADDR", 48, 48, "ether_addr"),
    ("ether daddr", "ETHHDR_DADDR", 0, 48, "ether_addr"),
    ("ether type", "ETHHDR_TYPE", 96, 16, "ether_type"),
    ("vlan id", "VLANHDR_VID", 4, 12, "integer"),
    ("vlan cfi", "VLANHDR_CFI", 3, 1, "integer"),
    ("vlan dei", "VLANHDR_DEI", 3, 1, "integer"),
    ("vlan pcp", "VLANHDR_PCP", 0, 3, "integer"),
    ("vlan type", "VLANHDR_TYPE", 16, 16, "ether_type"),
    ("arp htype", "ARPHDR_HRD", 0, 16, "integer"),
    ("arp ptype", "ARPHDR_PRO", 16, 16, "ether_type"),
    ("arp hlen", "ARPHDR_HLN", 32, 8, "integer"),
    ("arp plen", "ARPHDR_PLN", 40, 8, "integer"),
    ("arp operation", "ARPHDR_OP", 48, 16, "arp_op"),
    ("arp saddr ether", "ARPHDR_SADDR_ETHER", 64, 48, "ether_addr"),
    ("arp daddr ether", "ARPHDR_DADDR_ETHER", 144, 48, "ether_addr"),
    ("arp saddr ip", "ARPHDR_SADDR_IP", 112, 32, "ipv4_addr"),
    ("arp daddr ip", "ARPHDR_DADDR_IP", 192, 32, "ipv4_addr"),
    ("ip version", "IPHDR_VERSION", 0, 4, "integer"),
    ("ip hdrlength", "IPHDR_HDRLENGTH", 4, 4, "integer"),
    ("ip dscp", "IPHDR_DSCP", 8, 6, "dscp"),
    ("ip ecn", "IPHDR_ECN", 14, 2, "ecn"),
    ("ip length", "IPHDR_LENGTH", 16, 16, "integer"),
    ("ip id", "IPHDR_ID", 32, 16, "integer"),
    ("ip frag-off", "IPHDR_FRAG_OFF", 48, 16, "integer"),
    ("ip ttl", "IPHDR_TTL", 64, 8, "integer"),
    ("ip protocol", "IPHDR_PROTOCOL", 72, 8, "inet_proto"),
    ("ip checksum", "IPHDR_CHECKSUM", 80, 16, "integer"),
    ("ip saddr", "IPHDR_SADDR", 96, 32, "ipv4_addr"),
    ("ip daddr", "IPHDR_DADDR", 128, 32, "ipv4_addr"),
])
def test_header_fields(spec, key, offset, bits, datatype):
    source = "describe " + spec
    expr, = parse_modular(source, "headers.nft").expressions
    assert (expr.key, expr.offset, expr.bits, expr.datatype) == (key, offset, bits, datatype)
    assert expr.byteorder == "big" and not expr.is_raw
    assert expr.span.source_name == "headers.nft"
    assert source[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("spec", ["ra ptr", "ra addr", "rr value", "lsrr value", "ssrr value"])
def test_invalid_option_field_reports_ip_token(spec):
    text = "rule t c ip option " + spec + " 1"
    with pytest.raises(SemanticError, match="unknown ip option type/field") as caught:
        parse_modular(text)
    span = caught.value.span
    assert text[span.column - 1:span.end_column - 1] == "ip"


@pytest.mark.parametrize("option", ["rr", "lsrr", "ssrr", "ra"])
@pytest.mark.parametrize("suffix", ["", " type"])
def test_option_presence_flag(option, suffix):
    result = parse_modular(f"rule ip t c ip option {option}{suffix} exists")
    expr, value = result.expressions
    assert (expr.option, expr.key, expr.flags) == ("IPOPT_" + option.upper(), "IPOPT_FIELD_TYPE", 1)
    assert (expr.bits, expr.datatype) == (8, "integer")
    assert value.value is True


@pytest.mark.parametrize("spec,field,offset,bits,datatype", [
    ("rr addr", "ADDR_0", 24, 32, "ipv4_addr"),
    ("lsrr ptr", "PTR", 16, 8, "integer"),
    ("ssrr length", "LENGTH", 8, 8, "integer"),
    ("ra value", "VALUE", 16, 16, "integer"),
])
def test_option_value_fields(spec, field, offset, bits, datatype):
    expr, = parse_modular("describe ip option " + spec).expressions
    assert (expr.key, expr.flags) == ("IPOPT_FIELD_" + field, 0)
    assert (expr.offset, expr.bits, expr.datatype) == (offset, bits, datatype)


def test_option_assignment_is_distinct_from_a_match():
    result = parse_modular("define n = 4\nrule ip t c ip option ra length set $n")
    stmt, = result.rules[0].statements
    option, ref = stmt.expressions
    assert stmt.kind == "payload_stmt"
    assert (option.key, option.flags) == ("IPOPT_FIELD_LENGTH", 0)
    assert ref.value is result.variables[0]
    with pytest.raises(UnexpectedInput):
        parse_modular("define n = 4\nrule ip t c ip option ra length 15 set $n")


def test_typeof_keeps_field_widths_and_compound_arp_addresses():
    result = parse_modular('''map bridge t m {
        typeof ether saddr . vlan id . arp daddr ip : ip ttl . ip option rr addr;
    }''')
    clause = result.declarations[0].value
    atoms = clause.key + clause.value
    assert [a.bits for a in atoms] == [48, 12, 32, 8, 32]
    assert [a.datatype for a in atoms] == [expr.datatype for expr in result.expressions]
    assert atoms[2].selector.tokens == ("arp", "daddr", "ip")
    assert all(a.byteorder == "big" for a in atoms)


def test_inner_headers_and_anonymous_chain_round_trip():
    result = parse_modular(
        'rule inet t c jump { gretap ether type ip gre ip ttl 64 ip option ra exists accept; }')
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    reparsed = parse_modular(emit(Document(tables=[table])))
    assert reparsed.rules[0].tokens == result.rules[0].tokens
    outer, = reparsed.rules[0].statements
    assert not outer.expressions
    ether, ip, option, _ = outer.rules[0].statements
    assert ether.expressions[0].protocol == "proto_eth"
    assert ip.expressions[0].protocol == "proto_ip"
    assert option.expressions[0].flags == 1


def test_included_invalid_option_in_typeof(tmp_path):
    child = tmp_path / "options.nft"
    child.write_text("set t s { typeof ip option ra addr; }")
    with pytest.raises(SemanticError, match="unknown ip option type/field") as caught:
        parse_modular('include "options.nft";', resolve_includes=True, include_paths=[tmp_path])
    assert caught.value.span.source_name == str(child)
