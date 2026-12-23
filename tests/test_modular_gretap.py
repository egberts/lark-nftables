"""Batch 50-07 GRE fields, GRETAP and extension-header forwarding."""
import pytest
from lark import UnexpectedInput

from nftables_lark import parse_modular
from nftables_lark.modular import ExtensionHeaderExpression


@pytest.mark.parametrize("field,bits,datatype", [
    ("version", 3, "integer"), ("flags", 5, "integer"), ("protocol", 16, "ether_type"),
])
def test_gre_typeof_and_write(field, bits, datatype):
    result = parse_modular(f"set inet t s {{ typeof gre {field}; }}\nrule inet t c gre {field} set 1")
    atom, = result.declarations[0].value.key
    assert (atom.bits, atom.datatype, atom.byteorder) == (bits, datatype, "big")
    write = result.rules[0].statements[0].payload
    assert write.target.key == "GREHDR_" + field.upper()
    assert write.target.inner_desc is None


@pytest.mark.parametrize("spec", [
    "ether type", "vlan id", "arp operation", "ip saddr", "tcp sport",
    "tcp option maxseg size", "sctp chunk data tsn",
])
def test_gretap_preserves_inner_expression_and_location(spec):
    source = f"rule inet t c gretap {spec} 1"
    result = parse_modular(source, "inner.nft")
    header = result.rules[0].statements[0].match.left
    assert header is result.expressions[0]
    assert header.inner_desc == "proto_gretap"
    assert header.span.source_name == "inner.nft"
    assert source[header.span.column - 1:header.span.end_column - 1] == spec


def test_gretap_typeof_and_nested_write():
    result = parse_modular(
        "map inet t m { typeof gretap ether type : gretap tcp option maxseg; }\n"
        "rule inet t c jump { gretap tcp option maxseg size set 1200; }")
    clause = result.declarations[0].value
    assert (clause.key[0].datatype, clause.value[0].datatype) == ("ether_type", "boolean")
    outer, = result.rules[0].statements
    write = outer.rules[0].statements[0].payload
    assert (write.kind, write.target.inner_desc) == ("exthdr", "proto_gretap")
    assert write.value.value == "1200"


@pytest.mark.parametrize("spec", [
    "hbh nexthdr", "rt nexthdr", "rt0 addr[1]", "rt2 addr",
    "srh tag", "frag id", "dst hdrlength", "mh type",
])
def test_exthdr_forwards_original_leaf(spec):
    result = parse_modular(f"rule inet t c {spec} 1")
    header = result.rules[0].statements[0].match.left
    assert isinstance(header, ExtensionHeaderExpression)
    assert header is result.expressions[0]
    assert header.inner_desc is None


@pytest.mark.parametrize("spec", ["gre ether type", "gretap flags", "gretap vni"])
def test_gre_and_gretap_have_distinct_inner_grammars(spec):
    with pytest.raises(UnexpectedInput):
        parse_modular(f"rule inet t c {spec} 1")
