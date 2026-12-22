"""Batch 16-13 IPv6 extension fields and presence tests."""
import pytest
from lark import UnexpectedInput

from nftables_lark import emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import ExtensionHeaderExpression, SemanticError


@pytest.mark.parametrize("spec,raw_type,key,offset,bits,datatype", [
    ("rt2 addr", 43, "RT2HDR_ADDR", 64, 128, "ipv6_addr"),
    ("srh last-entry", 43, "RT4HDR_LASTENT", 32, 8, "integer"),
    ("srh flags", 43, "RT4HDR_FLAGS", 40, 8, "integer"),
    ("srh tag", 43, "RT4HDR_TAG", 48, 16, "integer"),
    ("srh sid[0]", 43, "RT4HDR_TAG", 48, 16, "integer"),
    ("srh sid[1]", 43, "RT4HDR_SID_1", 64, 128, "ipv6_addr"),
    ("srh sid[0x2]", 43, "RT4HDR_SID_1 + 1", 192, 128, "ipv6_addr"),
    ("srh sid[254]", 43, "RT4HDR_LASTENT", 32, 8, "integer"),
    ("srh sid[255]", 43, "RT4HDR_FLAGS", 40, 8, "integer"),
    ("srh sid[257]", 43, "RT4HDR_SID_1", 64, 128, "ipv6_addr"),
    ("frag nexthdr", 44, "FRAGHDR_NEXTHDR", 0, 8, "inet_proto"),
    ("frag reserved", 44, "FRAGHDR_RESERVED", 8, 8, "integer"),
    ("frag frag-off", 44, "FRAGHDR_FRAG_OFF", 16, 13, "integer"),
    ("frag reserved2", 44, "FRAGHDR_RESERVED2", 29, 2, "integer"),
    ("frag more-fragments", 44, "FRAGHDR_MFRAGS", 31, 1, "integer"),
    ("frag id", 44, "FRAGHDR_ID", 32, 32, "integer"),
    ("dst nexthdr", 60, "DSTHDR_NEXTHDR", 0, 8, "inet_proto"),
    ("dst hdrlength", 60, "DSTHDR_HDRLENGTH", 8, 8, "integer"),
    ("mh nexthdr", 135, "MHHDR_NEXTHDR", 0, 8, "inet_proto"),
    ("mh hdrlength", 135, "MHHDR_HDRLENGTH", 8, 8, "integer"),
    ("mh type", 135, "MHHDR_TYPE", 16, 8, "mh_type"),
    ("mh reserved", 135, "MHHDR_RESERVED", 24, 8, "integer"),
    ("mh checksum", 135, "MHHDR_CHECKSUM", 32, 16, "integer"),
])
def test_extension_field(spec, raw_type, key, offset, bits, datatype):
    text = "describe " + spec
    expr, = parse_modular(text, "extensions.nft").expressions
    assert isinstance(expr, ExtensionHeaderExpression)
    assert expr.protocol == "exthdr_" + ("rt4" if spec.startswith("srh ") else spec.split()[0])
    assert (expr.raw_type, expr.key, expr.offset, expr.bits) == (raw_type, key, offset, bits)
    assert (expr.datatype, expr.byteorder, expr.flags, expr.is_raw) == (datatype, "big", 0, False)
    assert expr.span.source_name == "extensions.nft"
    assert text[expr.span.column - 1:expr.span.end_column - 1] == spec


@pytest.mark.parametrize("name,raw_type", [
    ("hbh", 0), ("rt", 43), ("frag", 44), ("dst", 60), ("mh", 135),
])
def test_extension_presence_uses_next_header_template(name, raw_type):
    result = parse_modular(f"map inet t m {{ typeof exthdr {name} : {name} nexthdr; }}")
    presence, field = result.expressions
    assert (presence.protocol, presence.raw_type, presence.flags) == ("exthdr_" + name, raw_type, 1)
    assert presence.key == field.key == name.upper() + "HDR_NEXTHDR"
    assert (presence.offset, presence.bits, presence.datatype) == (0, 8, "inet_proto")
    assert field.flags == 0
    clause = result.declarations[0].value
    key, value = clause.key[0], clause.value[0]
    assert (key.datatype, key.bits, key.byteorder, key.span) == ("boolean", 1, None, presence.span)
    assert (value.datatype, value.bits, value.byteorder) == ("inet_proto", 8, "big")


@pytest.mark.parametrize("index", ["3", "253", "0x103"])
def test_unpopulated_sid_slot(index):
    text = f"describe srh sid[{index}]"
    with pytest.raises(SemanticError, match="srh sid index") as error:
        parse_modular(text)
    span = error.value.span
    assert text[span.column - 1:span.end_column - 1] == index


@pytest.mark.parametrize("spec", [
    "srh sid", "srh addr[1]", "frag type", "dst id", "mh flags",
    "exthdr srh", "exthdr rt2", "exthdr frag id",
])
def test_invalid_extension_syntax(spec):
    with pytest.raises(UnexpectedInput):
        parse_modular("describe " + spec)


def test_extension_typeof_concatenation():
    result = parse_modular(
        "map inet t m { typeof srh sid[2] . frag frag-off : mh type . exthdr dst; }")
    clause = result.declarations[0].value
    atoms = clause.key + clause.value
    assert [(a.datatype, a.bits) for a in atoms] == [
        ("ipv6_addr", 128), ("integer", 13), ("mh_type", 8), ("boolean", 1)]
    assert [a.span for a in atoms] == [e.span for e in result.expressions]


def test_extension_include_round_trip(tmp_path):
    child = tmp_path / "extensions.nft"
    child.write_text("jump { exthdr frag exists frag more-fragments 1 accept; }")
    result = parse_modular('chain ip6 t c { include "extensions.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    headers = [e for e in result.expressions if isinstance(e, ExtensionHeaderExpression)]
    assert [e.span.source_name for e in headers] == [str(child), str(child)]
    table = Table("ip6", "t", chains=[Chain("c", rules=list(result.rules))])
    reparsed = parse_modular(emit(Document(tables=[table])))
    outer, = reparsed.rules[0].statements
    assert not outer.expressions
    presence, match, _ = outer.rules[0].statements
    assert presence.expressions[0].flags == 1
    assert match.expressions[0].key == "FRAGHDR_MFRAGS"
