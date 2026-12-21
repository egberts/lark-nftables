"""Batch 15-01 exercises the numbered grammar and its semantic actions."""
import pytest

from nftables_lark import SemanticError, parse_modular
from nftables_lark.modular import ChainPolicy, CollectionType, DeviceList, Variable


@pytest.mark.parametrize("tail", ["", ",", ",\n", ",\r\n"])
def test_device_list_preserves_order_and_member_binding(tail):
    source = ('define nic = "eth1"\n'
              'flowtable inet t ft { devices = { "eth0", $nic, lan' + tail + ' }; }')
    result = parse_modular(source, "devices.nft")
    decl, = result.declarations
    value = decl.value
    assert (decl.family, decl.table, value.name, value.kind) == ("inet", "t", "ft", "flowtable")
    assert isinstance(value, DeviceList)
    use, = result.variables
    assert value.devices == ("eth0", use, "lan")
    assert use.datatype == "ifname" and use.definition.tokens == ('"eth1"',)
    assert use.span.line == 2 and use.definition.span.line == 1
    assert value.span.source_name == "devices.nft"


def test_whole_device_list_variable_differs_from_a_single_list_member():
    source = '''define ports = { "lan0", "lan1" }
table netdev t {
    flowtable f { devices = $ports; };
    chain c { devices = { $ports }; };
}'''
    flow, chain = parse_modular(source).declarations
    assert isinstance(flow.value.devices, Variable)
    member, = chain.value.devices
    assert member.definition is flow.value.devices.definition
    assert chain.value.kind == "chain"


@pytest.mark.parametrize("bad", ["", "a" * 16, "é" * 8])
def test_invalid_interface_in_flowtable_reports_exact_member(bad):
    source = f'flowtable ip t f {{ devices = {{ lan, "{bad}" }}; }}'
    with pytest.raises(SemanticError, match="interface name") as exc:
        parse_modular(source)
    assert exc.value.span.column == source.index('"') + 1


def test_concatenated_types_keep_canonical_names_widths_and_map_sides():
    result = parse_modular('''table inet t {
    set s { type mark . dscp . ecn . classid . time; };
    map m { type ipv4_addr . inet_service : ipv6_addr . mark; };
}''')
    s, m = (d.value for d in result.declarations)
    assert isinstance(s, CollectionType) and s.kind == "set" and s.value is None
    assert [a.spelling for a in s.key] == ["mark", "dscp", "ecn", "classid", "time"]
    assert [a.bits for a in s.key] == [32, 6, 2, 32, 64]
    assert s.key[3].datatype == "tc_handle"
    assert [a.byteorder for a in s.key] == ["host", "big", "big", "host", "host"]
    assert m.kind == "map" and m.name == "m"
    assert [a.datatype for a in m.key] == ["ipv4_addr", "inet_service"]
    assert [a.datatype for a in m.value] == ["ipv6_addr", "mark"]
    assert m.key[0].span.column < m.key[1].span.column < m.value[0].span.column


@pytest.mark.parametrize("source", [
    "set ip t s { type ipv4_addr . bogus; }",
    "map inet t m { type mark : bogus; }",
    "table ip t { set s { type bogus; }; }",
])
def test_unknown_datatype_points_to_atom(source):
    with pytest.raises(SemanticError, match="unknown datatype bogus") as exc:
        parse_modular(source, "types.nft")
    assert exc.value.span.source_name == "types.nft"
    assert exc.value.span.column == source.index("bogus") + 1


def test_policies_preserve_constants_and_typed_variables():
    result = parse_modular('''define verdictvar = "drop"
table inet t {
    chain a { policy accept; };
    chain b { policy drop; };
    chain c { policy $verdictvar; };
}''')
    a, b, c = (entry.value for entry in result.declarations)
    assert all(isinstance(v, ChainPolicy) for v in (a, b, c))
    assert (a.chain, a.value, b.chain, b.value) == ("a", 1, "b", 0)
    assert c.value is result.variables[0]
    assert c.value.datatype == "policy" and c.value.definition.tokens == ('"drop"',)


@pytest.mark.parametrize("code,kind,value", [
    ("port-unreachable", "symbol", "port-unreachable"), ("0x03", "integer", 3),
    ("010", "integer", 8), ("0", "integer", 0),
])
def test_reject_operand(code, kind, value):
    source = f"rule ip t c reject with icmp type {code}"
    operand, = parse_modular(source).rules[0].statements[0].operands
    assert (operand.kind, operand.value) == (kind, value)
    assert source[operand.span.column-1:operand.span.end_column-1] == code


@pytest.mark.parametrize("expr", ["queue num $low - 0x10", "queue to $low - 0x10"])
def test_queue_endpoints_are_ordered_operands(expr):
    result = parse_modular(f"define low = 4\nrule ip t c {expr}")
    lo, hi = result.rules[0].statements[0].operands
    assert lo.value is result.variables[0]
    assert lo.value.definition.tokens == ("4",)
    assert hi.kind == "integer" and hi.value == 16


def test_redefinition_resolves_initializer_before_replacing_binding():
    result = parse_modular('''define pool = 1
rule ip t c queue num $pool
redefine pool = $pool
rule ip t c queue num $pool
''')
    before, initializer, after = result.variables
    assert before.definition is initializer.definition
    assert after.definition is not before.definition
    assert after.definition.tokens == ("$", "pool")


def test_lexical_bindings_do_not_escape_chains_or_tables():
    result = parse_modular('''define portvar = 1
table inet t {
    redefine portvar = 2;
    chain a { redefine portvar = 3; tcp dport $portvar; undefine portvar; tcp dport $portvar; };
    chain b { tcp dport $portvar; };
}
rule inet t c tcp dport $portvar
''')
    assert [v.definition.tokens for v in result.variables] == [("3",), ("2",), ("2",), ("1",)]


@pytest.mark.parametrize("source", [
    "rule ip t c queue num $absent_var\ndefine absent_var = 2\n",
    "define absent_var = $absent_var\n",
    "define absent_var = 2\nundefine absent_var\nrule ip t c queue num $absent_var",
    "chain t c { define absent_var = 2; }\nrule t c queue num $absent_var",
])
def test_undefined_variable_fails_at_its_identifier(source):
    with pytest.raises(SemanticError, match="unknown identifier 'absent_var'") as exc:
        parse_modular(source)
    span = exc.value.span
    assert source.splitlines()[span.line-1][span.column-1:span.end_column-1] == "absent_var"


def test_typo_suggests_visible_binding_without_leaking_across_parses():
    with pytest.raises(SemanticError, match="did you mean identifier 'uplink'"):
        parse_modular('define uplink = "eth0"\nflowtable ip t ft { devices = $uplnk; }')
    with pytest.raises(SemanticError, match="unknown identifier 'uplink'"):
        parse_modular("flowtable ip t ft { devices = $uplink; }")


@pytest.mark.parametrize("source,message", [
    ("define x = 1\ndefine x = 2\n", "redefinition of symbol 'x'"),
    ("undefine x\n", "undefined symbol 'x'"),
    ("rule t c reject with icmp type 18446744073709551616", "invalid unsigned integer"),
])
def test_invalid_binding_or_numeric_operand(source, message):
    with pytest.raises(SemanticError, match=message):
        parse_modular(source)


def test_anonymous_chain_inherits_lexical_binding():
    result = parse_modular('chain t c { define q = 7; jump { queue num $q; }; }')
    child, = result.rules[0].statements[0].rules
    operand, = child.statements[0].operands
    assert operand.value.definition.tokens == ("7",)
    assert operand.value is result.variables[0]


def test_variable_and_type_checks_do_not_rewrite_cst_or_emitter_tokens():
    source = 'define q = 4\nrule t c queue num $q'
    result = parse_modular(source)
    assert result.rules[0].tokens == ["queue", "num", "$", "q"]
    assert len(list(result.tree.find_data("variable_expr"))) == 1
    assert result.variables[0].span.column == source.splitlines()[1].index("$") + 1
