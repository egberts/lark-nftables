"""Batch 90-02 add and replace command allocations."""
import pytest

from nftables_lark import SemanticError, parse_modular
from nftables_lark.modular import CommandBlock


@pytest.mark.parametrize("body,kind,name", [
    ("table inet t", "TABLE", None), ("chain inet t c", "CHAIN", "c"),
])
def test_bare_and_empty_blocks(body, kind, name):
    bare, empty = parse_modular(f"add {body}\n{body} {{}}").commands
    assert bare.object_type == empty.object_type == "CMD_OBJ_" + kind
    assert bare.payload is None
    assert isinstance(empty.payload, CommandBlock)
    assert empty.payload.handle is empty.handle
    assert empty.payload.members == ()
    assert empty.payload.span.column == empty.payload.span.end_column
    assert (bare.handle.family, bare.handle.table, bare.handle.name) == ("inet", "t", name)
    assert bare.allocation_span.column == 5 and empty.allocation_span.column == 1


@pytest.mark.parametrize("body,kind,production", [
    ("set t s { type ipv4_addr; }", "SET", "set_block"),
    ("map t s { type ipv4_addr : inet_service; }", "SET", "map_block"),
    ("flowtable t s { hook ingress priority 0; devices = { eth0 }; }", "FLOWTABLE", "flowtable_block"),
])
def test_block_commands(body, kind, production):
    result = parse_modular(body)
    cmd, = result.commands
    assert cmd.object_type == "CMD_OBJ_" + kind
    assert cmd.payload.body.data == production
    assert (cmd.handle.family, cmd.handle.table, cmd.handle.name) == ("ip", "t", "s")
    assert cmd.payload.members[0] is result.declarations[0]


def test_table_and_chain_share_projected_members():
    result = parse_modular('table inet t { chain c { accept; }; limit ratecap { rate 2/second; }; }\n'
                           'add chain inet t q { drop; }')
    table, chain = result.commands
    assert table.payload.members == (result.rules[0], result.declarations[0])
    assert chain.payload.members[0] is result.rules[1]


@pytest.mark.parametrize("body,selector,value", [
    ("add rule inet t c position 3 accept", "position", 3),
    ("add rule inet t c handle 0x10 accept", "position", 16),
    ("rule inet t c index 0 drop", "index", 1),
    ("inet t c index 3 drop", "index", 4),
    ("replace rule inet t c handle 42 drop", "handle", 42),
])
def test_rule_selector(body, selector, value):
    result = parse_modular(body)
    command, = result.commands
    assert command.object_type == "CMD_OBJ_RULE"
    assert command.payload is result.rules[0]
    h = command.handle
    assert (h.family, h.table, h.name) == ("inet", "t", "c")
    assert {k: getattr(h, k) for k in ("position", "index", "handle")
            if getattr(h, k) is not None} == {selector: value}
    span = h.selector_span
    expected = body.split()[-2] if "handle" in body else " ".join(body.split()[-3:-1])
    assert body[span.column - 1:span.end_column - 1] == expected


@pytest.mark.parametrize("selector", ["index", "handle", "position"])
def test_rule_selector_overflow(selector):
    with pytest.raises(SemanticError, match="invalid unsigned integer"):
        parse_modular(f"rule t c {selector} 18446744073709551616 accept")


@pytest.mark.parametrize("kind,config,suffix", [
    ("counter", "", "COUNTER"),
    ("counter", "packets 2 bytes 4", "COUNTER"),
    ("counter", "{ packets 2 bytes 4; }", "COUNTER"),
    ("quota", "over 3 kbytes", "QUOTA"),
    ("quota", "{ over 3 kbytes; }", "QUOTA"),
    ("ct helper", '{ type "ftp" protocol tcp; }', "CT_HELPER"),
    ("ct timeout", "{ protocol tcp; }", "CT_TIMEOUT"),
    ("ct expectation", "{ dport 21; }", "CT_EXPECT"),
    ("limit", "rate 2/second", "LIMIT"),
    ("limit", "{ rate 2/second; }", "LIMIT"),
    ("secmark", '"label"', "SECMARK"),
    ("secmark", '{ "label"; }', "SECMARK"),
    ("synproxy", "mss 1400 wscale 3", "SYNPROXY"),
    ("synproxy", "{ mss 1400 wscale 3; }", "SYNPROXY"),
    ("tunnel", "{ id 1; ip daddr 192.0.2.1; }", "TUNNEL"),
    ("ct count", "{ over 3; }", "CONNLIMIT"),
])
def test_named_object_commands(kind, config, suffix):
    result = parse_modular(f"add {kind} inet t obj {config}")
    cmd, = result.commands
    decl, = result.declarations
    assert cmd.object_type == "CMD_OBJ_" + suffix
    assert cmd.payload is decl.value
    assert (cmd.payload.kind, cmd.payload.name) == (kind, "obj")
    assert (decl.family, decl.table) == (cmd.handle.family, cmd.handle.table)
    assert bool(cmd.payload.options) == bool(config)


def test_element_collapse_is_ordered_and_preserves_source(tmp_path):
    child = tmp_path / "more.nft"
    child.write_text("element ip t s { 2, 1 }")
    result = parse_modular('add element t s { 1 }\ninclude "more.nft"\nelement t s { 3 }',
                           resolve_includes=True, include_paths=[tmp_path])
    assert len(result.commands) == 3
    assert result.commands[0].payload is result.set_expressions[0]
    cmd, = result.effective_commands
    assert cmd.object_type == "CMD_OBJ_ELEMENTS"
    assert [e.key.value for e in cmd.payload.elements] == ["1", "2", "1", "3"]
    assert cmd.payload.elements[1].span.source_name == str(child)
    assert len(result.commands[0].payload.elements) == 1


@pytest.mark.parametrize("middle", [
    "element ip6 t s { 2 }", "element t other { 2 }", "element other s { 2 }",
    "list ruleset", "create element t s { 2 }", "element t s $items",
])
def test_collapse_boundaries(middle):
    result = parse_modular(f"define items = {{ 2 }}\nelement t s {{ 1 }}\n{middle}\nelement t s {{ 3 }}")
    assert result.effective_commands == result.commands
    if "$items" in middle:
        assert result.commands[1].payload.value is result.variables[0]
