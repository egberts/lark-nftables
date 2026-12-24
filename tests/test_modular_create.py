"""Batch 90-03 create, insert and name-or-handle forwarding."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, parse_modular
from nftables_lark.modular import CommandBlock


@pytest.mark.parametrize("body,kind,block", [
    ("table inet t", "TABLE", None),
    ("table inet t { chain c { accept; }; }", "TABLE", "table_block"),
    ("chain inet t c", "CHAIN", None),
    ("chain inet t c { drop; }", "CHAIN", "chain_block"),
    ("set inet t s { type ipv4_addr; }", "SET", "set_block"),
    ("map inet t m { type ipv4_addr : inet_service; }", "SET", "map_block"),
    ("flowtable inet t ft { hook ingress priority 0; devices = { eth0 }; }",
     "FLOWTABLE", "flowtable_block"),
])
def test_create_blocks(body, kind, block):
    result = parse_modular("create " + body, "create.nft")
    cmd, = result.commands
    assert cmd.verb == "create" and cmd.object_type == "CMD_OBJ_" + kind
    assert (cmd.handle.family, cmd.handle.table) == ("inet", "t")
    assert cmd.allocation_span.column == 8
    assert cmd.allocation_span.source_name == "create.nft"
    if block is None:
        assert cmd.payload is None
    else:
        assert isinstance(cmd.payload, CommandBlock)
        assert cmd.payload.handle is cmd.handle
        assert cmd.payload.body.data == block
        assert cmd.payload.members[0] is (result.rules or result.declarations)[0]
        assert all(member.command == "create" for member in cmd.payload.members)


@pytest.mark.parametrize("kind,config,suffix", [
    ("counter", "", "COUNTER"),
    ("counter", "packets 2 bytes 4", "COUNTER"),
    ("quota", "over 3 kbytes", "QUOTA"),
    ("ct helper", '{ type "ftp" protocol tcp; }', "CT_HELPER"),
    ("ct timeout", "{ protocol tcp; }", "CT_TIMEOUT"),
    ("ct expectation", "{ dport 21; }", "CT_EXPECT"),
    ("limit", "rate 2/second", "LIMIT"),
    ("secmark", '"label"', "SECMARK"),
    ("synproxy", "mss 1400 wscale 3", "SYNPROXY"),
    ("tunnel", "{ id 1; ip daddr 192.0.2.1; }", "TUNNEL"),
    ("ct count", "{ over 3; }", "CONNLIMIT"),
])
def test_create_objects(kind, config, suffix):
    result = parse_modular(f"create {kind} t obj {config}")
    cmd, = result.commands
    decl, = result.declarations
    assert cmd.object_type == "CMD_OBJ_" + suffix
    assert cmd.payload is decl.value
    assert (decl.command, decl.family, decl.table) == ("create", "ip", "t")
    assert cmd.handle.name == cmd.payload.name == "obj"
    assert cmd.payload.kind == kind
    assert bool(cmd.payload.options) == bool(config)


def test_element_groups_respect_operation_and_variables():
    result = parse_modular("""define items = { 0 }
element t s { 1 }
create element t s { 2 }
create element ip t s { 3, 2 }
create element t s $items
create element t s { 4 }
add element t s { 5 }
element t s { 6 }
""")
    assert len(result.commands) == 7
    before, merged, variable, after, added = result.effective_commands
    assert [cmd.verb for cmd in result.effective_commands] == ["add", "create", "create", "create", "add"]
    assert merged.object_type == "CMD_OBJ_ELEMENTS"
    assert merged.span == result.commands[1].span
    assert variable.payload.value is result.variables[0]
    assert [[e.key.value for e in cmd.payload.elements] for cmd in (before, merged, after, added)] == [
        ["1"], ["2", "3", "2"], ["4"], ["5", "6"]]
    assert len(result.commands[1].payload.elements) == 1


@pytest.mark.parametrize("selector,position,index", [
    ("", None, None), ("position 3", 3, None), ("handle 0x10", 16, None), ("index 0", None, 1),
])
def test_insert_rule(selector, position, index):
    result = parse_modular(f"insert rule ip6 t c {selector} counter accept")
    cmd, = result.commands
    assert cmd.object_type == "CMD_OBJ_RULE"
    assert cmd.payload is result.rules[0]
    assert (cmd.payload.command, cmd.payload.chain) == ("insert", "c")
    assert (cmd.handle.position, cmd.handle.index, cmd.handle.handle) == (position, index, None)
    assert cmd.allocation_span.column == 8


@pytest.mark.parametrize("verb", ["delete", "destroy"])
@pytest.mark.parametrize("kind,scope", [
    ("table", "inet"), ("chain", "inet t"), ("set", "inet t"), ("counter", "inet t"),
])
def test_forward_name_and_id(verb, kind, scope):
    prefix = f"{verb} {kind} {scope}"
    named, numeric = parse_modular(f"{prefix} obj\n{prefix} handle 0x12").commands
    assert named.handle.family == numeric.handle.family == "inet"
    assert named.handle.handle is None and numeric.handle.handle == 18
    assert numeric.handle.name is None
    if kind == "table":
        assert named.handle.table == "obj" and numeric.handle.table is None
    else:
        assert named.handle.name == "obj" and named.handle.table == numeric.handle.table == "t"
    span = numeric.handle.selector_span
    assert (prefix + " handle 0x12")[span.column - 1:span.end_column - 1] == "0x12"


def test_forward_handle_overflow():
    with pytest.raises(SemanticError, match="invalid unsigned integer"):
        parse_modular("delete table handle 18446744073709551616")


@pytest.mark.parametrize("source", [
    "create rule t c accept", "insert t c accept", "create counter t obj { packets 1 bytes 2; }",
])
def test_create_insert_grammar_boundaries(source):
    with pytest.raises(UnexpectedInput):
        parse_modular(source)
