from nftables_lark import emit, lower_to_ir, parse


def test_pass8_preserves_statement_order_and_normalizes_operands_and_bindings():
    doc = parse("""define PORT = 20 + 2
define TARGET = other
table inet t {
    chain c {
        type filter hook input priority -10; policy drop;
        counter tcp dport eq $PORT ip6 saddr 2001:0db8::1 meta mark set (1 << 8) goto $TARGET comment "rule note";
    }
    chain other { return; }
}
flush chain inet t c
""", source_name="rules.nft")
    before = emit(doc)
    program = lower_to_ir(doc)
    symbols = {(item.kind, item.name): item for item in program.symbols}
    assert not program.diagnostics
    rule = program.rules[0]
    assert rule.chain_id == symbols["chain", "c"].id
    assert [(stmt.kind, stmt.opcode) for stmt in rule.statements] == [
        ("effect", "counter"), ("match", "tcp"), ("match", "ip6"), ("assignment", "set"),
        ("verdict", "goto"), ("comment", "comment"),
    ]
    match, = rule.statements[1].operations
    assert match.operator == "==" and match.left.datatype == "inet_service"
    port, = match.right
    assert port.reference.target == symbols["define", "PORT"].id
    assert port.folded.value == 22 and port.span.line == 6
    address = rule.statements[2].operations[0].right[0]
    assert address.text == "2001:0db8::1" and address.value == "2001:db8::1"
    assert rule.statements[3].operations[0].right[0].folded.value == 256
    action, = rule.statements[4].verdicts
    assert action.operand.reference.target == symbols["chain", "other"].id
    declaration, = symbols["chain", "c"].declarations
    assert declaration.hooks[0].priority == -10 and declaration.policy == "drop"
    assert program.entries[-1].command == "flush"
    assert any(item.target == rule.chain_id for item in program.entries[-1].references)
    assert emit(doc) == before


def test_pass8_preserves_mnemonic_priority_offsets():
    document = parse("""table inet t {
    chain first { type filter hook input priority filter + 1; policy accept; }
    chain earlier { type filter hook input priority filter - 5; policy drop; }
    flowtable routes { hook ingress priority filter + 2; devices = { lan0 }; }
}
""", source_name="priority.nft")
    program = lower_to_ir(document)
    hooks = {symbol.name: declaration.hooks[0] for symbol in program.symbols
             for declaration in symbol.declarations if declaration.hooks}
    assert {name: hook.priority for name, hook in hooks.items()} == {
        "first": "filter + 1", "earlier": "filter - 5", "routes": "filter + 2",
    }
    assert [hooks[name].span.line for name in ("first", "earlier", "routes")] == [2, 3, 4]
    assert emit(parse(emit(document))) == emit(document)


def test_pass8_lowers_verdict_maps_inline_chains_and_element_commands():
    program = lower_to_ir(parse("""table inet t {
    map actions { type inet_service : verdict; elements = { 443 : jump { return; } }; }
    map hits { type inet_service : counter; }
    counter saved { }
    chain main { tcp dport vmap @actions; }
}
add element inet t hits { 443 : saved }
""", source_name="objects.nft"))
    symbols = {(item.kind, item.name): item for item in program.symbols}
    table = symbols["map", "actions"].declarations[0]
    assert table.datatypes[0].values == ("verdict",)
    entry, = table.elements[0].elements
    anonymous_id = symbols["chain", None].id
    assert entry.value.reference.target == anonymous_id
    assert program.rules[0].chain_id == anonymous_id
    assert program.rules[1].statements[0].operations[0].right[0].reference.target == symbols["map", "actions"].id
    update, = program.entries[-1].elements
    value = update.elements[0].value
    assert value.reference.target == symbols["counter", "saved"].id
    assert value.datatype == "counter" and value.span.line == 7
