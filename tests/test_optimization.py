from nftables_lark import lower_to_ir, optimize_ir, parse


def test_pass9_simplifies_typed_operands_without_changing_rule_order_or_effects():
    program = lower_to_ir(parse("""define ZERO = 0
table inet t {
    chain c {
        meta mark set ((meta mark | $ZERO) & 0xffffffff);
        tcp dport { 443, 443 } counter accept;
        tcp dport != { 22, 22, 80 } drop;
        tcp dport & 0 == 0 accept;
    }
}
""", source_name="rules.nft"))
    result = optimize_ir(program)
    rules = result.program.rules
    assert [rule.id for rule in rules] == [rule.id for rule in program.rules]
    for old, new in zip(program.rules, rules):
        assert old.span == new.span
        assert [(stmt.kind, stmt.tokens, stmt.verdicts, stmt.references) for stmt in old.statements] == [
            (stmt.kind, stmt.tokens, stmt.verdicts, stmt.references) for stmt in new.statements
        ]
    mark = rules[0].statements[0].operations[0].right[0]
    assert mark.kind == "selector" and mark.text == "meta mark"
    assert program.rules[0].statements[0].operations[0].right[0].kind == "operation"
    assert rules[1].statements[0].operations[0].right[0].value == 443
    negation = rules[2].statements[0].operations[0]
    assert negation.operator == "!="
    assert [member.key.value for member in negation.right[0].elements] == [22, 80]
    assert rules[3] == program.rules[3]  # A zero mask still needs the TCP header read.
    assert [(item.code, item.span.line) for item in result.opportunities] == [
        ("constant-fold", 4), ("identity-operation", 4), ("identity-operation", 4),
        ("duplicate-set-element", 5), ("singleton-set", 5), ("duplicate-set-element", 6),
    ]
    assert all(item.span.source_name == "rules.nft" for item in result.opportunities)
    assert optimize_ir(result.program).opportunities == ()


def test_pass9_keeps_unproven_and_stateful_expressions():
    before = lower_to_ir(parse("""table inet t {
    set peers { type inet_service; }
    map marks { type inet_service : mark; }
    map decisions { type inet_service : verdict; }
    chain c {
        tcp dport @peers accept;
        tcp dport { 443 timeout 1s, 443 } accept;
        tcp dport (65535 + 1) drop;
        meta nftrace set (2 + 1);
        meta mark set tcp dport map @marks;
        tcp dport vmap @decisions;
    }
}
"""))
    result = optimize_ir(before)
    assert not result.opportunities
    assert result.program == before
