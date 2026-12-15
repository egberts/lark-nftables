from nftables_lark import emit, evaluate_rule_constants, parse


def test_folds_rule_operands_with_lexical_bindings_and_preserves_dynamic_parts():
    source = """define BASE = 16
define HOST = 192.0.2.17
table inet t {
    chain c {
        ip saddr $HOST / (16 + 8) accept;
        tcp dport { ($BASE + 2), 443 } accept;
        meta mark set (($BASE | 3) << 1);
        redefine BASE = 8
        ct mark set (meta mark | ($BASE + 1));
        ip ttl set ($BASE + 2);
        meta mark set tcp dport map { ($BASE + 2) : (1 << 8) };
        queue num ($BASE + 1);
        meta mark set meta mark;
    }
}
"""
    document = parse(source, source_name="rules.nft")
    before = emit(document)
    result = evaluate_rule_constants(document)
    assert [(item.role, item.value_text) for item in result.folded] == [
        ("match", "192.0.2.0/24"),
        ("match", "{ 18, 443 }"),
        ("assignment", "38"),
        ("assignment", "(meta mark | 9)"),
        ("assignment", "10"),
        ("assignment-map", "{ 10 : 256 }"),
        ("queue", "9"),
    ]
    assert all(item.table == ("inet", "t") and item.chain == "c" for item in result.folded)
    assert not result.diagnostics
    assert emit(document) == before


def test_reports_evaluation_failures_at_rule_uses():
    source = """define INVALID = (1 << 5000)
table inet t {
    chain c {
        tcp dport (1 << -1) accept;
        meta mark set $INVALID;
        ct mark set $UNDEFINED;
        meta mark set (1 | (2 + 3));
    }
}
"""
    result = evaluate_rule_constants(parse(source, source_name="rules.nft"))
    assert [item.value_text for item in result.folded] == ["5"]
    expected = [
        ("1 << -1", "Shift count -1"),
        ("$INVALID", "Definition of $INVALID contains an unresolved constant"),
        ("$UNDEFINED", "Undefined rule constant $UNDEFINED"),
    ]
    assert len(result.diagnostics) == len(expected)
    for line, (item, (operand, message)) in enumerate(zip(result.diagnostics, expected), start=4):
        assert item.code == "constant-evaluation"
        assert message in item.message
        span = item.location
        assert (span.source_name, span.line) == ("rules.nft", line)
        assert source.splitlines()[line - 1][span.column - 1:span.end_column - 1] == operand
