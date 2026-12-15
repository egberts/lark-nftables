from nftables_lark import check_expressions, parse


def test_rule_operands_and_collection_types():
    source = """define OVERSIZE = 70000
table inet t {
    set services { type inet_service; }
    set pairs { typeof ip saddr . tcp dport; }
    map verdicts { type inet_service : verdict; }
    map marks { type ipv4_addr : mark; }
    chain c {
        tcp dport @services accept;
        tcp dport $OVERSIZE accept;
        ip saddr { 192.0.2.1, 2001:db8::1 } accept;
        ip saddr @pairs accept;
        ip saddr . tcp dport @pairs accept;
        ip saddr @services accept;
        tcp dport vmap @verdicts;
        ip saddr vmap @marks;
        meta mark set ip saddr map @marks;
        tcp dport set ip saddr map @marks;
        ip ttl set 256;
        ct zone set tcp dport;
        meta mark set tcp dport;
        ip saddr & 255.255.255.0 192.0.2.0 accept;
    }
}
"""
    report = check_expressions(parse(source, source_name="rules.nft"))
    expected = [
        ("match-type-mismatch", 9, "$OVERSIZE", "16-bit"),
        ("match-type-mismatch", 10, "2001:db8::1", "ipv4_addr"),
        ("lookup-type-mismatch", 11, "ip saddr", "2 component"),
        ("lookup-type-mismatch", 13, "ip saddr", "inet_service"),
        ("lookup-type-mismatch", 15, "@marks", "expected verdict"),
        ("lookup-type-mismatch", 17, "@marks", "expected inet_service"),
        ("assignment-type-mismatch", 18, "256", "8-bit"),
        ("assignment-type-mismatch", 19, "tcp dport", "expected integer"),
    ]
    assert report.operations == report.rules == 14
    assert len(report.diagnostics) == len(expected)
    for diagnostic, (code, line, operand, message) in zip(report.diagnostics, expected):
        span = diagnostic.location
        assert (diagnostic.code, span.source_name, span.line) == (code, "rules.nft", line)
        assert source.splitlines()[line - 1][span.column - 1:span.end_column - 1] == operand
        assert message in diagnostic.message


def test_anonymous_maps_and_map_key_membership():
    source = """table inet t {
    map ports { type inet_service : mark; }
    chain c {
        tcp dport @ports accept;
        meta mark set 1 map add @ports { 1 : 2 };
        tcp dport vmap { 20 : accept, 70000 : drop, 30 : 1 };
        tcp sport set tcp dport map { 20 : 21, 21 : 2001:db8::1 };
        meta mark set { 1, 2 };
        tcp dport set 15-20;
        tcp dport vmap @services;
    }
    set services { type inet_service; }
}
"""
    report = check_expressions(parse(source))
    assert [(item.code, item.location.line) for item in report.diagnostics] == [
        ("lookup-type-mismatch", 6), ("lookup-type-mismatch", 6),
        ("lookup-type-mismatch", 7), ("assignment-type-mismatch", 8), ("assignment-type-mismatch", 9),
        ("lookup-type-mismatch", 10),
    ]
    assert report.diagnostics[-1].message == "expected a map, got a set"
