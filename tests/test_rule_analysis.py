from nftables_lark import analyze_ruleset, emit, parse


def test_pass7_reports_shadowing_and_contradictions_with_related_locations():
    doc = parse("""define SSH = 22
table inet t {
    chain c {
        ip saddr 192.0.2.0/24 tcp dport { $SSH, 80-90 } accept;
        ip saddr 192.0.2.4 tcp dport 85 accept;
        ip saddr 192.0.2.5 tcp dport $SSH drop;
        tcp dport >= 100 tcp dport < 100 drop;
        tcp dport 53 udp dport 53 accept;
        drop;
        counter accept;
    }
}
""", source_name="rules.nft")
    before = emit(doc)
    findings = analyze_ruleset(doc)
    assert [(item.code, item.rule_span.line, item.related_span.line if item.related_span else None)
            for item in findings] == [
        ("redundant-rule", 5, 4),
        ("unreachable-rule", 6, 4),
        ("contradictory-rule", 7, 7),
        ("contradictory-rule", 8, None),
        ("unreachable-rule", 10, 9),
    ]
    assert all(item.span.source_name == "rules.nft" and item.chain == "c" for item in findings)
    assert emit(doc) == before


def test_pass7_respects_dynamic_effects_and_local_chain_order():
    findings = analyze_ruleset(parse("""table inet t {
    chain writer { meta mark set 1; return; }
    chain edits {
        meta mark 1 drop;
        meta mark set 1;
        meta mark 1 accept;
    }
    chain calls {
        meta mark 1 drop;
        jump writer;
        meta mark 1 accept;
    }
    chain counters {
        tcp dport 22 drop;
        counter tcp dport 22 accept;
    }
    chain expiring {
        tcp dport { 443 timeout 1s } accept;
        tcp dport 443 drop;
    }
    chain dynamic {
        tcp dport @ports drop;
        tcp dport @ports accept;
    }
    set ports { type inet_service; }
    chain b { drop; }
    chain safe { accept; }
    chain positioned { drop; }
    chain nonscalar { tcp dport < { 443 } accept; tcp dport 22 drop; }
}
flush chain inet t b
add rule inet t b accept
insert rule inet t safe drop
add rule inet t positioned index 0 accept
"""))
    assert [(item.chain, item.code, item.rule_span.line, item.related_span.line) for item in findings] == [
        ("safe", "unreachable-rule", 27, 33),
    ]


def test_pass7_negation_and_empty_ranges():
    findings = analyze_ruleset(parse("""table inet t {
    chain c {
        tcp dport != { 20-25, 443 } tcp dport 22 accept;
        ip6 saddr 2001:db8::/32 ip6 saddr != 2001:db8::/32 drop;
        ip ttl > 255 accept;
    }
}
"""))
    assert [(item.code, item.span.line) for item in findings] == [
        ("contradictory-rule", 3), ("contradictory-rule", 4), ("contradictory-rule", 5),
    ]
