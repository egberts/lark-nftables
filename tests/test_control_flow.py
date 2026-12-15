from nftables_lark import analyze_control_flow, emit, parse


def test_pass5_calls_and_returns_follow_source_rule_order():
    doc = parse("""define NEXT = tail
table inet t {
    chain entry { type filter hook input priority 0; policy drop;
        jump middle;
        tcp dport 443 accept;
        return;
    }
    chain middle { goto $NEXT; }
    chain tail { continue; return; }
}
insert rule inet t tail counter
""", source_name="rules.nft")
    before = emit(doc)
    report = analyze_control_flow(doc)
    assert not report.diagnostics
    entry = [rule for rule in report.rules if rule.chain.name == "entry"]
    jump, = entry[0].verdicts
    assert jump.target.name == "middle"
    assert jump.target.symbol_id is not None
    assert jump.continuation.kind == "next-rule"
    assert jump.continuation.span == entry[1].span
    assert entry[1].verdicts[0].continuation.kind == "next-base-chain"
    assert entry[2].verdicts[0].continuation.policy == "drop"

    goto = next(rule.verdicts[0] for rule in report.rules if rule.chain.name == "middle")
    tail = [rule for rule in report.rules if rule.chain.name == "tail"]
    assert goto.target.name == "tail"
    assert goto.target.entry == tail[0].span
    assert tail[0].span.line == 11
    assert goto.continuation.kind == "saved-jump-or-base-policy"
    assert tail[1].verdicts[0].continuation.span == tail[2].span
    assert tail[2].verdicts[0].continuation.kind == "saved-jump-or-base-policy"
    assert before == emit(doc)


def test_pass5_resolves_named_and_inline_verdict_maps_and_anonymous_chains():
    report = analyze_control_flow(parse("""table inet t {
    chain entry { type filter hook input priority 0;
        tcp dport vmap @ports;
        udp dport vmap { 53 : goto { return; }, 123 : drop };
        return;
    }
    chain target { return; }
    map ports { type inet_service : verdict; elements = { 443 : jump target }; }
}
add element inet t ports { 80 : accept }
"""))
    assert not report.diagnostics
    entry = [rule for rule in report.rules if rule.chain.name == "entry"]
    named, = entry[0].verdicts
    assert named.target_name == "@ports"
    assert named.continuation.span == entry[1].span
    branch, accept = named.branches
    assert branch.key == "443" and branch.target.name == "target"
    assert branch.continuation.span == entry[1].span
    assert accept.key == "80" and accept.continuation.kind == "next-base-chain"

    inline, = entry[1].verdicts
    goto, drop = inline.branches
    anonymous, = [rule for rule in report.rules if rule.chain.name is None]
    assert goto.target.entry == anonymous.span
    assert goto.continuation.policy == "accept"
    assert drop.continuation.kind == "drop-packet"
    assert anonymous.verdicts[0].continuation.kind == "saved-jump-or-base-policy"


def test_pass5_diagnoses_bad_targets_and_preserves_redirect_as_an_icmp_value():
    report = analyze_control_flow(parse("""table ip t {
    chain hooked { type filter hook input priority 0; }
    chain c {
        jump missing;
        goto hooked;
        jump c;
        accept counter;
        icmp type redirect counter drop;
    }
}
""", source_name="flows.nft"))
    assert [(item.code, item.location.line) for item in report.diagnostics] == [
        ("unresolved-chain-target", 4), ("base-chain-target", 5),
        ("recursive-chain-target", 6), ("statement-after-verdict", 7),
    ]
    assert all(item.location.source_name == "flows.nft" for item in report.diagnostics)
    assert report.rules[-1].verdicts[0].kind == "drop"
