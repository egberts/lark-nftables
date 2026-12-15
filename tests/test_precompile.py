from nftables_lark import collect_declarations, emit, parse, precompile


def _compile(source):
    return precompile(parse(source, source_name="rules.nft"))


def test_pass2_checks_attachment_and_rule_context_without_adding_identifiers():
    source = """define UDP_PROTO = 17
table ip t {
    chain start { type filter hook input priority 0;
        ip6 saddr ::1 accept;
        meta l4proto $UDP_PROTO tcp dport 443 accept;
        goto start;
        masquerade;
    }
    chain regular { policy drop; }
    chain wrong { type nat hook forward priority 0; }
    chain nat_out { type nat hook output priority 0; }
}
add rule ip t nat_out masquerade
table netdev edge { chain bad { type filter hook ingress priority 0; } }
table netdev other { chain good { type filter hook ingress device "eth0" priority 0; } }
flowtable inet f ft { hook forward priority 0; }
add rule inet f c meta nfproto ipv4 ip6 saddr ::1 accept
"""
    document = parse(source, source_name="rules.nft")
    assert not collect_declarations(document).diagnostics
    result = precompile(document)
    assert [(item.code, item.location.line) for item in result.diagnostics] == [
        ("family-context", 4), ("protocol-context", 5), ("chain-context", 6),
        ("chain-context", 7), ("chain-context", 9), ("hook-context", 10),
        ("hook-context", 13), ("hook-context", 14), ("hook-context", 16), ("family-context", 17),
    ]
    for item, spelling in zip(result.diagnostics, (
        "ip6", "tcp", "start", "masquerade", "policy drop", "forward", "masquerade", "ingress", "forward", "ip6",
    )):
        span = item.location
        line = source.splitlines()[span.line - 1]
        assert span.source_name == "rules.nft"
        assert line[span.column - 1:span.end_column - 1] == spelling
    assert result.bindings[1].reference.site.role == "goto"
    assert result.bindings[1].status == "resolved"


def test_pass2_keeps_protocol_facts_local_and_defers_unknown_hook_context():
    result = _compile("""table inet t {
    chain output { type nat hook output priority 0; jump regular; }
    chain regular {
        meta l4proto { tcp, udp } tcp dport 443 accept;
        meta l4proto != tcp udp dport 53 accept;
        ip6 nexthdr 44 tcp dport 443 accept;
        meta nfproto ipv4 ip saddr 192.0.2.1 accept;
        udp dport 53 accept;
        masquerade;
    }
}
""")
    assert not result.diagnostics


def test_pass2_allows_inet_ingress_with_a_device_and_both_ip_versions():
    result = _compile("""table inet edge {
    chain ingress_ok {
        type filter hook ingress device "eth0" priority 0;
        ip saddr 192.0.2.1 accept;
        ip6 saddr 2001:db8::1 accept;
    }
    chain no_device { type filter hook ingress priority 0; }
    chain wrong_device { type filter hook output device "eth0" priority 0; }
}
""")
    assert [(item.code, item.location.line) for item in result.diagnostics] == [
        ("hook-context", 7), ("hook-context", 8),
    ]
    assert "has no device attachment" in result.diagnostics[0].message
    assert "does not support a device attachment" in result.diagnostics[1].message


def test_forward_references_have_qualified_identities_and_token_spans():
    result = _compile("""table inet filter {
    chain input { ip saddr @allowed jump inspect; }
    set allowed { type ipv4_addr; }
    chain inspect { return; }
}
table ip filter {
    chain inspect { accept; }
}
""")
    assert [item.occurrence.site.name for item in result.declarations] == [
        "filter", "input", "allowed", "inspect", "filter", "inspect",
    ]
    lookup, jump = result.bindings
    assert lookup.declaration == result.declarations[2]
    assert jump.declaration == result.declarations[3]
    assert jump.reference.site.table == ("inet", "filter")
    span = jump.reference.site.span
    assert (span.source_name, span.line, span.column, span.end_column) == ("rules.nft", 2, 42, 49)
    assert not result.diagnostics


def test_pass2_resolves_collection_declarations_and_typeof(tmp_path):
    options = tmp_path / "collection.nft"
    options.write_text("type ipv4_addr . inet_service;\n", encoding="utf-8")
    root = tmp_path / "rules.nft"
    source = '''table inet t {
    set peers { include "collection.nft"; }
    map destinations {
        typeof iifname . ct original ip saddr : interval ip6 daddr . udp dport;
    }
}
add set inet t protocols { typeof meta l4proto; }
create map inet t verdicts { typeof tcp dport : verdict; }
add map inet t counters { type inet_service : counter; }
'''
    document = parse(source, source_name=root, resolve_includes=True, include_paths=[tmp_path])
    inventory = collect_declarations(document)
    result = precompile(document)
    assert not result.diagnostics and not inventory.diagnostics
    types = {item.declaration.site.name: item for item in result.datatypes}
    assert types["peers"].clause.origin == "type"
    assert types["peers"].clause.span.source_name == str(options)
    assert types["peers"].key_types == ("ipv4_addr", "inet_service")
    destinations = types["destinations"]
    assert destinations.clause.origin == "typeof" and destinations.clause.value_interval
    assert destinations.key_types == ("ifname", "ipv4_addr")
    assert destinations.value_types == ("ipv6_addr", "inet_service")
    assert types["protocols"].key_types == ("inet_proto",)
    assert types["verdicts"].value_types == ("verdict",)
    assert types["counters"].value_types == ("counter",)
    assert types["peers"].symbol_id == next(d.symbol_id for d in inventory.declarations
                                            if d.occurrence.site.name == "peers")
    reparsed = precompile(parse(emit(document)))
    assert [item.key_types for item in reparsed.datatypes] == [item.key_types for item in result.datatypes]


def test_pass2_retains_known_components_of_unresolved_datatypes():
    result = _compile("""table inet t {
    set declared { type ipv4_addr . unknown_dtype; }
    set inferred { typeof fib daddr . iif type . ip nonexistent; }
}
""")
    assert [item.key_types for item in result.datatypes] == [
        ("ipv4_addr", None), ("fib_addrtype", None),
    ]
    assert [(item.code, item.span.line) for item in result.diagnostics] == [
        ("unknown-datatype", 2), ("unresolved-typeof", 3),
    ]


def test_pass2_checks_literal_set_elements_and_map_keys_and_values():
    source = """table inet t {
    set peers {
        type ipv4_addr . inet_service;
        elements = { 192.0.2.1 . https, 2001:db8::1 . 443, 192.0.2.2 . 65536, 192.0.2.3 };
    }
    map routes {
        typeof ip saddr : interval ip6 daddr . udp dport;
        elements = { 192.0.2.1 : 2001:db8::1 . 80-90, 2001:db8::2 : 192.0.2.10 . 89 };
    }
    map verdicts {
        type inet_service : verdict;
        elements = { 443 : accept, 22 : 1, 333 };
    }
}
add element inet t peers { 2001:db8::9 . 22 }
element inet t verdicts { 24 : "bad-verdict" }
delete element inet t verdicts { 25 }
get element inet t peers { 192.0.2.1 . 80 }
add counter inet t hits
add quota inet t budget
add map inet t counters { type inet_service : counter; elements = { 22 : "hits", 25 : "budget" }; }
"""
    document = parse(source, source_name="rules.nft")
    assert not collect_declarations(document).diagnostics
    diagnostics = precompile(document).diagnostics
    lines = source.splitlines()
    assert [(item.code, lines[item.span.line - 1][item.span.column - 1:item.span.end_column - 1])
            for item in diagnostics] == [
        ("element-type-mismatch", "2001:db8::1"),
        ("element-type-mismatch", "65536"),
        ("element-type-mismatch", "192.0.2.3"),
        ("element-type-mismatch", "2001:db8::2"),
        ("element-type-mismatch", "192.0.2.10"),
        ("element-type-mismatch", "1"),
        ("missing-map-value", "333"),
        ("element-type-mismatch", "2001:db8::9"),
        ("element-type-mismatch", '"bad-verdict"'),
        ("element-type-mismatch", '"budget"'),
    ]
    assert all(item.span.source_name == "rules.nft" for item in diagnostics)


def test_pass2_checks_forward_element_commands_and_included_initializers(tmp_path):
    fragment = tmp_path / "elements.nft"
    fragment.write_text("elements = { 123, 192.0.2.0/24, 2001:db8::2 };\n", encoding="utf-8")
    root = tmp_path / "rules.nft"
    source = '''add element inet t peers { 2001:db8::1 }
table inet t {
    set peers { type ipv4_addr; flags interval; include "elements.nft"; }
}
'''
    result = precompile(parse(source, source_name=root, resolve_includes=True, include_paths=[tmp_path]))
    assert [(d.code, d.span.source_name, d.span.line) for d in result.diagnostics] == [
        ("element-type-mismatch", str(root), 1),
        ("element-type-mismatch", str(fragment), 1),
    ]


def test_pass2_folds_bound_collection_constants_before_type_checking():
    source = """define base = 20
define ports = { ($base + 2), ((1 << 8) | 3), 1000-1002 }
define host = 192.0.2.7
table inet t {
    set ports { type inet_service; flags interval; elements = $ports; }
    set peers { type ipv4_addr; flags interval; elements = { $host/24 }; }
    map marks { type inet_service : mark; elements = { ($base + 2) : ((0xff & 15) * 2) }; }
    redefine base = $base + 1
    set later { type inet_service; elements = { ($base * 2) }; }
}
redefine base = 65535
add element inet t ports $ports
add element inet t ports { ($base + 1) }
"""
    document = parse(source, source_name="rules.nft")
    result = precompile(document)
    assert not collect_declarations(document).diagnostics
    assert [(item.occurrence.site.name, item.value_text) for item in result.constants] == [
        ("base", "20"), ("ports", "{ 22, 259, 1000-1002 }"), ("host", "192.0.2.7"),
        ("base", "21"), ("base", "65535"),
    ]
    assert [item.value_text for item in result.evaluated_elements] == [
        "{ 22, 259, 1000-1002 }", "{ 192.0.2.0/24 }", "{ 22 : 30 }", "{ 42 }",
        "{ 22, 259, 1000-1002 }", "{ 65536 }",
    ]
    diagnostic, = result.diagnostics
    assert diagnostic.code == "element-type-mismatch"
    assert "65536" in diagnostic.message and (diagnostic.span.source_name, diagnostic.span.line) == ("rules.nft", 13)


def test_pass2_evaluates_each_include_expansion_in_its_lexical_environment(tmp_path):
    fragment = tmp_path / "ports.nft"
    fragment.write_text("add element inet t ports { $port }\n", encoding="utf-8")
    source = '''table inet t { set ports { type inet_service; }; }
define port = 22
include "ports.nft"
redefine port = 80
include "ports.nft"
undefine port
include "ports.nft"
'''
    result = precompile(parse(source, source_name=tmp_path / "root.nft", resolve_includes=True, include_paths=[tmp_path]))
    assert [item.value_text for item in result.evaluated_elements] == ["{ 22 }", "{ 80 }"]
    diagnostic, = result.diagnostics
    assert diagnostic.code == "unresolved" and diagnostic.occurrence.site.span.source_name == str(fragment)


def test_pass2_reports_invalid_constant_expressions_and_continues_checking():
    result = _compile("""define bad = 1 << -1
table inet t { set ports { type inet_service; elements = { $bad, (65535 + 1) }; }; }
""")
    assert [(item.code, item.span.line) for item in result.diagnostics] == [
        ("constant-evaluation", 1), ("element-type-mismatch", 2),
    ]


def test_command_forms_and_named_references_use_the_same_inventory():
    result = _compile("""add table filter
create chain ip filter inspect
set filter allowed { type ipv4_addr; }
add map filter service { type ipv4_addr : inet_service; }
add flowtable filter fast { }
counter filter hits { }
add tunnel ip filter encap { id 1; }
insert rule filter inspect ip saddr @allowed counter name hits flow add @fast
add rule ip filter inspect ip saddr map @service
add rule ip filter inspect tunnel name encap
get element ip filter service { 192.0.2.1 }
""")
    declarations = {d.occurrence.site.name: d.occurrence.site.kinds[0] for d in result.declarations}
    assert declarations == {
        "filter": "table", "inspect": "chain", "allowed": "set", "service": "map",
        "fast": "flowtable", "hits": "counter", "encap": "tunnel",
    }
    assert all(binding.status == "resolved" for binding in result.bindings)
    assert {binding.reference.site.role for binding in result.bindings} == {
        "command-target", "collection", "object", "flow-offload", "map-reference",
    }


def test_repeated_adds_and_bare_declarations_share_scoped_ids():
    result = _compile("""add table inet filter
table inet filter { chain input { counter name hits; }; }
add chain inet filter input
add counter inet filter hits
add counter inet filter hits
table inet filter { chain input { return; }; }
add table inet filter
list chain inet filter input
""")
    table, chain, counter = result.declarations
    assert [d.occurrence.site.kinds for d in result.declarations] == [
        ("table",), ("chain",), ("counter",),
    ]
    assert [site.site.span.line for site in table.occurrences] == [1, 2, 6, 7]
    assert [site.site.declaration_form for site in table.occurrences] == [
        "explicit", "bare", "bare", "explicit",
    ]
    assert [site.site.span.line for site in chain.occurrences] == [2, 3, 6]
    assert [site.site.declaration_form for site in chain.occurrences] == ["nested", "explicit", "nested"]
    assert [site.site.span.line for site in counter.occurrences] == [4, 5]
    assert [b.declaration for b in result.bindings] == [counter, table, table, table, table, chain]
    assert not result.diagnostics


def test_create_reports_earlier_declarations_in_the_same_scope():
    document = parse("""add table inet t
table inet t { chain c { jump missing; }; }
create table ip t { chain c { return; }; }
create table inet t { chain c { return; }; }
add chain inet t c
create chain inet t c
table inet t { chain c { return; }; }
""", source_name="rules.nft")
    inventory = collect_declarations(document)
    result = precompile(document)
    assert [d.code for d in inventory.diagnostics] == ["duplicate-create", "duplicate-create"]
    assert [(d.occurrence.site.span.line, d.previous_declaration.site.span.line)
            for d in inventory.diagnostics] == [(4, 1), (6, 2)]
    assert inventory.declarations == result.declarations
    assert [d.code for d in result.diagnostics] == ["unresolved", "duplicate-create", "duplicate-create"]


def test_duplicate_create_preserves_the_included_declaration_location(tmp_path):
    included = tmp_path / "declarations.nft"
    included.write_text("create table inet t\n", encoding="utf-8")
    root = tmp_path / "rules.nft"
    document = parse('include "declarations.nft"\ncreate table inet t\n',
                     source_name=root, resolve_includes=True, include_paths=[tmp_path])
    inventory = collect_declarations(document)
    diagnostic, = inventory.diagnostics
    assert diagnostic.code == "duplicate-create"
    assert diagnostic.previous_declaration.site.span.source_name == str(included)
    assert diagnostic.occurrence.site.span.source_name == str(root)
    assert len(inventory.declarations) == 1
    assert len(inventory.declarations[0].occurrences) == 2


def test_binding_keeps_kind_errors_ambiguity_and_runtime_selectors_distinct():
    result = _compile("""table filter {
    chain one { ip saddr @dup; goto missing; ip saddr vmap @addresses; @th,16,16 443; }
    set dup { type ipv4_addr; }
    map dup { type ipv4_addr : verdict; }
    set addresses { type ipv4_addr; }
}
rename chain ip filter one renamed
list chain ip filter renamed
delete table inet handle 0x10
""")
    conflicting_lookup, goto, lookup = result.bindings[:3]
    assert conflicting_lookup.status == "ambiguous"
    assert [d.occurrence.site.kinds for d in conflicting_lookup.candidates] == [("set",), ("map",)]
    assert (goto.status, goto.reference.site.name) == ("unresolved", "missing")
    assert lookup.status == "wrong-kind"
    assert lookup.candidates[0].occurrence.site.kinds == ("set",)
    assert all(binding.reference.site.name != "th" for binding in result.bindings)
    new_name, listing = [b for b in result.bindings if b.reference.site.name == "renamed"]
    handle = result.bindings[-1]
    assert (new_name.reference.site.role, new_name.reference.site.name) == ("rename-to", "renamed")
    assert listing.status == "pending-ruleset"
    assert handle.status == "pending-ruleset"
    assert (handle.reference.site.family, handle.reference.site.handle) == ("inet", 16)


def test_variable_lifetime_and_include_provenance(tmp_path):
    root = tmp_path / "rules.nft"
    fragment = tmp_path / "chain.nft"
    fragment.write_text("define address = 192.0.2.2\nip saddr $address goto next\n")
    source = """define address = 192.0.2.1
table ip t {
    chain c {
        include "chain.nft"
        redefine address = $address
        undefine address
        ip saddr $address
    }
    chain next { ip saddr $address; }
}
"""
    document = parse(source, source_name=root, resolve_includes=True, include_paths=[tmp_path])
    result = precompile(document)
    variables = [binding for binding in result.bindings if binding.reference.site.kinds == ("define",)]
    assert [binding.declaration.symbol_id for binding in variables] == [3, 3, 4, 0, 0]
    assert variables[0].reference.site.span.source_name == str(fragment)
    assert variables[3].reference.site.span.source_name == str(root)
    assert not result.diagnostics
    assert emit(document).count("ip saddr") == 3

    unexpanded = precompile(parse(source, source_name=root))
    assert "include" in [diagnostic.code for diagnostic in unexpanded.diagnostics]


def test_collection_updates_and_computed_jump_have_distinct_roles():
    result = _compile("""define target = next
table t {
    chain c { add @s { 192.0.2.1 }; add @m { 192.0.2.1 : 22 }; jump $target; }
    set s { type ipv4_addr; }
    map m { type ipv4_addr : inet_service; }
    chain next { ct count 2; return; }
}
""")
    assert [(b.reference.site.role, b.reference.site.name, b.status) for b in result.bindings] == [
        ("set-update", "s", "resolved"),
        ("map-reference", "m", "resolved"),
        ("jump", None, "unsupported"),
        ("variable", "target", "resolved"),
    ]
    assert [diagnostic.code for diagnostic in result.diagnostics] == ["computed-target"]
