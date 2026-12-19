from pathlib import Path
import pytest
from lark.exceptions import UnexpectedInput
from nftables_lark import build_control_flow_graph, parse, parse_tree, emit, lower_to_ir
from nftables_lark.ast import RuleContext
from helpers import assert_round_trip

SAMPLE = Path(__file__).with_name("sample.nft").read_text()

def test_sample_parses_to_ast():
    ast = parse(SAMPLE)
    assert len(ast.tables) == 1
    table = ast.tables[0]
    assert (table.family, table.name) == ("inet", "filter")
    chain = table.chains[0]
    assert chain.name == "input"
    assert [o.kind for o in chain.options] == ["type", "policy"]
    assert len(chain.rules) == 3
    assert chain.rules[0].tokens == ["iifname", '"lo"', "accept"]

def test_tree_retains_bison_production_names():
    tree = parse_tree(SAMPLE)
    assert tree.data == "input"
    assert "table_cmd" in tree.pretty()
    assert "table_block" in tree.pretty()
    assert "chain_decl" in tree.pretty()
    assert "rule" in tree.pretty()

def test_emit_reparses():
    generated = emit(parse(SAMPLE))
    reparsed = parse(generated)
    assert reparsed.tables[0].chains[0].rules[1].tokens == [
        "ct", "state", "established", ",", "related", "accept"
    ]


def test_rule_comments_stay_with_rules_in_blocks_and_commands():
    source = '''table inet t {
    chain c {
        comment "chain comment";
        accept comment "rule comment";
    }
}
add rule inet t c drop comment "command rule comment"
'''
    ast = parse(emit(parse(source)))
    chain = ast.tables[0].chains[0]
    assert [option.tokens for option in chain.options] == [["comment", '"chain comment"']]
    assert chain.rules[0].tokens == ["accept", "comment", '"rule comment"']
    assert ast.statements[0].tokens[-3:] == ["drop", "comment", '"command rule comment"']


def test_unquoted_log_prefix_and_rule_comment_round_trip():
    source = "add rule inet t c log prefix ingress counter drop comment ingress\n"
    tokens = ["log", "prefix", "ingress", "counter", "drop", "comment", "ingress"]
    ast = parse(source)
    assert ast.statements[0].tokens[-len(tokens):] == tokens
    assert emit(ast) == source


@pytest.mark.parametrize("address", ["192.0.2.1", "2001:db8::1", "00:11:22:33:44:55"])
def test_unquoted_address_comments_round_trip(address):
    source = f"""table inet t {{
        comment {address};
        chain c {{
            comment {address};
            accept comment {address};
        }}
        set s {{ type inet_service; elements = {{ 80 comment {address} }}; }}
        counter hits {{ comment {address}; }}
    }}
    get element inet t s {{ 80 comment {address} }}
    """
    document, output = assert_round_trip(source)
    table, = document.tables
    chain, = table.chains
    collection, = table.sets
    counter, = table.objects
    expected = ["comment", address]
    assert table.options[0].tokens == expected
    assert chain.options[0].tokens == expected
    assert chain.rules[0].tokens == ["accept", *expected]
    assert collection.options[-1][-3:] == [*expected, "}"]
    assert counter.options == [expected]
    assert document.statements[0].tokens[-3:] == [*expected, "}"]
    assert output.count(f"comment {address}") == 6


def test_compact_durations_round_trip_as_single_tokens():
    source = """table inet t {
        set s {
            type inet_service;
            timeout 1h30m;
            gc-interval 2m30s;
            elements = { 80 timeout 10ms expires 1m5s };
        }
        map m { type inet_service : mark; timeout 1d2h; }
        ct timeout obj { protocol tcp; policy = { established: 1h30m }; }
        ct expectation expect { protocol tcp; dport 21; timeout 30s; size 1; }
    }
    """
    document, output = assert_round_trip(source)
    table, = document.tables
    collection, mapping = table.sets
    ct_timeout, ct_expect = table.objects
    assert collection.options[1:] == [
        ["timeout", "1h30m"], ["gc-interval", "2m30s"],
        ["elements", "=", "{", "80", "timeout", "10ms", "expires", "1m5s", "}"],
    ]
    assert mapping.options[-1] == ["timeout", "1d2h"]
    assert ct_timeout.options[-1] == ["policy", "=", "{", "established", ":", "1h30m", "}"]
    assert ["timeout", "30s"] in ct_expect.options
    for text in ("timeout 1h30m;", "gc-interval 2m30s;", "timeout 10ms expires 1m5s",
                 "timeout 1d2h;", "established:1h30m", "timeout 30s;"):
        assert text in output


@pytest.mark.parametrize("verb", ["", "add "])
def test_unbraced_named_counter_initializer_round_trips(verb):
    command = f"{verb}counter inet t c packets 1 bytes 2"
    document = parse(f"table inet t\n{command}", source_name="counter.nft")
    statement, = document.statements
    assert statement.tokens == command.split()
    output = emit(document)
    assert output.splitlines()[-1] == command
    assert parse(output).statements[0].tokens == command.split()

    program = lower_to_ir(document)
    assert not program.diagnostics
    counter, = (symbol for symbol in program.symbols if symbol.kind == "counter")
    assert (counter.table, counter.name) == (("inet", "t"), "c")
    declaration, = counter.declarations
    initializer, = declaration.options
    assert initializer.tokens == ("packets", "1", "bytes", "2")
    assert (initializer.span.source_name, initializer.span.line) == ("counter.nft", 2)


@pytest.mark.parametrize("braced", [False, True], ids=["unbraced", "braced"])
@pytest.mark.parametrize("mode", ["over ", "until ", ""], ids=["over", "until", "default"])
def test_add_quota_preserves_used_bytes(braced, mode):
    value = f"{mode}100 bytes used 10 bytes"
    configuration = f"{{ {value}; }}" if braced else value
    command = f"add quota inet t budget {configuration}"
    document = parse(f"table inet t\n{command}", source_name="quota.nft")
    statement, = document.statements
    assert statement.tokens == parse(command).statements[0].tokens
    assert statement.tokens[:5] == ["add", "quota", "inet", "t", "budget"]
    assert statement.tokens[5:] == (["{", *value.split(), ";", "}"] if braced else value.split())

    emitted = emit(document)
    assert value in emitted
    reparsed = parse(emitted)
    assert reparsed.statements[0].tokens == statement.tokens
    assert emit(reparsed) == emitted
    quota, = (symbol for symbol in lower_to_ir(document).symbols if symbol.kind == "quota")
    option, = quota.declarations[0].options
    assert option.tokens == tuple(value.split())
    assert (option.span.source_name, option.span.line) == ("quota.nft", 2)


@pytest.mark.parametrize("mode", ["over ", "until ", ""], ids=["over", "until", "default"])
def test_table_quota_preserves_used_bytes(mode):
    value = f"{mode}100 bytes used 10 bytes"
    source = f"table inet t {{ quota budget {{ {value}; comment audit; }} }}"
    document = parse(source, source_name="quota.nft")
    quota, = document.tables[0].objects
    assert (quota.kind, quota.name, quota.options) == (
        "quota", "budget", [value.split(), ["comment", "audit"]],
    )
    emitted = emit(document)
    assert f"{value};" in emitted
    reparsed, = parse(emitted).tables[0].objects
    assert (reparsed.kind, reparsed.name, reparsed.options) == (quota.kind, quota.name, quota.options)


@pytest.mark.parametrize(("kind", "datatype", "policy"), [
    ("set", "ipv4_addr", "memory"),
    ("map", "ipv4_addr : mark", "performance"),
])
def test_collection_policy_and_stateful_options_round_trip(kind, datatype, policy):
    stateful = (
        "counter packets 1 bytes 2 limit rate until 10 kbytes / second burst 1 kbytes "
        "quota until 100 bytes used 10 bytes ct count over 3 last used never"
    )
    source = f"""table inet t {{
        {kind} members {{
            type {datatype}; flags dynamic; policy {policy};
            {stateful}; comment audit;
        }}
    }}"""
    document, output = assert_round_trip(source)
    declaration, = document.tables[0].sets
    assert (declaration.kind, declaration.name) == (kind, "members")
    assert declaration.options == [
        ["type", *datatype.split()], ["flags", "dynamic"], ["policy", policy],
        stateful.split(), ["comment", "audit"],
    ]
    assert f"policy {policy};" in output
    assert "last used never;" in output


@pytest.mark.parametrize(("kind", "signature", "mapping"), [
    ("set", "ipv4_addr", ""),
    ("map", "ipv4_addr : mark", " : 1"),
])
def test_collection_element_options_round_trip(kind, signature, mapping):
    source = f"""table inet t {{
        {kind} members {{
            type {signature}; flags timeout;
            elements = {{ 192.0.2.1 timeout never comment audit counter packets 1 bytes 2{mapping} }};
        }}
    }}"""
    document, output = assert_round_trip(source)
    assert "timeout never comment audit counter packets 1 bytes 2" in output
    collection, = (symbol for symbol in lower_to_ir(document).symbols if symbol.kind == kind)
    initializer, = collection.declarations[0].elements
    member, = initializer.elements
    assert [option.tokens for option in member.options] == [
        ("timeout", "never"), ("comment", "audit"), ("counter", "packets", "1", "bytes", "2"),
    ]
    assert (member.value.value if member.value else None) == (1 if mapping else None)


@pytest.mark.parametrize(("devices", "tokens"), [
    ("$dev", ["$", "dev"]),
    ("{ veth*, $dev, }", ["{", "veth*", ",", "$", "dev", ",", "}"]),
])
def test_flowtable_counter_and_variable_options_round_trip(devices, tokens):
    source = f"""define p = 0
define dev = "eth0"
table inet t {{
    flowtable f {{ hook ingress priority $p; devices = {devices}; counter; }}
    chain c {{ icmp type {{ destination-unreachable, router-advertisement }} accept; }}
}}
"""
    document, output = assert_round_trip(source)
    flowtable, = document.tables[0].flowtables
    assert flowtable.options == [
        ["hook", "ingress", "priority", "$", "p"], ["devices", "=", *tokens], ["counter"],
    ]
    assert "hook ingress priority $p;" in output
    assert "counter;" in output


@pytest.mark.parametrize("anonymous", [False, True], ids=["regular-chain", "anonymous-chain"])
def test_rule_effect_arguments_round_trip(anonymous):
    effects = [
        ("counter", "packets 1"),
        ("counter", "bytes 8"),
        ("counter", "bytes 8 packets 1"),
        ("last", "used never"),
        ("last", "used 1m30s"),
        ("log", "flags tcp sequence , options"),
        ("log", "flags ip options"),
        ("quota", "over 100 bytes used 10 bytes"),
        ("quota", "until 100 bytes used 10 bytes"),
        ("quota", "100 bytes used 10 bytes"),
    ]
    verdict = "return" if anonymous else "accept"
    body = "\n".join(f"{opcode} {arguments} {verdict};" for opcode, arguments in effects)
    rules = f"jump {{\n{body}\n}};" if anonymous else body
    document, output = assert_round_trip(f"table inet t {{ chain c {{\n{rules}\n}} }}")

    chain, = document.tables[0].chains
    expected = [[opcode, *arguments.split(), verdict] for opcode, arguments in effects]
    if anonymous:
        jump, = chain.rules
        jump_tokens = ["jump", "{"]
        for rule_tokens in expected:
            jump_tokens.extend([*rule_tokens, ";"])
        assert [token for token in jump.tokens if token != "\n"] == [*jump_tokens, "}"]
    else:
        assert [rule.tokens for rule in chain.rules] == expected

    program = lower_to_ir(document)
    assert not program.diagnostics
    contexts = [rule for rule in program.rules if rule.chain == (None if anonymous else "c")]
    assert [
        [(statement.kind, statement.tokens) for statement in rule.statements] for rule in contexts
    ] == [[("effect", tuple(tokens[:-1])), ("verdict", (verdict,))] for tokens in expected]
    assert f"log flags tcp sequence, options {verdict}" in output
    assert f"log flags ip options {verdict}" in output


@pytest.mark.parametrize("anonymous", [False, True], ids=["regular-chain", "anonymous-chain"])
def test_reject_with_tcp_reset_round_trips(anonymous):
    tokens = ["reject", "with", "tcp", "reset"]
    rule = " ".join(["tcp", "dport", "22", *tokens])
    body = f"jump {{ {rule}; }};" if anonymous else f"{rule};"
    document, emitted = assert_round_trip(f"table inet t {{ chain c {{ {body} }} }}")
    parsed_rule, = document.tables[0].chains[0].rules
    expected = rule.split()
    if anonymous:
        expected = ["jump", "{", *expected, ";", "}"]
    assert parsed_rule.tokens == expected
    assert "reject with tcp reset" in emitted

    program = lower_to_ir(document)
    assert not program.diagnostics
    rule, = (rule for rule in program.rules if rule.chain == (None if anonymous else "c"))
    match, reject = rule.statements
    assert match.kind == "match"
    assert (reject.kind, reject.opcode, reject.tokens) == ("effect", "reject", tuple(tokens))
    verdict, = reject.verdicts
    assert verdict.kind == "drop"


@pytest.mark.parametrize("anonymous", [False, True], ids=["regular-chain", "anonymous-chain"])
def test_connlimit_last_and_computed_named_objects_round_trip(anonymous):
    statements = [
        ("ct count", "ct count over 3"),
        ("ct count", "ct count 3"),
        ("last", "last"),
        ("counter", "counter name ip saddr map @ counters"),
        ("quota", "quota name ip saddr map @ quotas"),
    ]
    verdict = "return" if anonymous else "accept"
    body = "\n".join(f"{syntax} {verdict};" for _, syntax in statements)
    if anonymous:
        body = f"jump {{\n{body}\n}};"
    source = f"""table inet t {{
        counter hits {{}}
        quota budget {{ over 100 bytes; }}
        map counters {{ type ipv4_addr : counter; elements = {{ 192.0.2.1 : hits }}; }}
        map quotas {{ type ipv4_addr : quota; elements = {{ 192.0.2.1 : budget }}; }}
        chain c {{\n{body}\n}}
    }}"""
    document, emitted = assert_round_trip(source)
    expected = [[*syntax.split(), verdict] for _, syntax in statements]
    chain, = document.tables[0].chains
    if anonymous:
        jump, = chain.rules
        tokens = ["jump", "{"]
        for rule in expected:
            tokens.extend([*rule, ";"])
        assert [token for token in jump.tokens if token != "\n"] == [*tokens, "}"]
    else:
        assert [rule.tokens for rule in chain.rules] == expected
    assert f"last {verdict}" in emitted
    assert f"counter name ip saddr map @counters {verdict}" in emitted

    program = lower_to_ir(document)
    assert not program.diagnostics
    rules = [rule for rule in program.rules if rule.chain == (None if anonymous else "c")]
    assert len(rules) == len(statements)
    for rule, (opcode, syntax) in zip(rules, statements):
        effect, terminal = rule.statements
        assert (effect.kind, effect.opcode, effect.tokens) == ("effect", opcode, tuple(syntax.split()))
        assert (terminal.kind, terminal.opcode) == ("verdict", verdict)
    for rule, name in zip(rules[-2:], ("counters", "quotas")):
        lookup, = rule.statements[0].arguments
        assert lookup.kind == "map-lookup"
        key, target = lookup.operands
        assert (key.kind, key.text) == ("selector", "ip saddr")
        assert (target.reference.role, target.reference.name, target.reference.status) == (
            "map-reference", name, "resolved",
        )


def test_last_remains_available_as_a_match_value():
    document, _ = assert_round_trip("table inet t { chain c { iifname last accept; } }")
    rule, = lower_to_ir(document).rules
    match, verdict = rule.statements
    assert (match.kind, match.tokens) == ("match", ("iifname", "last"))
    assert verdict.opcode == "accept"


@pytest.mark.parametrize("standalone", [False, True], ids=["table-block", "add-chain"])
def test_chain_variables_and_wildcard_device_round_trip(standalone):
    options = "type filter hook ingress device veth* priority $p; policy $verdict;"
    declaration = (
        f"table inet t\nadd chain inet t c {{ {options} }}"
        if standalone else f"table inet t {{ chain c {{ {options} }} }}"
    )
    document, output = assert_round_trip(f'define p = -10\ndefine verdict = "drop"\n{declaration}\n')
    hook_tokens = ["type", "filter", "hook", "ingress", "device", "veth*", "priority", "$", "p"]
    policy_tokens = ["policy", "$", "verdict"]
    if standalone:
        assert document.statements[-1].tokens == [
            "add", "chain", "inet", "t", "c", "{", *hook_tokens, ";", *policy_tokens, ";", "}",
        ]
    else:
        chain, = document.tables[0].chains
        assert [option.tokens for option in chain.options] == [hook_tokens, policy_tokens]
    assert "device veth* priority $p;" in output
    assert "policy $verdict;" in output

    program = lower_to_ir(document)
    assert not program.diagnostics
    chain, = (symbol for symbol in program.symbols if symbol.kind == "chain")
    declaration, = chain.declarations
    hook, = declaration.hooks
    assert (hook.priority, hook.has_device, declaration.policy) == (-10, True, "drop")
    graph = build_control_flow_graph(program, ("inet", "t"), "ingress")
    assert not graph.diagnostics
    assert any(node.kind == "outcome" and node.verdict == "drop" for node in graph.nodes)


def test_unresolved_chain_policy_does_not_supply_default_accept():
    document = parse(
        "table inet t { chain c { type filter hook input priority 0; policy $p; } }",
        source_name="chain-policy.nft",
    )
    graph = build_control_flow_graph(lower_to_ir(document), ("inet", "t"), "input")
    diagnostic, = graph.diagnostics
    assert diagnostic.code == "cfg-pending-policy"
    assert diagnostic.span.source_name == "chain-policy.nft"
    assert not any(node.kind == "outcome" for node in graph.nodes)


@pytest.mark.parametrize(("kind", "family", "options"), [
    ("helper", "ip", ['type "ftp" protocol tcp']),
    ("timeout", "ip6", ["protocol tcp", "policy = { established: 60 }"]),
    ("expectation", "ip", ["protocol tcp", "dport 21", "timeout 1m", "size 1"]),
])
def test_ct_object_l3proto_round_trips(kind, family, options):
    config = [*options, f"l3proto {family}"]
    body = "; ".join(config) + ";"
    document, output = assert_round_trip(f"table inet t {{ ct {kind} obj {{ {body} }} }}")
    declaration, = document.tables[0].objects
    assert (declaration.kind, declaration.name) == (f"ct {kind}", "obj")
    assert declaration.options[-1] == ["l3proto", family]
    assert declaration.items[-1].tokens == ["l3proto", family]
    assert f"l3proto {family};" in output

    command, emitted = assert_round_trip(f"ct {kind} inet t obj {{ {body} }}")
    assert command.statements[0].tokens[-4:] == ["l3proto", family, ";", "}"]
    assert f"l3proto {family};" in emitted


@pytest.mark.parametrize("verb", ["add", "create"])
@pytest.mark.parametrize(("kind", "family", "config"), [
    ("helper", "ip", 'type "ftp" protocol tcp; l3proto ip;'),
    ("timeout", "ip6", "protocol tcp; l3proto ip6; policy = { established: 60 };"),
    ("expectation", "ip", "protocol tcp; l3proto ip; dport 21; timeout 1m; size 1;"),
])
def test_explicit_ct_object_commands_round_trip(verb, kind, family, config):
    source = f"table {family} t\n{verb} ct {kind} {family} t obj {{ {config} }}"
    document, emitted = assert_round_trip(source)
    statement, = document.statements
    assert statement.kind == "command"
    assert statement.tokens[:8] == [verb, "ct", kind, family, "t", "obj", "{", config.split()[0]]
    assert f"{verb} ct {kind} {family} t obj" in emitted

    program = lower_to_ir(document)
    assert not program.diagnostics
    symbol, = (symbol for symbol in program.symbols if symbol.kind == f"ct {kind}")
    assert (symbol.table, symbol.name) == ((family, "t"), "obj")
    declaration, = symbol.declarations
    assert declaration.command == verb
    assert any(option.tokens == ("l3proto", family) for option in declaration.options)
    assert [option.name for option in declaration.options] == [
        option.split()[0] for option in config.rstrip(";").split(";")
    ]


@pytest.mark.parametrize("verb", ["add", "create"])
def test_explicit_ct_count_block_round_trips(verb):
    document, emitted = assert_round_trip(f"table inet t\n{verb} ct count inet t cap {{ over 3; }}")
    assert document.statements[0].tokens == [verb, "ct", "count", "inet", "t", "cap", "{", "over", "3", ";", "}"]
    assert f"{verb} ct count inet t cap" in emitted
    program = lower_to_ir(document)
    assert not program.diagnostics
    symbol, = (symbol for symbol in program.symbols if symbol.kind == "ct count")
    declaration, = symbol.declarations
    assert declaration.command == verb
    assert declaration.options[0].tokens == ("over", "3")


@pytest.mark.parametrize(("kind", "config"), [
    ("ct helper", 'type "ftp" protocol tcp; l3proto ip;'),
    ("ct timeout", "protocol tcp; policy = { established: 60 };"),
    ("ct expectation", "protocol tcp; dport 21; timeout 1m; size 1;"),
    ("ct count", "over 3;"),
    ("secmark", '"system_u:object_r:packet_t:s0";'),
    ("synproxy", "mss 1460 wscale 7;"),
])
@pytest.mark.parametrize("comment", ["audit", "audit.v1*", '"audit entry"'])
def test_named_object_comments_round_trip(kind, config, comment):
    source = f"table inet t {{ {kind} obj {{ {config} comment {comment}; }} }}"
    document, emitted = assert_round_trip(source)
    declaration, = document.tables[0].objects
    assert (declaration.kind, declaration.name) == (kind, "obj")
    assert declaration.options[-1] == ["comment", comment]
    assert declaration.items[-1].tokens == ["comment", comment]
    assert f"comment {comment};" in emitted


@pytest.mark.parametrize(("kind", "config"), [
    ("secmark", '"system_u:object_r:packet_t:s0"'),
    ("synproxy", "mss 1460 wscale 7 timestamp sack-perm"),
])
@pytest.mark.parametrize(("verb", "braced"), [
    ("add", False), ("add", True), ("create", False),
])
def test_explicit_secmark_and_synproxy_commands_round_trip(kind, config, verb, braced):
    prefix = f"{verb} {kind} inet t obj"
    value = f'{{ {config}; comment "audit"; }}' if braced else config
    document, emitted = assert_round_trip(f"table inet t\n{prefix} {value}")
    command, = document.statements
    expected = config.split()
    assert command.kind == "command"
    assert command.tokens == prefix.split() + (
        ["{", *expected, ";", "comment", '"audit"', ";", "}"] if braced else expected
    )
    _, declaration = command.identifiers
    assert (declaration.role, declaration.kinds, declaration.table) == ("declare", (kind,), ("inet", "t"))
    assert (declaration.name, declaration.command) == ("obj", verb)
    assert declaration.options[0].tokens == tuple(expected)
    canonical_value = f'{{{config}; comment "audit";}}' if braced else config
    assert emitted.splitlines()[-1] == f"{prefix} {canonical_value}"


@pytest.mark.parametrize(("family_prefix", "family", "handle"), [
    ("", "ip", "777"),
    ("inet ", "inet", "0x309"),
])
def test_replace_rule_preserves_handle_and_body(family_prefix, family, handle):
    source = f'replace rule {family_prefix}t c handle {handle} tcp dport 443 accept comment "audit"'
    document, emitted = assert_round_trip(source)
    command, = document.statements
    table, chain, selector, rule = command.identifiers
    assert command.kind == "command"
    assert command.tokens == source.split()
    assert (table.name, chain.name) == ("t", "c")
    assert (selector.role, selector.kinds, selector.handle) == ("handle", ("rule",), 777)
    assert (selector.command, selector.table, selector.span.column) == (
        "replace", (family, "t"), source.index(handle) + 1,
    )
    assert isinstance(rule, RuleContext)
    assert (rule.command, rule.table, rule.chain) == ("replace", (family, "t"), "c")
    assert [statement.tokens for statement in rule.source_statements] == [
        ("tcp", "dport", "443"), ("accept",), ("comment", '"audit"'),
    ]
    assert emitted == source + "\n"


@pytest.mark.parametrize("source", [
    "replace rule inet t c handle 777",
    "replace rule inet t c accept",
])
def test_replace_rule_requires_handle_and_body(source):
    with pytest.raises(UnexpectedInput):
        parse(source + "\n")


@pytest.mark.parametrize("nested", [False, True], ids=["top-level", "table-block"])
def test_define_and_redefine_comma_lists_round_trip(nested):
    definitions = """define base = 20;
define ports = 22, 443;
redefine ports = ($base + 2), 8443;
"""
    source = f"table inet t {{\n{definitions}}}\n" if nested else definitions
    document, output = assert_round_trip(source)
    items = document.tables[0].items if nested else document.statements
    expected = [
        ["define", "base", "=", "20"],
        ["define", "ports", "=", "22", ",", "443"],
        ["redefine", "ports", "=", "(", "$", "base", "+", "2", ")", ",", "8443"],
    ]
    assert [item.tokens for item in items] == expected
    assert "define ports = 22, 443" in output
    assert "redefine ports = ($base+2), 8443" in output
    reparsed = parse(output)
    emitted_items = reparsed.tables[0].items if nested else reparsed.statements
    assert [item.tokens for item in emitted_items] == expected

    program = lower_to_ir(document)
    assert not program.diagnostics
    ports = [symbol.declarations[0].initializer for symbol in program.symbols if symbol.name == "ports"]
    assert [(expr.kind, expr.text) for expr in ports] == [
        ("list", "22, 443"), ("list", "($base + 2), 8443"),
    ]
    assert [item.value for item in ports[-1].folded.operands] == [22, 8443]


@pytest.mark.parametrize("rate", [
    "rate 10 / second burst 5 packets",
    "rate over 100 bytes / second burst 50 bytes",
    "rate until 10 kbytes / second burst 1 kbytes",
    "rate 10 mbytes / second burst 1 mbytes",
])
def test_limit_burst_round_trips_in_block_and_inline_rule(rate):
    source = f"table inet t {{ limit cap {{ {rate}; }} chain c {{ limit {rate} accept; }} }}"
    document, output = assert_round_trip(source)
    table, = document.tables
    limit, = table.objects
    assert (limit.kind, limit.name, limit.options) == ("limit", "cap", [rate.split()])
    rule, = table.chains[0].rules
    assert rule.tokens == ["limit", *rate.split(), "accept"]

    program = lower_to_ir(document)
    assert not program.diagnostics
    statement, verdict = program.rules[0].statements
    assert (statement.kind, statement.opcode, statement.tokens) == ("effect", "limit", ("limit", *rate.split()))
    assert verdict.opcode == "accept"
    assert f"{rate.replace(' / ', '/')};" in output


@pytest.mark.parametrize("verb", ["add", "create", ""], ids=["add", "create", "implicit-add"])
@pytest.mark.parametrize("rate", ["rate 10 / second", "rate over 10 kbytes / second burst 1 kbytes"])
def test_unbraced_named_limit_round_trips(verb, rate):
    command = " ".join(filter(None, (verb, "limit inet t cap", rate)))
    document, output = assert_round_trip(f"table inet t\n{command}")
    statement, = document.statements
    assert statement.tokens == command.split()
    assert output.splitlines()[-1] == command.replace(" / ", "/")

    program = lower_to_ir(document)
    assert not program.diagnostics
    symbol, = (symbol for symbol in program.symbols if symbol.kind == "limit")
    assert (symbol.table, symbol.name) == (("inet", "t"), "cap")
    declaration, = symbol.declarations
    assert declaration.command == (verb or "add")
    option, = declaration.options
    assert option.tokens == tuple(rate.split())


@pytest.mark.parametrize(("selector", "datatype"), [
    ("frag id", "integer"),
    ("rt ip6 nexthop", "ipv6_addr"),
    ("rt ip6 mtu", "integer"),
    ("rt ip classid", "realm"),
    ("socket cgroupv2 level 1", "cgroupv2"),
    ("tunnel id", "integer"),
    ("tunnel path", "boolean"),
    ("tcp option maxseg", "boolean"),
    ("tcp option maxseg size", "integer"),
    ("tcp option maxseg length", "integer"),
    ("tcp option window count", "integer"),
    ("tcp option sack3 right", "integer"),
    ("tcp option timestamp tsval", "integer"),
    ("tcp option timestamp tsecr", "integer"),
    ("tcp option mptcp subtype", "integer"),
    ("tcp option sack-permitted", "boolean"),
    ("tcp option @ 2 , 16 , 16", "integer"),
])
def test_typeof_selectors_round_trip_in_sets_and_maps(selector, datatype):
    source = f"""table inet t {{
        set s {{ typeof {selector}; }}
        map m {{ typeof ip saddr . {selector} : {selector}; }}
    }}"""
    document, output = assert_round_trip(source)
    set_decl, map_decl = document.tables[0].sets
    assert set_decl.options == [["typeof", *selector.split()]]
    assert map_decl.options == [["typeof", "ip", "saddr", ".", *selector.split(), ":", *selector.split()]]
    emitted_selector = selector.replace("@ ", "@").replace(" ,", ",")
    assert f"typeof {emitted_selector};" in output
    assert f"typeof ip saddr . {emitted_selector}:{emitted_selector};" in output

    program = lower_to_ir(document)
    assert not program.diagnostics
    types = {symbol.kind: symbol.declarations[0].datatypes[0]
             for symbol in program.symbols if symbol.kind in {"set", "map"}}
    assert types["set"].keys == (datatype,)
    assert types["map"].keys == ("ipv4_addr", datatype)
    assert types["map"].values == (datatype,)


@pytest.mark.parametrize("option", ["timestamp size", "maxseg tsval", "sack3 count"])
def test_typeof_rejects_tcp_fields_from_a_different_option(option):
    with pytest.raises(UnexpectedInput):
        parse(f"table inet t {{ set s {{ typeof tcp option {option}; }} }}")


def test_unknown_match_is_accepted_but_not_validated():
    # Phase 3 deliberately separates syntax acceptance from semantic
    # validation.  An unknown match is preserved as a generic relational
    # expression rather than rejected by the grammar.
    ast = parse("table inet filter { chain input { totally_unknown syntax } }")
    assert ast.tables[0].chains[0].rules[0].tokens == [
        "totally_unknown", "syntax"
    ]
    parse(emit(ast))


def test_structurally_invalid_input_is_rejected():
    with pytest.raises(UnexpectedInput):
        parse("table inet filter { chain input {")
    with pytest.raises(UnexpectedInput):
        parse("table inet filter { chain input { %%% } }")

def test_set_and_map_blocks_round_trip():
    source = '''table inet filter {
 set trusted { type ipv4_addr; flags interval; }
 map ports { type inet_service : verdict; }
}
'''
    ast = parse(source)
    assert [(x.kind, x.name) for x in ast.tables[0].sets] == [
        ("set", "trusted"), ("map", "ports")
    ]
    generated = emit(ast)
    assert "type inet_service : verdict;" in generated
    parse(generated)
