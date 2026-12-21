"""Batch 90-01 command ordering, directives and include boundaries."""
import pytest
from lark import UnexpectedInput

from nftables_lark import IncludeError, ModularSyntaxError, SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table


@pytest.mark.parametrize("text", [
    "table ip t", "add table ip t", "replace rule ip t c handle 1 accept",
    "create table ip t", "insert rule ip t c drop", "delete table ip t",
    "get element ip t s { 1 }", "list ruleset", "reset counters", "flush ruleset",
    "rename chain ip t c other", "import json", "export json", "monitor trace",
    "describe ip saddr", "destroy table ip t",
])
def test_command_dispatch_and_eof(text):
    command, = parse_modular(text, "cmd.nft").commands
    assert command.verb == ("add" if text.startswith("table") else text.split()[0])
    assert command.body.data == command.verb + "_cmd"
    assert command.tokens == tuple(text.split())
    assert command.span.source_name == "cmd.nft"
    assert command.span.end_column == len(text) + 1


def test_lines_skip_directives_and_separators():
    result = parse_modular("\n;define x = 4; table t;\nrule t c queue num $x\nlist ruleset")
    assert [cmd.verb for cmd in result.commands] == ["add", "add", "list"]
    assert result.commands[0].span.end_column == 24
    assert result.commands[1].span.end_line == 4
    assert parse_modular("").commands == ()


def test_visible_definition_cannot_be_defined_again():
    with pytest.raises(SemanticError, match="redefinition"):
        parse_modular("define x = 1; table t { define x = 2; }")


def test_include_is_opt_in(tmp_path):
    text = 'include "missing.nft"; list ruleset'
    assert parse_modular(text).commands[0].verb == "list"
    with pytest.raises(IncludeError, match="missing.nft"):
        parse_modular(text, resolve_includes=True, include_paths=[tmp_path])


def test_include_order_binding_and_source(tmp_path):
    (tmp_path / "b.nft").write_text("rule t c queue num $q")
    (tmp_path / "a.nft").write_text("define q = 4; add table t")
    result = parse_modular('flush ruleset; include "*.nft"; rule t c queue num $q',
                           "root.nft", resolve_includes=True, include_paths=[tmp_path])
    assert [c.verb for c in result.commands] == ["flush", "add", "add", "add"]
    assert [c.span.source_name for c in result.commands] == [
        "root.nft", str(tmp_path / "a.nft"), str(tmp_path / "b.nft"), "root.nft"]
    first, second = result.variables
    assert first.definition is second.definition
    assert first.definition.span.source_name == str(tmp_path / "a.nft")


def test_nested_block_files_share_the_enclosing_scope(tmp_path):
    (tmp_path / "chains").write_text('chain c { include "rules"; tcp dport $portvar; };')
    (tmp_path / "rules").write_text("define portvar = 80; tcp sport $portvar accept")
    text = 'table ip t { include "chains"; }'
    result = parse_modular(text, resolve_includes=True, include_paths=[tmp_path])
    assert [rule.chain for rule in result.rules] == ["c", "c"]
    assert [rule.span.source_name for rule in result.rules] == [
        str(tmp_path / "rules"), str(tmp_path / "chains")]
    assert result.variables[0].definition is result.variables[1].definition
    with pytest.raises(SemanticError, match="unknown identifier"):
        parse_modular(text + ";rule t c tcp dport $portvar", resolve_includes=True,
                      include_paths=[tmp_path])


@pytest.mark.parametrize("content,depth,message", [
    ('include "child";', 3, "cycle"), ("list ruleset", 0, "nesting limit"),
    ("table ip t {", 2, "invalid syntax"),
])
def test_include_failure(tmp_path, content, depth, message):
    (tmp_path / "child").write_text(content)
    with pytest.raises(IncludeError, match=message):
        parse_modular('include "child";', resolve_includes=True, include_paths=[tmp_path],
                      max_include_depth=depth)


@pytest.mark.parametrize("limit,count", [(2, 2), (5, 3)])
def test_syntax_errors_recover_at_statement_boundaries(limit, count):
    text = 'add table ; list ruleset;\n! "ignore;this";\nflush ;'
    with pytest.raises(ModularSyntaxError) as caught:
        parse_modular(text, max_errors=limit)
    assert [err.line for err in caught.value.errors] == list(range(1, count + 1))
    with pytest.raises(UnexpectedInput):
        parse_modular(text)
    with pytest.raises(ValueError, match="positive"):
        parse_modular(text, max_errors=0)


def test_include_error_uses_child_identifier_location(tmp_path):
    child = tmp_path / "defs"
    child.write_text("define x = 1;\ndefine x = 2;")
    with pytest.raises(SemanticError) as caught:
        parse_modular('include "defs";', resolve_includes=True, include_paths=[tmp_path])
    assert (caught.value.span.source_name, caught.value.span.line) == (str(child), 2)


def test_table_member_keeps_included_token_locations(tmp_path):
    child = tmp_path / "objects"
    child.write_text('secmark item { "label"; };')
    result = parse_modular('table t { include "objects"; }', "root.nft",
                           resolve_includes=True, include_paths=[tmp_path])
    decl, = result.declarations
    assert decl.value.span.source_name == str(child)
    assert result.commands[0].span.source_name == "root.nft"
    assert "include" not in result.commands[0].tokens


def test_command_tokens_do_not_recurse_over_long_block_spines():
    result = parse_modular("chain t c {" + "accept;" * 1100 + "}")
    assert len(result.rules) == result.commands[0].tokens.count("accept") == 1100


def test_included_anonymous_chain_round_trip(tmp_path):
    (tmp_path / "rules").write_text('jump { drop comment "nested"; }; accept')
    result = parse_modular('chain ip t c { include "rules"; }', resolve_includes=True,
                           include_paths=[tmp_path])
    table = Table("ip", "t", chains=[Chain("c", rules=list(result.rules))])
    reparsed = parse_modular(emit(Document(tables=[table])))
    assert [r.tokens for r in reparsed.rules] == [r.tokens for r in result.rules]
    assert reparsed.rules[0].statements[0].rules[0].comment == "nested"


def test_nested_error_recovery_returns_no_partial_commands():
    with pytest.raises(ModularSyntaxError) as caught:
        parse_modular("table t { define x = ;\nchain c { accept; }; };\nadd table ;", max_errors=4)
    assert [err.line for err in caught.value.errors] == [1, 3]
