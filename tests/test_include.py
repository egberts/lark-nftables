"""Nested include resolution, source locations, and native emission."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
from lark.exceptions import UnexpectedInput

from nftables_lark import IncludeError, emit, parse

REPO_ROOT = Path(__file__).resolve().parents[1]
MAIN = REPO_ROOT / "main.py"


def write_source(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def parse_file(path, **options):
    options.setdefault("include_paths", (path.parent,))
    return parse(
        path.read_text(encoding="utf-8"), source_name=str(path),
        resolve_includes=True, **options,
    )


def run_cli(*arguments, stdin=None, cwd=None):
    return subprocess.run(
        [sys.executable, str(MAIN), *map(str, arguments)],
        input=stdin, cwd=cwd, capture_output=True, text=True, timeout=120,
    )


def test_nested_relative_includes_use_working_directory_and_keep_source_locations(tmp_path, monkeypatch):
    root = write_source(tmp_path / "source/root.nft", 'table inet first {}\ninclude "parts/middle.nft"\ntable inet last_table {}\n')
    middle = write_source(tmp_path / "parts/middle.nft", '# ignored } )\ninclude "leaf.nft"\ntable inet middle {}\n')
    leaf = write_source(tmp_path / "leaf.nft", 'table inet leaf { comment "([{}])"; }')
    write_source(tmp_path / "parts/leaf.nft", "table inet decoy {}")
    monkeypatch.chdir(tmp_path)

    document = parse_file(root, include_paths=())
    assert [table.name for table in document.tables] == ["first", "leaf", "middle", "last_table"]
    assert [(table.span.source_name, table.span.line) for table in document.tables] == [
        (str(root), 1), (str(leaf), 1), (str(middle), 3), (str(root), 3),
    ]
    output = emit(document)
    assert "include " not in output
    assert 'comment "([{}])";' in output
    assert [table.name for table in parse(output).tables] == ["first", "leaf", "middle", "last_table"]


def test_included_fragments_follow_their_enclosing_block_grammar(tmp_path):
    root = write_source(tmp_path / "root.nft", 'table inet t { include "blocks/table.nft"; }')
    write_source(
        tmp_path / "blocks/table.nft",
        'chain c { include "blocks/rules.nft"; drop; };\n'
        'set addresses { include "./blocks/set.nft"; };\n'
        'counter hits { include "./blocks/counter.nft"; };',
    )
    rules = write_source(tmp_path / "blocks/rules.nft", 'include "./rules-extra.nft"\naccept')
    nested_rule = write_source(tmp_path / "rules-extra.nft", "counter")
    write_source(tmp_path / "blocks/set.nft", "type ipv4_addr; elements = { 192.0.2.1 }")
    write_source(tmp_path / "blocks/counter.nft", "packets 2 bytes 16")

    table, = parse_file(root).tables
    assert [rule.tokens for rule in table.chains[0].rules] == [["counter"], ["accept"], ["drop"]]
    assert [rule.span.source_name for rule in table.chains[0].rules] == [
        str(nested_rule), str(rules), str(tmp_path / "blocks/table.nft"),
    ]
    assert table.sets[0].options == [
        ["type", "ipv4_addr"], ["elements", "=", "{", "192.0.2.1", "}"],
    ]
    assert table.objects[0].options == [["packets", "2", "bytes", "16"]]
    output = emit(parse_file(root))
    assert "include " not in output
    assert emit(parse(output)) == output


def test_wildcards_search_in_order_skip_directories_and_allow_no_match(tmp_path):
    root = write_source(
        tmp_path / "root.nft",
        'include "rules/*.nft"\ninclude "nobody/*.nft"\ninclude "rules/10.nft"\n',
    )
    write_source(tmp_path / "rules/20.nft", "table inet second {}")
    write_source(tmp_path / "rules/10.nft", "table inet first {}")
    (tmp_path / "rules/00.nft").mkdir()
    write_source(tmp_path / "extra/rules/30.nft", "table inet third {}")
    write_source(tmp_path / "extra/rules/10.nft", "table inet fourth {}")

    ast = parse_file(root, include_paths=[tmp_path, tmp_path / "extra"])
    assert [table.name for table in ast.tables] == ["first", "second", "fourth", "third", "first"]


@pytest.mark.parametrize("fragment", [
    "chain c { accept\n",
    "}\n",
    "chain c { meta mark (1 & 2 accept; }",
    "chain c { meta mark 1) accept; }",
    "chain c { meta mark (1 & 2} accept; )",
])
def test_included_file_must_balance_its_own_delimiters(tmp_path, fragment):
    root = write_source(tmp_path / "root.nft", 'table inet t {\ninclude "bad.nft"\n}\n')
    child = write_source(tmp_path / "bad.nft", fragment)
    with pytest.raises(IncludeError) as captured:
        parse_file(root)

    message = str(captured.value)
    assert str(child) in message
    assert "each file must have balanced delimiters" in message
    assert f"included from {root}:2:1" in message


@pytest.mark.parametrize("parent, child", [
    ('table inet t {\ninclude "child.nft"\n', "}"),
    ('define word = (1\ninclude "child.nft"\n', ")"),
])
def test_child_cannot_complete_an_unclosed_parent(tmp_path, parent, child):
    root = write_source(tmp_path / "root.nft", parent)
    write_source(tmp_path / "child.nft", child)
    with pytest.raises(UnexpectedInput):
        parse_file(root)


def test_included_declarations_must_be_valid_in_the_scope(tmp_path):
    root = write_source(tmp_path / "root.nft", 'table inet t { include "wrong-scope.nft"; }')
    write_source(tmp_path / "wrong-scope.nft", "table inet invalid {}")
    with pytest.raises(IncludeError, match="included file .*table_block"):
        parse_file(root)


def test_missing_include_and_nonregular_file_have_directive_locations(tmp_path):
    root = write_source(tmp_path / "root.nft", '# ignore\ninclude "child.nft"\n')
    with pytest.raises(IncludeError, match=r"root\.nft:2:1: error: .*child\.nft.*not found"):
        parse_file(root)
    os.mkfifo(tmp_path / "child.nft")
    with pytest.raises(IncludeError, match="not a regular file"):
        parse_file(root)


def test_recursive_cycle_reports_each_include_even_through_a_symlink(tmp_path):
    root = write_source(tmp_path / "root.nft", 'include "a.nft"\n')
    child = write_source(tmp_path / "a.nft", 'include "alias.nft"\n')
    (tmp_path / "alias.nft").symlink_to(root.name)
    with pytest.raises(IncludeError) as captured:
        parse_file(root)
    message = str(captured.value)
    assert "include cycle" in message
    assert f"{child}:1:1" in message
    assert f"included from {root}:1:1" in message


def test_nesting_limit_counts_files_on_the_active_branch(tmp_path):
    root = write_source(tmp_path / "root.nft", 'include "middle.nft"\ninclude "middle.nft"\n')
    write_source(tmp_path / "middle.nft", 'include "leaf.nft"')
    write_source(tmp_path / "leaf.nft", "table inet leaf {}")
    with pytest.raises(IncludeError, match=r"include nesting limit \(1\) exceeded"):
        parse_file(root, max_include_depth=1)
    assert [table.name for table in parse_file(root, max_include_depth=2).tables] == ["leaf", "leaf"]


def test_text_only_mode_preserves_include_without_accessing_the_filesystem():
    text = 'table inet t { chain c { include "absent.nft"; } }'
    output = emit(parse(text))
    assert 'include "absent.nft";' in output
    assert emit(parse(output)) == output


def test_cli_follows_includes_in_check_tree_json_and_emit(tmp_path):
    root = write_source(tmp_path / "root.nft", 'include "inc.nft"\n')
    included = write_source(tmp_path / "parts/inc.nft", "table inet loaded {}")
    for alias, option in (("-I", "--check"), ("--include", "--tree"),
                          ("--include", "--json"), ("--includepath", "--emit")):
        arguments = [alias, tmp_path / "parts", root, option]
        if option == "--emit":
            arguments.append("-")
        completed = run_cli(*arguments)
        assert completed.returncode == 0, completed.stderr
        if option == "--tree":
            assert "loaded" in completed.stdout
            assert "include_cmd" not in completed.stdout
        elif option == "--json":
            table, = json.loads(completed.stdout)["tables"]
            assert table["span"]["source_name"] == str(included)
        elif option == "--emit":
            assert parse(completed.stdout).tables[0].name == "loaded"
        else:
            assert completed.stdout == f"OK {root}\n"


def test_cli_include_root_replaces_working_directory_for_nested_relative_paths(tmp_path):
    root = write_source(tmp_path / "source/main.nft", 'include "./parts/nested.nft"\n')
    write_source(tmp_path / "parts/nested.nft", "table inet from_cwd {}")
    write_source(tmp_path / "config/base/parts/nested.nft", 'include "../leaf.nft"\n')
    leaf = write_source(tmp_path / "config/leaf.nft", "table inet from_include {}")
    write_source(tmp_path / "config/base/leaf.nft", "table inet decoy {}")

    default = run_cli(root, "--json", cwd=tmp_path)
    assert default.returncode == 0, default.stderr
    assert json.loads(default.stdout)["tables"][0]["name"] == "from_cwd"

    override = run_cli("--include", "config/base", root, "--json", cwd=tmp_path)
    assert override.returncode == 0, override.stderr
    table, = json.loads(override.stdout)["tables"]
    assert (table["name"], table["span"]["source_name"]) == ("from_include", str(leaf))

    missing = run_cli("-I", "absent", root, "--check", cwd=tmp_path)
    assert missing.returncode == 1
    assert 'parts/nested.nft' in missing.stderr and "not found" in missing.stderr


def test_cli_reports_exact_paths_for_a_missing_nested_include(tmp_path):
    root = write_source(tmp_path / "egbert.net/nftables.nft", 'include "./filter/filter.nft"\n')
    body = "table inet filter { chain forward { type filter hook forward priority 0; accept; } }"
    flat = write_source(root.parent / "filter.nft", body)
    fallback = tmp_path / "fallback"
    scope = ("--dump-states", "--cfg-table", "inet", "filter", "--cfg-hook", "forward", "--json")
    missing = run_cli(root, "-I", root.parent, "--include", fallback, *scope, cwd=tmp_path)
    assert missing.returncode == 1
    nested = root.parent / "filter/filter.nft"
    assert f"Tried '{nested}', '{fallback / 'filter/filter.nft'}'" in missing.stderr
    assert str(flat) not in missing.stderr

    write_source(nested, body)
    loaded = run_cli(root, "--include", root.parent, *scope, cwd=tmp_path)
    assert loaded.returncode == 0, loaded.stderr
    graph = json.loads(loaded.stdout)
    assert not graph["diagnostics"]
    assert graph["states"][0]["span"]["source_name"] == str(nested)


def test_wildcard_fails_if_any_matched_file_is_missing(tmp_path):
    root = write_source(tmp_path / "root.nft", 'include "rules/[12]?.nft"\n')
    write_source(tmp_path / "rules/10.nft", "table inet first {}")
    (tmp_path / "rules/20.nft").symlink_to("missing")
    with pytest.raises(IncludeError, match=r"root\.nft:1:1: error: cannot include .*missing"):
        parse_file(root)


def test_include_requires_a_quoted_filename():
    with pytest.raises(UnexpectedInput):
        parse('define file = "rules.nft"\ninclude $file\n')


def test_cli_stdin_uses_working_directory_and_reports_included_errors(tmp_path):
    child = write_source(tmp_path / "rules.nft", "table inet loaded {}")
    completed = run_cli("-", "--check", stdin='include "./rules.nft"\n', cwd=tmp_path)
    assert completed.returncode == 0, completed.stderr

    child.write_text("table inet missing {\n", encoding="utf-8")
    completed = run_cli("-", "--check", stdin='include "./rules.nft"\n', cwd=tmp_path)
    assert completed.returncode == 1
    assert str(child) in completed.stderr
    assert "included from <stdin>:1:1" in completed.stderr


def test_cli_records_absolute_paths_in_error_and_rejects_invalid_utf8(tmp_path):
    child = tmp_path / "bad.nft"
    child.write_bytes(b"\xff")
    root = write_source(tmp_path / "root.nft", f'include "{child}"\n')
    completed = run_cli(root, "--check")
    assert completed.returncode == 1
    assert str(child) in completed.stderr
    assert "utf-8" in completed.stderr
