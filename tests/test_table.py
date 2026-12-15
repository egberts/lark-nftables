"""First-level table_block dispatch and native emission for all three table forms."""
import pytest
from lark import Token, Tree
from lark.exceptions import UnexpectedInput

from helpers import assert_round_trip
from nftables_lark import parse, parse_tree
from nftables_lark.ast import TokenStatement
from nftables_lark.parser import build_parser


TABLE_FORMS = ["table", "add table", "create table"]


# Immediate alternatives from the vendored Bison table_block, common_block,
# and table_options productions. The CT subtypes already share the CT entry.
TABLE_BLOCK_KEYWORDS = {
    "include", "define", "redefine", "undefine", "flags", "comment",
    "chain", "set", "map", "flowtable", "counter", "quota", "ct", "limit",
    "secmark", "synproxy", "tunnel",
}

TABLE_BLOCK_EXAMPLES = [
    'include "nested.nft"',
    "define port = 80",
    "redefine port = 443",
    "undefine port",
    "flags dormant",
    'comment "table comment"',
    "chain input {}",
    "set addresses {}",
    "map services {}",
    "flowtable fast {}",
    "counter counted {}",
    "quota cap {}",
    "ct helper ftp_helper {}",
    "ct timeout timer {}",
    "ct expectation expected {}",
    "ct count connections {}",
    "limit rate_limit {}",
    "secmark label {}",
    "synproxy proxy {}",
    "tunnel overlay {}",
]


def first_table_item_token(source):
    block, = parse_tree(source).find_data("table_block")
    item = next(
        child for child in block.children
        if isinstance(child, Tree) and child.data != "stmt_separator"
    )
    return next(item.scan_values(lambda value: isinstance(value, Token)))


def test_examples_cover_every_table_block_keyword():
    assert {sample.split()[0] for sample in TABLE_BLOCK_EXAMPLES} == TABLE_BLOCK_KEYWORDS


@pytest.mark.parametrize("head", TABLE_FORMS)
@pytest.mark.parametrize("prefix", ["", "\n;", 'comment "before";', "define port = 80\n", "tunnel overlay {};"])
def test_table_block_accepts_only_the_expected_first_tokens(head, prefix):
    interactive = build_parser().parse_interactive(f"{head} inet t {{ {prefix}")
    interactive.exhaust_lexer()
    expected = {keyword.upper() for keyword in TABLE_BLOCK_KEYWORDS}
    assert interactive.accepts() == expected | {"NEWLINE", "SEMICOLON", "RBRACE"}


@pytest.mark.parametrize("head", TABLE_FORMS)
@pytest.mark.parametrize("entry", TABLE_BLOCK_EXAMPLES)
def test_table_block_first_tokens_parse_and_round_trip(head, entry):
    source = f"{head} inet t {{ {entry}; }}"
    ast, generated = assert_round_trip(source)
    assert generated.startswith(f"{head} inet t {{")
    assert first_table_item_token(source).value == entry.split()[0]
    assert first_table_item_token(generated).value == entry.split()[0]
    if head == "table":
        assert ast.tables[0].name == "t"
    else:
        statement, = ast.statements
        assert statement.kind == "command"
        assert statement.tokens[:2] == head.split()


@pytest.mark.parametrize("source, expected", [
    ("table t", "table ip t {\n}\n"),
    ("table inet t {}", "table inet t {\n}\n"),
    ("add table t", "add table t\n"),
    ("add table inet t {}", "add table inet t {}\n"),
    ("create table t", "create table t\n"),
    ("create table inet t {}", "create table inet t {}\n"),
])
def test_table_forms_with_no_entries(source, expected):
    _, generated = assert_round_trip(source)
    assert generated == expected


@pytest.mark.parametrize("head", TABLE_FORMS)
@pytest.mark.parametrize("entry", [
    "add chain t c {}",
    "element members { 1 }",
    "table nested {}",
    "type filter",
    "unexpected name {}",
    "tunnel unnamed",
    "define port = 80 comment \"missing separator\";",
])
def test_table_block_rejects_invalid_first_level_entries(head, entry):
    with pytest.raises(UnexpectedInput):
        parse(f"{head} inet t {{ {entry}; }}")


def test_implicit_table_emits_scoped_directives_in_order():
    source = (
        'table inet t { include "nested.nft"; define port = 80; tunnel overlay {}; '
        'redefine port = 443; comment "demo"; undefine port; }'
    )
    ast, generated = assert_round_trip(source)
    table, = ast.tables
    assert [option.kind for option in table.options] == ["comment_option"]
    assert [item.kind for item in table.items if isinstance(item, TokenStatement)] == [
        "include_cmd", "define_cmd", "redefine_cmd", "comment_option", "undefine_cmd",
    ]
    assert [(obj.kind, obj.name) for obj in table.objects] == [("tunnel", "overlay")]
    assert generated == (
        'table inet t {\n'
        '    include "nested.nft";\n'
        '    define port = 80;\n'
        '    tunnel overlay {\n'
        '    }\n'
        '    redefine port = 443;\n'
        '    comment "demo";\n'
        '    undefine port;\n'
        '}\n'
    )


@pytest.mark.parametrize("head", ["add table", "create table"])
def test_explicit_table_forms_emit_scoped_directives_in_order(head):
    source = (
        f'{head} inet t {{ include "nested.nft"; define port = 80; tunnel overlay {{}}; '
        'redefine port = 443; comment "demo"; undefine port; }'
    )
    _, generated = assert_round_trip(source)
    assert generated == (
        f'{head} inet t {{include "nested.nft"; define port = 80; tunnel overlay {{}}; '
        'redefine port = 443; comment "demo"; undefine port;}\n'
    )



def test_all_table_forms_remain_distinct_in_a_command_file():
    source = (
        "table inet implicit { flags dormant; }\n"
        "add table inet added { chain ingress {}; }\n"
        "create table inet created { tunnel overlay {}; }"
    )
    ast, generated = assert_round_trip(source)
    assert [table.name for table in ast.tables] == ["implicit"]
    assert [statement.tokens[:2] for statement in ast.statements] == [
        ["add", "table"], ["create", "table"],
    ]
    assert generated == (
        "table inet implicit {\n    flags dormant;\n}\n\n"
        "add table inet added {chain ingress {};}\n\n"
        "create table inet created {tunnel overlay {};}\n"
    )
