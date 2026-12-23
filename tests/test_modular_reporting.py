"""Batch 40-01 log and reject statement actions."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import LogStatement, RejectStatement


def log_value(args):
    text = f"rule inet t c log{args} accept"
    log, verdict = parse_modular(text, "log.nft").rules[0].statements
    assert log.kind == "log_stmt" and isinstance(log.log, LogStatement)
    assert log.span == log.log.span and log.span.source_name == "log.nft"
    assert text[log.span.column - 1:log.span.end_column - 1] == "log" + args
    assert log.reject is verdict.log is None
    return log.log


def test_bare_log_and_explicit_zeroes():
    bare = log_value("")
    assert bare.prefix is None and bare.flags == bare.logflags == 0
    explicit = log_value(' prefix "" group 0 snaplen 0 queue-threshold 0 level emerg')
    assert explicit.prefix == "" and explicit.flags == 31
    assert explicit.group == explicit.snaplen == explicit.qthreshold == explicit.level == 0


@pytest.mark.parametrize("code,level", enumerate(
    ("emerg", "alert", "crit", "err", "warn", "notice", "info", "debug", "audit")))
def test_log_level(code, level):
    value = log_value(" level " + level)
    assert (value.level, value.flags, value.logflags) == (code, 16, 0)


@pytest.mark.parametrize("options,mask", [
    ("tcp sequence", 1), ("tcp options", 2), ("tcp options,sequence,options", 3),
    ("ip options", 4), ("skuid", 8), ("ether", 32), ("all", 47),
    ("tcp sequence flags ip options flags skuid flags ether", 45),
])
def test_log_detail_mask(options, mask):
    value = log_value(" flags " + options)
    assert (value.logflags, value.flags) == (mask, 0)


@pytest.mark.parametrize("args,field,expected,bit", [
    ("prefix plain", "prefix", "plain", 1),
    ("snaplen 0x100000007", "snaplen", 7, 2),
    ("group 65537", "group", 1, 4),
    ("queue-threshold 0x10002", "qthreshold", 2, 8),
])
def test_log_option_widths(args, field, expected, bit):
    value = log_value(" " + args)
    assert getattr(value, field) == expected and value.flags == bit


def test_repeated_options_and_flags():
    value = log_value(' prefix "old" group 4 level warn flags tcp sequence'
                      ' prefix "new" group 7 level info flags tcp options')
    assert (value.prefix, value.group, value.level, value.flags, value.logflags) == ("new", 7, 6, 21, 3)


def test_prefix_uses_scope_at_statement_and_preserves_source_tokens():
    result = parse_modular('define tag = "first value"\ndefine alias_name = $tag\n'
                           'define count_id = 0x10\nrule inet t c log prefix "$tag $count_id $5"\n'
                           'redefine tag = "next"\nrule inet t c log prefix "$tag:$alias_name"')
    first, second = (rule.statements[0] for rule in result.rules)
    assert first.log.prefix == "first value 16 $5"
    assert first.tokens[-1] == '"$tag $count_id $5"'
    assert second.log.prefix == "next:first value"


def test_prefix_error_points_to_quoted_string():
    line = 'rule inet t c log prefix "bad $label_nam"'
    with pytest.raises(SemanticError, match="did you mean identifier 'label_name'") as error:
        parse_modular('define label_name = "ok"\n' + line)
    span = error.value.span
    assert span.line == 2
    assert line[span.column - 1:span.end_column - 1] == '"bad $label_nam"'


@pytest.mark.parametrize("option", ["group", "snaplen", "queue-threshold"])
def test_log_numeric_overflow(option):
    with pytest.raises(SemanticError, match="invalid unsigned integer"):
        parse_modular(f"rule ip t c log {option} {2**64}")


@pytest.mark.parametrize("body,kind,code", [("reject", -1, -1), ("reject with tcp reset", 1, 0)])
def test_reject_without_code(body, kind, code):
    stmt, = parse_modular("rule inet t c " + body).rules[0].statements
    assert isinstance(stmt.reject, RejectStatement)
    assert (stmt.reject.type, stmt.reject.icmp_code, stmt.reject.family) == (kind, code, 0)
    assert stmt.reject.expr is None and not stmt.operands and not stmt.expressions


@pytest.mark.parametrize("protocol,kind,family", [("icmp", 0, 2), ("icmpv6", 0, 10), ("icmpx", 2, 0)])
@pytest.mark.parametrize("marker", ["", "type "])
@pytest.mark.parametrize("code,expected", [("port-unreachable", "port-unreachable"), ("0x03", "3")])
def test_reject_code_projection(protocol, kind, family, marker, code, expected):
    text = f"rule inet t c log reject with {protocol} {marker}{code}"
    result = parse_modular(text, "reject.nft")
    log, stmt = result.rules[0].statements
    value = stmt.reject
    assert log.reject is stmt.log is None
    assert (value.type, value.family, value.span) == (kind, family, stmt.span)
    expr = value.expr
    assert expr is stmt.expressions[0] is result.expressions[0]
    assert (expr.kind, expr.value, expr.datatype, expr.bits, expr.byteorder) == (
        "symbol", expected, protocol + "_code", 8, "big")
    assert expr.span == stmt.operands[0].span
    assert text[expr.span.column - 1:expr.span.end_column - 1] == code


@pytest.mark.parametrize("body", [
    "log flags tcp", "log level warning", "log flags ip sequence",
    "reject with tcp", "reject with icmp type", "reject with icmpx type 1 2",
])
def test_reporting_syntax_neighbors(body):
    with pytest.raises(UnexpectedInput):
        parse_modular("rule inet t c " + body)


def test_included_anonymous_chain_round_trip(tmp_path):
    child = tmp_path / "report.nft"
    child.write_text('jump { log prefix "blocked " flags tcp sequence,options reject with icmpx type no-route; }')
    result = parse_modular('chain inet t c { include "report.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    outer, = result.rules[0].statements
    assert outer.log is outer.reject is None and not outer.expressions
    log, reject = outer.rules[0].statements
    assert log.log.span.source_name == reject.reject.expr.span.source_name == str(child)
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    reparsed = parse_modular(emit(Document(tables=[table])))
    log, reject = reparsed.rules[0].statements[0].rules[0].statements
    assert (log.log.prefix, log.log.logflags) == ("blocked ", 3)
    assert reject.reject.expr.value == "no-route"
