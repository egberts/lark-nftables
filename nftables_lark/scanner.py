"""Parser-local scanner conditions for the modular grammar (batches 00-01 through 00-05)."""
from copy import copy
import json
from pathlib import Path

from lark import Token
from lark.exceptions import UnexpectedToken
from lark.lexer import ContextualLexer


# An opener normally stays on the LALR value stack until the production owning
# close_scope_* reduces. A nested reduction exposes the previous opener.
_OPENERS = {
    # 00-01
    "AH": "EXPR_AH", "ARP": "ARP", "AT": "AT", "COMP": "EXPR_COMP",
    "CT": "CT", "COUNTER": "COUNTER", "LAST": "LAST", "DCCP": "EXPR_DCCP",
    "DESTROY": "CMD_DESTROY", "DST": "EXPR_DST", "DUP": "STMT_DUP", "ESP": "EXPR_ESP",
    # 00-02. Several Flex openers share a single closing action.
    "ETHER": "ETH", "EXPORT": "CMD_EXPORT", "FIB": "EXPR_FIB",
    "FRAG": "EXPR_FRAG", "FWD": "STMT_FWD", "GRE": "GRE", "GRETAP": "GRE",
    "JHASH": "EXPR_HASH", "SYMHASH": "EXPR_HASH", "HBH": "EXPR_HBH",
    "IP": "IP", "IP6": "IP6", "VLAN": "VLAN", "ICMP": "ICMP", "ICMP6": "ICMP",
    # 00-03. IPSEC also represents the "secpath" spelling under META.
    "IGMP": "IGMP", "IMPORT": "CMD_IMPORT", "IPSEC": "EXPR_IPSEC",
    "LIST": "CMD_LIST", "LIMIT": "LIMIT", "META": "META", "MH": "EXPR_MH",
    "MONITOR": "CMD_MONITOR", "SNAT": "STMT_NAT", "DNAT": "STMT_NAT",
    "MASQUERADE": "STMT_NAT", "REDIRECT": "STMT_NAT",
    "NUMGEN": "EXPR_NUMGEN", "OSF": "EXPR_OSF", "POLICY": "POLICY",
    # 00-04. Routing headers RT0, RT2 and SRH (RT4) share the RT state.
    "QUOTA": "QUOTA", "QUEUE": "EXPR_QUEUE", "RATE": "RATE",
    "REJECT": "STMT_REJECT", "RESET": "CMD_RESET",
    "RT": "EXPR_RT", "RT0": "EXPR_RT", "RT2": "EXPR_RT", "RT4": "EXPR_RT",
    "SCTP": "SCTP", "CHUNK": "EXPR_SCTP_CHUNK", "SECMARK": "SECMARK",
    "SOCKET": "EXPR_SOCKET", "TCP": "TCP", "TPROXY": "STMT_TPROXY",
    # 00-05. The scanner spells the raw transport header token TRANSPORT_HDR.
    "TYPE": "TYPE", "TRANSPORT_HDR": "EXPR_TH", "UDP": "EXPR_UDP",
    "UDPLITE": "EXPR_UDPLITE", "LOG": "STMT_LOG", "SYNPROXY": "STMT_SYNPROXY",
    "TUNNEL": "TUNNEL", "XT": "XT",
}
_ALLOCATORS = {
    "nat_stmt_alloc": "STMT_NAT",
    "queue_stmt_alloc": "EXPR_QUEUE",
    "synproxy_stmt_alloc": "STMT_SYNPROXY",
}
_WORDS = ("EXPR_STRING", "STRING")
_GRE_FIELDS = {"HDRVERSION", "FLAGS", "PROTOCOL"}


def _keywords():
    path = Path(__file__).parent / "grammar" / "keyword_contexts.json"
    conditions = set(_OPENERS.values())
    for word, entry in json.loads(path.read_text(encoding="utf-8")).items():
        scopes = {name.removeprefix("SCANSTATE_") for name in entry["conds"]}
        # INITIAL spellings (including destroy) remain available outside
        # their additional conditions. Leave those to the contextual lexer.
        if scopes & conditions and scopes.isdisjoint({"*", "INITIAL"}):
            yield word, (entry["token"], scopes)


def _scope_after_reductions(state, token):
    # Lark asks for lookahead *before* reducing the previous expression.
    # Probe with callbacks disabled (as InteractiveParser.accepts does).
    # Only the stacks are copied. No AST or lexer state is mutated.
    probe = state.copy(deepcopy_values=False)
    probe.parse_conf = copy(state.parse_conf)
    probe.parse_conf.callbacks = {}
    probe.feed_token(token)
    stack = probe.value_stack
    for i in range(len(stack) - 2, -1, -1):
        value = stack[i]
        if not isinstance(value, Token):
            # NAT, legacy queue and synproxy reduce the opener before their
            # arguments. The goto edge identifies the allocator both for
            # real Trees and for callback-free list values in the probe.
            transitions = probe.parse_conf.states[probe.state_stack[i]]
            for rule, scope in _ALLOCATORS.items():
                goto = transitions.get(rule)
                if goto and goto[1] == probe.state_stack[i + 1]:
                    return scope
            continue
        if value.type not in _OPENERS:
            continue
        # hook_spec closes TYPE after chain_type, before HOOK (Bison
        # 2825). Other TYPE forms keep it until their production reduces.
        if value.type == "TYPE" and i + 1 < len(stack) - 1:
            goto = probe.parse_conf.states[probe.state_stack[i + 1]].get("chain_type")
            if goto and goto[1] == probe.state_stack[i + 2]:
                continue
        # WITH TCP closes TCP before RESET in reject_opts (Bison 3832).
        if value.type == "TCP" and token.type == "RESET" and i and stack[i-1] == "with":
            continue
        # TCP OPTION AT closes AT before its option type, not at the end
        # of tcp_hdr_expr (parser_bison.y:6158).
        if value.type == "AT" and i >= 2 and stack[i-2:i] == ["tcp", "option"]:
            continue
        # GRE fields keep their own scope. Both tunnel forms close it
        # before the inner selector, even while GRE remains on the stack
        # (parser_bison.y:6234,6246).
        if value.type == "GRETAP":
            continue
        if value.type == "GRE" and (i != len(stack) - 2 or token.type not in _GRE_FIELDS):
            continue
        return _OPENERS[value.type]
    return None


class ScopedLexer(ContextualLexer):
    """Resolve contextual words without storing scope on the cached lexer."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.keywords = dict(_keywords())

    def lex(self, lexer_state, parser_state):
        for token in super().lex(lexer_state, parser_state):
            entry = self.keywords.get(str(token))
            if entry and (token.type in _WORDS or token.type == entry[0]):
                token = self.classify(parser_state, token, *entry)
                lexer_state.last_token = token
            yield token

    def classify(self, state, token, keyword, scopes):
        try:
            active = _scope_after_reductions(state, token)
        except UnexpectedToken:
            # A keyword can be offered by the current state but fail after
            # reductions (e.g. the RHS of "meta mark secpath"). Retry only
            # a valid identifier outside the word's reserved contexts.
            if token.type == keyword:
                for name in _WORDS:
                    candidate = Token.new_borrow_pos(name, token.value, token)
                    try:
                        if _scope_after_reductions(state, candidate) not in scopes:
                            return candidate
                    except UnexpectedToken:
                        continue
            return token
        if active in scopes:
            return Token.new_borrow_pos(keyword, token.value, token)
        if token.type == keyword:
            choices = state.parse_conf.states[state.position]
            fallback = next((name for name in _WORDS if name in choices), "EXPR_STRING")
            return Token.new_borrow_pos(fallback, token.value, token)
        return token
