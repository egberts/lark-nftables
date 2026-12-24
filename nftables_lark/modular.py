"""Opt-in modular CST and semantic projections for migrated productions."""
from __future__ import annotations

import re
from collections import ChainMap
from dataclasses import dataclass, replace
from difflib import get_close_matches
from enum import IntEnum
from functools import lru_cache
from itertools import groupby
from pathlib import Path

from lark import Lark, Token, Tree, UnexpectedInput

from .ast import DatatypeTerm, ObjectDecl, Rule, SourceSpan, TokenStatement
from .context import _HOOKS
from .datatypes import parse_integer, resolve_datatype
from .element_types import datatype_width
from .includes import DEFAULT_MAX_INCLUDE_DEPTH, IncludeResolver
from .scanner import ScopedLexer

GRAMMAR = Path(__file__).parent / "grammar"
_COMMENT_MAX_BYTES = 128  # NFTNL_UDATA_COMMENT_MAXLEN

# 10_base delegates stmt to the harness. Mirror doc/parser_bison.y's
# stmt alternatives without the scanner-only close_scope markers.
STMT = """
stmt: verdict_stmt | match_stmt | meter_stmt | payload_stmt | stateful_stmt
    | meta_stmt | log_stmt | reject_stmt | nat_stmt | tproxy_stmt | queue_stmt
    | ct_stmt | masq_stmt | redir_stmt | dup_stmt | fwd_stmt | set_stmt
    | map_stmt | synproxy_stmt | chain_stmt | optstrip_stmt | xt_stmt | objref_stmt
"""


# Numbered blocks whose recursive rows accept common_block directives.
_INCLUDE_SCOPES = (
    "table_block", "chain_block", "set_block", "map_block", "flowtable_block",
    "counter_block", "quota_block", "ct_helper_block", "ct_timeout_block",
    "ct_expect_block", "connlimit_block", "limit_block", "secmark_block",
    "synproxy_block", "erspan_block", "geneve_block", "vxlan_block", "tunnel_block",
)


@lru_cache(maxsize=2)
def build_parser(*, blocks=False):
    modules = sorted(GRAMMAR.glob("[0-9][0-9]_*.lark"))
    grammar = "\n".join(path.read_text(encoding="utf-8") for path in modules)
    return Lark(grammar + "\n" + STMT, parser="lalr", start=list(_INCLUDE_SCOPES) if blocks else "input",
                propagate_positions=True,
                _plugins={"ContextualLexer": ScopedLexer})


class SemanticError(ValueError):
    """A failed Bison action, with the location of the offending syntax."""

    def __init__(self, message, span):
        self.span = span
        super().__init__(f"{span.source_name or '<input>'}:{span.line}:{span.column}: {message}")


@dataclass(frozen=True)
class VariableDefinition:
    name: str
    tokens: tuple[str, ...]
    span: SourceSpan
    initializer: Tree | CoreExpression


@dataclass(frozen=True)
class Variable:
    name: str
    datatype: str | None
    span: SourceSpan
    definition: VariableDefinition


@dataclass(frozen=True)
class DatatypeAtom:
    spelling: str
    datatype: str | None
    bits: int | None
    byteorder: str | None
    span: SourceSpan
    selector: DatatypeTerm | None = None
    verdict: Verdict | None = None


@dataclass(frozen=True)
class CollectionType:
    name: str
    kind: str
    key: tuple[DatatypeAtom, ...]
    value: tuple[DatatypeAtom, ...] | None
    span: SourceSpan
    origin: str = "type"
    value_interval: bool = False


@dataclass(frozen=True)
class ChainPolicy:
    chain: str
    value: int | Variable
    span: SourceSpan
    bits: int = 32
    byteorder: str = "host"


@dataclass(frozen=True)
class DeviceList:
    name: str
    kind: str
    devices: tuple[str | Variable, ...] | Variable
    span: SourceSpan


@dataclass(frozen=True)
class Operand:
    kind: str
    value: int | str | Variable
    span: SourceSpan


@dataclass(frozen=True)
class CoreExpression:
    """A core value before contextual datatype or set resolution."""

    kind: str
    value: str | int | bool | tuple[()] | Variable
    span: SourceSpan
    datatype: str | None = None
    bits: int | None = None
    byteorder: str | None = None


@dataclass(frozen=True)
class Verdict:
    name: str
    code: int
    target: CoreExpression | None
    span: SourceSpan
    constant: bool = True
    chain_id: int | None = None


@dataclass(frozen=True)
class MetaExpression:
    key: str
    spelling: str
    qualified: bool
    datatype: str
    bits: int
    byteorder: str
    span: SourceSpan


@dataclass(frozen=True)
class FibExpression:
    flags: int
    result: int
    datatype: str
    span: SourceSpan


@dataclass(frozen=True)
class OsfExpression:
    ttl: int
    flags: int
    span: SourceSpan
    datatype: str = "string"


@dataclass(frozen=True)
class SocketExpression:
    key: str
    level: int
    datatype: str
    span: SourceSpan


@dataclass(frozen=True)
class TunnelExpression:
    key: str
    datatype: str
    span: SourceSpan


@dataclass(frozen=True)
class NumgenExpression:
    mode: str
    modulus: int
    offset: int
    span: SourceSpan
    datatype: str = "integer"


@dataclass(frozen=True)
class XfrmExpression:
    key: str
    direction: int
    spnum: int
    protocol: str | None
    datatype: str
    span: SourceSpan


@dataclass(frozen=True)
class RouteExpression:
    key: str
    protocol: str | None
    implicit: bool
    datatype: str | None
    span: SourceSpan


@dataclass(frozen=True)
class CtExpression:
    key: str
    direction: int
    datatype: str | None
    span: SourceSpan


@dataclass(frozen=True)
class RawPayloadExpression:
    base: str
    offset: int
    bits: int
    span: SourceSpan
    datatype: str = "integer"
    byteorder: str = "big"
    is_raw: bool = True


@dataclass(frozen=True)
class HeaderExpression:
    protocol: str
    key: str
    offset: int
    bits: int
    datatype: str
    span: SourceSpan
    byteorder: str = "big"
    is_raw: bool = False
    inner_desc: str | None = None


@dataclass(frozen=True, kw_only=True)
class ExtensionHeaderExpression(HeaderExpression):
    raw_type: int
    flags: int = 0


@dataclass(frozen=True)
class IpOptionExpression:
    option: str
    key: str
    offset: int
    bits: int
    datatype: str
    flags: int
    span: SourceSpan
    byteorder: str = "big"
    inner_desc: str | None = None


@dataclass(frozen=True)
class TcpOptionExpression:
    kind: int
    field: str
    offset: int
    bits: int
    datatype: str
    flags: int
    span: SourceSpan
    byteorder: str = "big"
    is_raw: bool = False
    inner_desc: str | None = None


@dataclass(frozen=True)
class DccpOptionExpression:
    type: int
    kind: int
    field: str
    offset: int
    bits: int
    datatype: str
    flags: int
    span: SourceSpan
    byteorder: str = "big"
    inner_desc: str | None = None


@dataclass(frozen=True)
class SctpChunkExpression:
    type: int
    field: str
    offset: int
    bits: int
    datatype: str
    flags: int
    span: SourceSpan
    byteorder: str = "big"
    inner_desc: str | None = None


_TUNNEL_HEADERS = {"vxlan_hdr_expr", "geneve_hdr_expr", "gre_hdr_expr", "gretap_hdr_expr"}
_TUNNEL_FIELDS = {
    "vxlan vni": ("VXLANHDR_VNI", 32, 24, "integer"),
    "vxlan flags": ("VXLANHDR_FLAGS", 0, 8, "bitmask"),
    "geneve vni": ("GNVHDR_VNI", 32, 24, "integer"),
    "geneve type": ("GNVHDR_TYPE", 16, 16, "ether_type"),
    "gre version": ("GREHDR_VERSION", 13, 3, "integer"),
    "gre flags": ("GREHDR_FLAGS", 0, 5, "integer"),
    "gre protocol": ("GREHDR_PROTOCOL", 16, 16, "ether_type"),
}

# Bit offsets are relative to the selected header, including inner headers.
_HEADER_PROTOCOLS = {
    "eth_hdr_expr": "proto_eth", "vlan_hdr_expr": "proto_vlan",
    "arp_hdr_expr": "proto_arp", "ip_hdr_expr": "proto_ip",
    "icmp_hdr_expr": "proto_icmp", "igmp_hdr_expr": "proto_igmp",
    "ip6_hdr_expr": "proto_ip6", "icmp6_hdr_expr": "proto_icmp6",
    "auth_hdr_expr": "proto_ah", "esp_hdr_expr": "proto_esp", "comp_hdr_expr": "proto_comp",
    "udp_hdr_expr": "proto_udp", "udplite_hdr_expr": "proto_udplite",
    "tcp_hdr_expr": "proto_tcp", "dccp_hdr_expr": "proto_dccp",
    "sctp_hdr_expr": "proto_sctp", "th_hdr_expr": "proto_th",
    "hbh_hdr_expr": "exthdr_hbh", "rt_hdr_expr": "exthdr_rt",
    "rt0_hdr_expr": "exthdr_rt0", "rt2_hdr_expr": "exthdr_rt2",
    "rt4_hdr_expr": "exthdr_rt4", "frag_hdr_expr": "exthdr_frag",
    "dst_hdr_expr": "exthdr_dst", "mh_hdr_expr": "exthdr_mh",
}
_HEADER_FIELDS = {
    "ether daddr": ("ETHHDR_DADDR", 0, 48),
    "ether saddr": ("ETHHDR_SADDR", 48, 48),
    "ether type": ("ETHHDR_TYPE", 96, 16),
    "vlan pcp": ("VLANHDR_PCP", 0, 3),
    "vlan cfi": ("VLANHDR_CFI", 3, 1),
    "vlan dei": ("VLANHDR_DEI", 3, 1),
    "vlan id": ("VLANHDR_VID", 4, 12),
    "vlan type": ("VLANHDR_TYPE", 16, 16),
    "arp htype": ("ARPHDR_HRD", 0, 16),
    "arp ptype": ("ARPHDR_PRO", 16, 16),
    "arp hlen": ("ARPHDR_HLN", 32, 8),
    "arp plen": ("ARPHDR_PLN", 40, 8),
    "arp operation": ("ARPHDR_OP", 48, 16),
    "arp saddr ether": ("ARPHDR_SADDR_ETHER", 64, 48),
    "arp saddr ip": ("ARPHDR_SADDR_IP", 112, 32),
    "arp daddr ether": ("ARPHDR_DADDR_ETHER", 144, 48),
    "arp daddr ip": ("ARPHDR_DADDR_IP", 192, 32),
    "ip version": ("IPHDR_VERSION", 0, 4),
    "ip hdrlength": ("IPHDR_HDRLENGTH", 4, 4),
    "ip dscp": ("IPHDR_DSCP", 8, 6),
    "ip ecn": ("IPHDR_ECN", 14, 2),
    "ip length": ("IPHDR_LENGTH", 16, 16),
    "ip id": ("IPHDR_ID", 32, 16),
    "ip frag-off": ("IPHDR_FRAG_OFF", 48, 16),
    "ip ttl": ("IPHDR_TTL", 64, 8),
    "ip protocol": ("IPHDR_PROTOCOL", 72, 8),
    "ip checksum": ("IPHDR_CHECKSUM", 80, 16),
    "ip saddr": ("IPHDR_SADDR", 96, 32),
    "ip daddr": ("IPHDR_DADDR", 128, 32),
    "icmp type": ("ICMPHDR_TYPE", 0, 8),
    "icmp code": ("ICMPHDR_CODE", 8, 8),
    "icmp checksum": ("ICMPHDR_CHECKSUM", 16, 16),
    "icmp id": ("ICMPHDR_ID", 32, 16),
    "icmp sequence": ("ICMPHDR_SEQ", 48, 16),
    "icmp gateway": ("ICMPHDR_GATEWAY", 32, 32),
    "icmp mtu": ("ICMPHDR_MTU", 48, 16),
    "igmp type": ("IGMPHDR_TYPE", 0, 8),
    "igmp mrt": ("IGMPHDR_MRT", 8, 8),
    "igmp checksum": ("IGMPHDR_CHECKSUM", 16, 16),
    "igmp group": ("IGMPHDR_GROUP", 32, 32),
    "ip6 version": ("IP6HDR_VERSION", 0, 4),
    "ip6 dscp": ("IP6HDR_DSCP", 4, 6),
    "ip6 ecn": ("IP6HDR_ECN", 10, 2),
    "ip6 flowlabel": ("IP6HDR_FLOWLABEL", 12, 20),
    "ip6 length": ("IP6HDR_LENGTH", 32, 16),
    "ip6 nexthdr": ("IP6HDR_NEXTHDR", 48, 8),
    "ip6 hoplimit": ("IP6HDR_HOPLIMIT", 56, 8),
    "ip6 saddr": ("IP6HDR_SADDR", 64, 128),
    "ip6 daddr": ("IP6HDR_DADDR", 192, 128),
    "icmpv6 type": ("ICMP6HDR_TYPE", 0, 8),
    "icmpv6 code": ("ICMP6HDR_CODE", 8, 8),
    "icmpv6 checksum": ("ICMP6HDR_CHECKSUM", 16, 16),
    "icmpv6 param-problem": ("ICMP6HDR_PPTR", 32, 32),
    "icmpv6 mtu": ("ICMP6HDR_MTU", 32, 32),
    "icmpv6 id": ("ICMP6HDR_ID", 32, 16),
    "icmpv6 sequence": ("ICMP6HDR_SEQ", 48, 16),
    "icmpv6 max-delay": ("ICMP6HDR_MAXDELAY", 32, 16),
    "icmpv6 taddr": ("ICMP6HDR_TADDR", 64, 128),
    "icmpv6 daddr": ("ICMP6HDR_DADDR", 192, 128),
    "ah nexthdr": ("AHHDR_NEXTHDR", 0, 8),
    "ah hdrlength": ("AHHDR_HDRLENGTH", 8, 8),
    "ah reserved": ("AHHDR_RESERVED", 16, 16),
    "ah spi": ("AHHDR_SPI", 32, 32),
    "ah sequence": ("AHHDR_SEQUENCE", 64, 32),
    "esp spi": ("ESPHDR_SPI", 0, 32),
    "esp sequence": ("ESPHDR_SEQUENCE", 32, 32),
    "comp nexthdr": ("COMPHDR_NEXTHDR", 0, 8),
    "comp flags": ("COMPHDR_FLAGS", 8, 8),
    "comp cpi": ("COMPHDR_CPI", 16, 16),
    "udp sport": ("UDPHDR_SPORT", 0, 16),
    "udp dport": ("UDPHDR_DPORT", 16, 16),
    "udp length": ("UDPHDR_LENGTH", 32, 16),
    "udp checksum": ("UDPHDR_CHECKSUM", 48, 16),
    # UDP-Lite reuses UDP field keys, with coverage in the length slot.
    "udplite sport": ("UDPHDR_SPORT", 0, 16),
    "udplite dport": ("UDPHDR_DPORT", 16, 16),
    "udplite csumcov": ("UDPHDR_LENGTH", 32, 16),
    "udplite checksum": ("UDPHDR_CHECKSUM", 48, 16),
    "tcp sport": ("TCPHDR_SPORT", 0, 16),
    "tcp dport": ("TCPHDR_DPORT", 16, 16),
    "tcp sequence": ("TCPHDR_SEQ", 32, 32),
    "tcp ackseq": ("TCPHDR_ACKSEQ", 64, 32),
    "tcp doff": ("TCPHDR_DOFF", 96, 4),
    "tcp reserved": ("TCPHDR_RESERVED", 100, 4),
    "tcp flags": ("TCPHDR_FLAGS", 104, 8),
    "tcp window": ("TCPHDR_WINDOW", 112, 16),
    "tcp checksum": ("TCPHDR_CHECKSUM", 128, 16),
    "tcp urgptr": ("TCPHDR_URGPTR", 144, 16),
    "dccp sport": ("DCCPHDR_SPORT", 0, 16),
    "dccp dport": ("DCCPHDR_DPORT", 16, 16),
    # The four-bit type field follows the 8-bit data offset and reserved
    # bits at the start of the third 32-bit word.
    "dccp type": ("DCCPHDR_TYPE", 67, 4),
    "th sport": ("THDR_SPORT", 0, 16),
    "th dport": ("THDR_DPORT", 16, 16),
    "sctp sport": ("SCTPHDR_SPORT", 0, 16),
    "sctp dport": ("SCTPHDR_DPORT", 16, 16),
    "sctp vtag": ("SCTPHDR_VTAG", 32, 32),
    "sctp checksum": ("SCTPHDR_CHECKSUM", 64, 32),
}
# Native field types for compound keys and fields where the legacy
# datatype resolver uses generic integers or different spellings.
_HEADER_DATATYPES = {
    "THDR_SPORT": "inet_service", "THDR_DPORT": "inet_service",
    "ARPHDR_SADDR_ETHER": "ether_addr", "ARPHDR_DADDR_ETHER": "ether_addr",
    "ARPHDR_SADDR_IP": "ipv4_addr", "ARPHDR_DADDR_IP": "ipv4_addr",
    "ICMPHDR_CODE": "icmp_code", "ICMP6HDR_CODE": "icmpv6_code",
    "ICMP6HDR_PPTR": "integer", "ICMP6HDR_MTU": "integer",
    "AHHDR_RESERVED": "integer", "COMPHDR_FLAGS": "bitmask",
}
# exthdr.c descriptors use the IPv6 next-header number, including 43
# for each routing subtype. Templates carry bit offsets and widths.
_EXTHDR_TYPES = {
    "exthdr_hbh": 0, "exthdr_rt": 43, "exthdr_rt0": 43, "exthdr_rt2": 43,
    "exthdr_rt4": 43, "exthdr_frag": 44, "exthdr_dst": 60, "exthdr_mh": 135,
}
_EXTHDR_FIELDS = {
    "hbh nexthdr": ("HBHHDR_NEXTHDR", 0, 8, "inet_proto"),
    "hbh hdrlength": ("HBHHDR_HDRLENGTH", 8, 8, "integer"),
    "rt nexthdr": ("RTHDR_NEXTHDR", 0, 8, "inet_proto"),
    "rt hdrlength": ("RTHDR_HDRLENGTH", 8, 8, "integer"),
    "rt type": ("RTHDR_TYPE", 16, 8, "integer"),
    "rt seg-left": ("RTHDR_SEG_LEFT", 24, 8, "integer"),
    "rt2 addr": ("RT2HDR_ADDR", 64, 128, "ipv6_addr"),
    "srh last-entry": ("RT4HDR_LASTENT", 32, 8, "integer"),
    "srh flags": ("RT4HDR_FLAGS", 40, 8, "integer"),
    "srh tag": ("RT4HDR_TAG", 48, 16, "integer"),
    "frag nexthdr": ("FRAGHDR_NEXTHDR", 0, 8, "inet_proto"),
    "frag reserved": ("FRAGHDR_RESERVED", 8, 8, "integer"),
    "frag frag-off": ("FRAGHDR_FRAG_OFF", 16, 13, "integer"),
    "frag reserved2": ("FRAGHDR_RESERVED2", 29, 2, "integer"),
    "frag more-fragments": ("FRAGHDR_MFRAGS", 31, 1, "integer"),
    "frag id": ("FRAGHDR_ID", 32, 32, "integer"),
    "dst nexthdr": ("DSTHDR_NEXTHDR", 0, 8, "inet_proto"),
    "dst hdrlength": ("DSTHDR_HDRLENGTH", 8, 8, "integer"),
    "mh nexthdr": ("MHHDR_NEXTHDR", 0, 8, "inet_proto"),
    "mh hdrlength": ("MHHDR_HDRLENGTH", 8, 8, "integer"),
    "mh type": ("MHHDR_TYPE", 16, 8, "mh_type"),
    "mh reserved": ("MHHDR_RESERVED", 24, 8, "integer"),
    "mh checksum": ("MHHDR_CHECKSUM", 32, 16, "integer"),
}
# Slots preceding the first address remain reachable through index zero
# and uint8_t narrowing in exthdr_expr_alloc.
_ROUTING_TEMPLATES = {
    "rt0": (2, (
        None, ("RT0HDR_RESERVED", 32, 8, "integer"),
        ("RT0HDR_ADDR_1", 64, 128, "ipv6_addr"),
        ("RT0HDR_ADDR_1 + 1", 192, 128, "ipv6_addr"),
    )),
    "srh": (4, (
        None, _EXTHDR_FIELDS["srh last-entry"], _EXTHDR_FIELDS["srh flags"],
        _EXTHDR_FIELDS["srh tag"], ("RT4HDR_SID_1", 64, 128, "ipv6_addr"),
        ("RT4HDR_SID_1 + 1", 192, 128, "ipv6_addr"),
    )),
}
_IP_OPTION_FIELDS = {
    "type": ("IPOPT_FIELD_TYPE", 0, 8, "integer"),
    "length": ("IPOPT_FIELD_LENGTH", 8, 8, "integer"),
    "value": ("IPOPT_FIELD_VALUE", 16, 16, "integer"),
    "ptr": ("IPOPT_FIELD_PTR", 16, 8, "integer"),
    "addr": ("IPOPT_FIELD_ADDR_0", 24, 32, "ipv4_addr"),
}
# tcpopt_expr_alloc and tcpopt_init_raw use these internal kind and field
# indices. SACK1-3 are out-of-band aliases that select later SACK pairs.
_TCP_OPTION_KINDS = {
    "ECHO": 8, "EOL": 0, "FASTOPEN": 34, "MD5SIG": 19, "MPTCP": 30,
    "MSS": 2, "NOP": 1, "SACK_PERM": 4, "TIMESTAMP": 8, "WINDOW": 3,
    "SACK": 5, "SACK0": 5, "SACK1": 256, "SACK2": 257, "SACK3": 258,
}
_TCP_OPTION_FIELD_INDEX = {
    "LENGTH": 1, "SIZE": 2, "LEFT": 2, "RIGHT": 3, "COUNT": 2,
    "TSVAL": 2, "TSECR": 3, "SUBTYPE": 2,
}
# dccpopt_find_desc folds the wire option type into the descriptor that
# owns the shared 8-bit type template.
def _dccp_option_kind(kind):
    if 3 <= kind <= 31:
        return 3
    if 45 <= kind <= 127:
        return 45
    if kind >= 128:
        return 128
    return kind

_TCP_OPTION_COMMON_FIELDS = (
    ("TCPOPT_COMMON_KIND", 0, 8, "integer"),
    ("TCPOPT_COMMON_LENGTH", 8, 8, "integer"),
)
_TCP_OPTION_DESCRIPTORS = {
    0: (("TCPOPT_COMMON_KIND", 0, 8, "integer"),),
    1: (("TCPOPT_COMMON_KIND", 0, 8, "integer"),),
    2: (
        ("TCPOPT_MAXSEG_KIND", 0, 8, "integer"),
        ("TCPOPT_MAXSEG_LENGTH", 8, 8, "integer"),
        ("TCPOPT_MAXSEG_SIZE", 16, 16, "integer"),
    ),
    3: (
        ("TCPOPT_WINDOW_KIND", 0, 8, "integer"),
        ("TCPOPT_WINDOW_LENGTH", 8, 8, "integer"),
        ("TCPOPT_WINDOW_COUNT", 16, 8, "integer"),
    ),
    4: _TCP_OPTION_COMMON_FIELDS,
    5: (
        ("TCPOPT_SACK_KIND", 0, 8, "integer"),
        ("TCPOPT_SACK_LENGTH", 8, 8, "integer"),
        ("TCPOPT_SACK_LEFT", 16, 32, "integer"),
        ("TCPOPT_SACK_RIGHT", 48, 32, "integer"),
        ("TCPOPT_SACK_LEFT1", 80, 32, "integer"),
        ("TCPOPT_SACK_RIGHT1", 112, 32, "integer"),
        ("TCPOPT_SACK_LEFT2", 144, 32, "integer"),
        ("TCPOPT_SACK_RIGHT2", 176, 32, "integer"),
        ("TCPOPT_SACK_LEFT3", 208, 32, "integer"),
        ("TCPOPT_SACK_RIGHT3", 240, 32, "integer"),
    ),
    8: (
        ("TCPOPT_TS_KIND", 0, 8, "integer"),
        ("TCPOPT_TS_LENGTH", 8, 8, "integer"),
        ("TCPOPT_TS_TSVAL", 16, 32, "integer"),
        ("TCPOPT_TS_TSECR", 48, 32, "integer"),
    ),
    19: _TCP_OPTION_COMMON_FIELDS,
    30: (
        ("TCPOPT_MPTCP_KIND", 0, 8, "integer"),
        ("TCPOPT_MPTCP_LENGTH", 8, 8, "integer"),
        ("TCPOPT_MPTCP_SUBTYPE", 16, 4, "integer"),
    ),
    34: _TCP_OPTION_COMMON_FIELDS,
}
# sctp_chunk.h wire chunk types and per-chunk template field indices.
_SCTP_CHUNK_TYPES = {
    "DATA": 0, "INIT": 1, "INIT_ACK": 2, "SACK": 3,
    "HEARTBEAT": 4, "HEARTBEAT_ACK": 5, "ABORT": 6, "SHUTDOWN": 7,
    "SHUTDOWN_ACK": 8, "ERROR": 9, "COOKIE_ECHO": 10, "COOKIE_ACK": 11,
    "ECNE": 12, "CWR": 13, "SHUTDOWN_COMPLETE": 14,
    "ASCONF_ACK": 128, "FORWARD_TSN": 192, "ASCONF": 193,
}
_SCTP_CHUNK_COMMON_FIELDS = {"TYPE": 0, "FLAGS": 1, "LENGTH": 2}
_SCTP_CHUNK_DATA_FIELDS = {"TSN": 3, "STREAM": 4, "SSN": 5, "PPID": 6}
_SCTP_CHUNK_INIT_FIELDS = {
    "INIT_TAG": 3, "A_RWND": 4, "NUM_OSTREAMS": 5,
    "NUM_ISTREAMS": 6, "INIT_TSN": 7,
}
_SCTP_CHUNK_SACK_FIELDS = {
    "CUM_TSN_ACK": 3, "A_RWND": 4, "NUM_GACK_BLOCKS": 5,
    "NUM_DUP_TSNS": 6,
}
_SCTP_CHUNK_SPECIAL_FIELDS = {
    "CUM_TSN_ACK": 3, "LOWEST_TSN": 3, "SEQNO": 3, "NEW_CUM_TSN": 3,
}
_SCTP_CHUNK_COMMON_TEMPLATES = (
    ("SCTP_CHUNK_COMMON_TYPE", 0, 8, "integer"),
    ("SCTP_CHUNK_COMMON_FLAGS", 8, 8, "integer"),
    ("SCTP_CHUNK_COMMON_LENGTH", 16, 16, "integer"),
)
_SCTP_CHUNK_DATA_TEMPLATES = (
    ("SCTP_CHUNK_DATA_TSN", 32, 32, "integer"),
    ("SCTP_CHUNK_DATA_STREAM", 64, 16, "integer"),
    ("SCTP_CHUNK_DATA_SSN", 80, 16, "integer"),
    ("SCTP_CHUNK_DATA_PPID", 96, 32, "integer"),
)
_SCTP_CHUNK_INIT_TEMPLATES = (
    ("SCTP_CHUNK_INIT_TAG", 32, 32, "integer"),
    ("SCTP_CHUNK_INIT_RWND", 64, 32, "integer"),
    ("SCTP_CHUNK_INIT_OSTREAMS", 96, 16, "integer"),
    ("SCTP_CHUNK_INIT_ISTREAMS", 112, 16, "integer"),
    ("SCTP_CHUNK_INIT_TSN", 128, 32, "integer"),
)
_SCTP_CHUNK_SACK_TEMPLATES = (
    ("SCTP_CHUNK_SACK_CTSN_ACK", 32, 32, "integer"),
    ("SCTP_CHUNK_SACK_RWND", 64, 32, "integer"),
    ("SCTP_CHUNK_SACK_GACK_BLOCKS", 96, 16, "integer"),
    ("SCTP_CHUNK_SACK_DUP_TSNS", 112, 16, "integer"),
)
_SCTP_CHUNK_SHUTDOWN_TEMPLATES = _SCTP_CHUNK_COMMON_TEMPLATES + (
    ("SCTP_CHUNK_SHUTDOWN_CTSN_ACK", 32, 32, "integer"),
)
_SCTP_CHUNK_ECNE_CWR_TEMPLATES = _SCTP_CHUNK_COMMON_TEMPLATES + (
    ("SCTP_CHUNK_ECNE_CWR_MIN_TSN", 32, 32, "integer"),
)
_SCTP_CHUNK_ASCONF_TEMPLATES = _SCTP_CHUNK_COMMON_TEMPLATES + (
    ("SCTP_CHUNK_ASCONF_SEQNO", 32, 32, "integer"),
)
_SCTP_CHUNK_FORWARD_TSN_TEMPLATES = _SCTP_CHUNK_COMMON_TEMPLATES + (
    ("SCTP_CHUNK_FORWARD_TSN_NCTSN", 32, 32, "integer"),
)
_SCTP_CHUNK_TEMPLATES = {
    0: _SCTP_CHUNK_COMMON_TEMPLATES + _SCTP_CHUNK_DATA_TEMPLATES,
    1: _SCTP_CHUNK_COMMON_TEMPLATES + _SCTP_CHUNK_INIT_TEMPLATES,
    2: _SCTP_CHUNK_COMMON_TEMPLATES + _SCTP_CHUNK_INIT_TEMPLATES,
    3: _SCTP_CHUNK_COMMON_TEMPLATES + _SCTP_CHUNK_SACK_TEMPLATES,
    7: _SCTP_CHUNK_SHUTDOWN_TEMPLATES,
    12: _SCTP_CHUNK_ECNE_CWR_TEMPLATES,
    13: _SCTP_CHUNK_ECNE_CWR_TEMPLATES,
    128: _SCTP_CHUNK_ASCONF_TEMPLATES,
    192: _SCTP_CHUNK_FORWARD_TSN_TEMPLATES,
    193: _SCTP_CHUNK_ASCONF_TEMPLATES,
}
_NFT_EXTHDR_F_PRESENT = 1


# Linux nf_tables.h and nfnetlink_osf.h enum values.
_FIB_FLAGS = {"saddr": 1, "daddr": 2, "mark": 4, "iif": 8, "oif": 16}
_FIB_PRESENT = 32
_FIB_RESULTS = {"oif": 1, "oifname": 2, "type": 3, "check": 1}
_OSF_TTL = {"loose": 1, "skip": 2}
_Expression = (CoreExpression | Verdict | FibExpression | OsfExpression | MetaExpression
               | SocketExpression | TunnelExpression | NumgenExpression
               | XfrmExpression | RouteExpression | CtExpression | RawPayloadExpression
               | HeaderExpression | IpOptionExpression | TcpOptionExpression
               | DccpOptionExpression | SctpChunkExpression)

_MAX_EXPR_LEN_BITS = 512
_PAYLOAD_BASES = {
    "ll": "PROTO_BASE_LL_HDR", "nh": "PROTO_BASE_NETWORK_HDR",
    "th": "PROTO_BASE_TRANSPORT_HDR", "ih": "PROTO_BASE_INNER_HDR",
}

# IPPROTO_* values used by primary_rhs_expr. REDIRECT is an ICMP type.
_RHS_PROTOCOLS = {
    "TCP": 6, "UDP": 17, "UDPLITE": 136, "ESP": 50, "AH": 51,
    "ICMP": 1, "IGMP": 2, "ICMP6": 58, "GRE": 47, "COMP": 108,
    "DCCP": 33, "SCTP": 132,
}

_NF_PROTOCOLS = {"IP": "NFPROTO_IPV4", "IP6": "NFPROTO_IPV6"}
_ROUTE_KEYS = {
    "CLASSID": "NFT_RT_CLASSID", "NEXTHOP": "NFT_RT_NEXTHOP4",
    "MTU": "NFT_RT_TCPMSS", "IPSEC": "NFT_RT_XFRM",
}
_CT_SUFFIX = {
    "SADDR": "SRC", "DADDR": "DST", "LABEL": "LABELS",
    "EVENT": "EVENTMASK", "PACKETS": "PKTS",
}

# Scanner token names usually match their NFT_META_* suffixes.
_META_SUFFIX = {
    "LENGTH": "LEN", "RANDOM": "PRANDOM", "IBRPVID": "BRI_IIFPVID",
    "IBRVPROTO": "BRI_IIFVPROTO", "BROUTE": "BRI_BROUTE", "BRIFHWADDR": "BRI_IIFHWADDR",
    "IBRIDGENAME": "BRI_IIFNAME", "OBRIDGENAME": "BRI_OIFNAME", "IPSEC": "SECPATH",
    "TIME": "TIME_NS", "DAY": "TIME_DAY", "HOUR": "TIME_HOUR",
}
_META_ALIASES = {"ibriport": "ibrname", "obriport": "obrname", "secpath": "ipsec"}
_META_BITS = {
    "length": 32, "random": 32, "secmark": 32, "ibrpvid": 16, "broute": 1,
    "ibrhwaddr": 48, "nftrace": 1, "cpu": 32, "cgroup": 32, "ipsec": 8,
}
_META_BIG_ENDIAN = {"protocol", "random", "ibrvproto", "ibrhwaddr"}


def _meta_token(key):
    if key.data == "meta_key":
        key, = key.children
    return key.children[0]


def _meta_key(token):
    return "NFT_META_" + _META_SUFFIX.get(token.type, token.type)


# NF_ACCEPT, NF_DROP and the internal nftables control-flow verdicts.
_VERDICTS = {"accept": 1, "drop": 0, "continue": -1, "jump": -3, "goto": -4, "return": -5}


@dataclass(frozen=True)
class BaseChainHook:
    chain: str
    chain_type: str
    name: str
    devices: tuple[str | Variable, ...] | None
    priority: int | str | Variable
    span: SourceSpan
    type_span: SourceSpan
    hook_span: SourceSpan
    priority_span: SourceSpan


@dataclass(frozen=True)
class FlowtablePriority:
    flowtable: str
    priority: int | str | Variable
    span: SourceSpan


@dataclass(frozen=True)
class Declaration:
    family: str
    table: str
    value: ObjectDecl | BaseChainHook | FlowtablePriority | ChainPolicy | DeviceList | CollectionType
    command: str


@dataclass(frozen=True)
class BinaryExpression:
    op: str
    left: _Value
    right: _Value
    span: SourceSpan
    operator_span: SourceSpan


@dataclass(frozen=True)
class ConcatExpression:
    parts: tuple[_Value, ...]
    span: SourceSpan
    dot_spans: tuple[SourceSpan, ...]
    part_spans: tuple[SourceSpan, ...]


@dataclass(frozen=True)
class PrefixExpression:
    prefix: _Value
    prefix_len: int
    span: SourceSpan
    length_span: SourceSpan


@dataclass(frozen=True)
class RangeExpression:
    left: _Value
    right: _Value
    span: SourceSpan


@dataclass(frozen=True)
class SymbolRangeExpression(RangeExpression):
    """RHS symbol endpoints await contextual resolution as a pair."""

    left: CoreExpression
    right: CoreExpression


@dataclass(frozen=True)
class MapExpression:
    key: _Value
    mappings: _Value
    span: SourceSpan


@dataclass(frozen=True)
class MappingExpression:
    """One key : value pair, distinct from a map lookup."""

    key: _Value
    value: _Value
    span: SourceSpan


@dataclass(frozen=True)
class SetElementExpression:
    key: _Value
    span: SourceSpan
    key_span: SourceSpan
    options: Tree | None = None
    stateful: tuple[_Stateful, ...] = ()
    timeout: int = 0
    expiration: int = 0
    comment: str | None = None
    comment_span: SourceSpan | None = None


@dataclass(frozen=True)
class SetExpression:
    elements: tuple[SetElementExpression, ...]
    span: SourceSpan
    data = "set_expr"  # Preserve the production tag on inline map operands.


@dataclass(frozen=True)
class ListExpression:
    items: tuple[_Value, ...]
    span: SourceSpan
    comma_spans: tuple[SourceSpan, ...]

    def as_bitmask(self):
        # list_expr_to_binop puts each subsequent item on the left.
        first, second, *rest = self.items
        value = BinaryExpression("OP_OR", first, second, self.span, self.comma_spans[0])
        for item, comma in zip(rest, self.comma_spans[1:], strict=True):
            value = BinaryExpression("OP_OR", item, value, self.span, comma)
        return value


@dataclass(frozen=True)
class HashExpression:
    type: str
    modulus: int
    seed_set: bool
    seed: int
    offset: int
    expr: _Value | None
    span: SourceSpan
    datatype: str = "integer"



_Value = (_Expression | BinaryExpression | ConcatExpression | PrefixExpression
          | RangeExpression | MapExpression | MappingExpression | SetExpression | ListExpression | HashExpression | Tree)


@dataclass(frozen=True)
class MatchExpression:
    left: _Value
    op: str
    right: _Value
    span: SourceSpan
    operator_span: SourceSpan | None
    expression_span: SourceSpan


@dataclass(frozen=True, kw_only=True)
class VerdictMapEntry(SetElementExpression):
    verdict: Verdict
    element_tokens: tuple[str, ...]


@dataclass(frozen=True)
class VerdictMapSet:
    entries: tuple[VerdictMapEntry, ...]
    span: SourceSpan


@dataclass(frozen=True)
class VerdictMapExpression:
    key_tokens: tuple[str, ...]
    key_span: SourceSpan
    mapping_tokens: tuple[str, ...]
    mapping_span: SourceSpan
    span: SourceSpan
    key: _Value
    mappings: VerdictMapSet | CoreExpression


_BINARY_OPS = {
    "LSHIFT": "OP_LSHIFT", "RSHIFT": "OP_RSHIFT", "AMPERSAND": "OP_AND",
    "CARET": "OP_XOR", "PIPE": "OP_OR",
}


@dataclass(frozen=True)
class TimeSpec:
    milliseconds: int
    span: SourceSpan


@dataclass(frozen=True)
class CounterStatement:
    packets: int
    bytes: int
    span: SourceSpan


@dataclass(frozen=True)
class LastStatement:
    used: int  # milliseconds
    set: bool
    span: SourceSpan


@dataclass(frozen=True)
class ConnlimitStatement:
    count: int
    flags: int
    span: SourceSpan


@dataclass(frozen=True)
class QuotaStatement:
    bytes: int
    used: int
    flags: int
    span: SourceSpan


class LimitType(IntEnum):
    NFT_LIMIT_PKTS = 0
    NFT_LIMIT_PKT_BYTES = 1


@dataclass(frozen=True)
class LimitStatement:
    rate: int
    unit: int  # seconds
    burst: int
    type: LimitType
    flags: int
    rate_byte_scale: int | None
    burst_byte_scale: int | None
    span: SourceSpan


_Stateful = CounterStatement | LastStatement | ConnlimitStatement | QuotaStatement | LimitStatement
_LIMIT_SECONDS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400, "week": 604800}
_BYTE_SCALES = {"bytes": 1, "kbytes": 1024, "mbytes": 1024 * 1024}
_TIME_UNITS = {
    "d": ("Day", 86400000), "h": ("Hour", 3600000), "m": ("Minute", 60000),
    "s": ("Second", 1000), "ms": ("Millisecond", 1),
}
_STATEFUL_NODES = {
    "counter_stmt", "last_stmt", "connlimit_stmt", "quota_stmt", "limit_stmt",
    "quota_config", "limit_config",
}


@dataclass(frozen=True)
class LogStatement:
    span: SourceSpan
    prefix: str | None = None
    group: int = 0
    snaplen: int = 0
    qthreshold: int = 0
    level: int = 0
    flags: int = 0
    logflags: int = 0


@dataclass(frozen=True)
class RejectStatement:
    span: SourceSpan
    type: int
    family: int = 0
    icmp_code: int = 0
    expr: CoreExpression | None = None


_LOG_LEVELS = ("emerg", "alert", "crit", "err", "warn", "notice", "info", "debug", "audit")
_LOG_OPTIONS = {"prefix": 1, "snaplen": 2, "group": 4, "qthreshold": 8, "level": 16}
_LOG_FLAGS = {"ip": 0x04, "skuid": 0x08, "ether": 0x20, "all": 0x2f}
_LOG_TCP_FLAGS = {"sequence": 1, "options": 2}
# nft_reject_types, NFPROTO family, and the parser's code datatype.
_REJECT_CODES = {
    "icmp": (0, 2, "icmp_code"),
    "icmpv6": (0, 10, "icmpv6_code"),
    "icmpx": (2, 0, "icmpx_code"),
}


@dataclass(frozen=True)
class MetaStatement:
    kind: str
    span: SourceSpan
    key: str | None = None
    value: _Value | None = None
    object_type: str | None = None
    flowtable: str | None = None


@dataclass(frozen=True)
class CtStatement:
    kind: str
    key: str
    direction: int
    value: _Value
    span: SourceSpan
    object_type: str | None = None


@dataclass(frozen=True)
class PayloadStatement:
    kind: str
    target: _Value
    value: _Value
    span: SourceSpan


# nft_nat_etypes, nf_nat.h range flags and statement.h type flags.
_NAT_TYPES = {"snat": 0, "dnat": 1, "masquerade": 2, "redirect": 3}
_NAT_FLAGS = {"RANDOM": 4, "PERSISTENT": 8, "FULLY_RANDOM": 16}
_NAT_NETMAP = 64
_NAT_PREFIX = 2
_NAT_CONCAT = 4


@dataclass(frozen=True)
class NatStatement:
    type: int
    family: int
    addr: _Value | None
    proto: _Value | None
    flags: int
    type_flags: int
    span: SourceSpan


@dataclass(frozen=True)
class TproxyStatement:
    family: int
    addr: _Value | None
    port: _Value | None
    span: SourceSpan


# nf_synproxy.h and nf_tables.h option masks.
_SYNPROXY_FLAGS = {"MSS": 1, "WSCALE": 2, "SACK_PERM": 4, "TIMESTAMP": 8}
_QUEUE_FLAGS = {"BYPASS": 1, "FANOUT": 2}


@dataclass(frozen=True)
class SynproxyStatement:
    mss: int
    wscale: int
    flags: int
    span: SourceSpan


@dataclass(frozen=True)
class DupStatement:
    to: _Value
    dev: _Value | None
    span: SourceSpan


@dataclass(frozen=True)
class FwdStatement:
    family: int
    addr: _Value | None
    dev: _Value
    span: SourceSpan


@dataclass(frozen=True)
class OptstripStatement:
    expr: TcpOptionExpression
    span: SourceSpan


@dataclass(frozen=True)
class QueueStatement:
    queue: _Value | None
    flags: int
    span: SourceSpan


_OBJECT_REFERENCES = {
    "counter": "NFT_OBJECT_COUNTER", "limit": "NFT_OBJECT_LIMIT",
    "quota": "NFT_OBJECT_QUOTA", "synproxy": "NFT_OBJECT_SYNPROXY",
    "tunnel": "NFT_OBJECT_TUNNEL", "timeout": "NFT_OBJECT_CT_TIMEOUT",
    "expectation": "NFT_OBJECT_CT_EXPECT", "count": "NFT_OBJECT_CONNLIMIT",
}


@dataclass(frozen=True)
class ObjectReferenceStatement:
    object_type: str
    expr: _Value
    span: SourceSpan


@dataclass(frozen=True)
class ChainStatement:
    chain_id: int
    expr: Verdict
    rules: tuple[ModularRule, ...]
    block_span: SourceSpan
    span: SourceSpan


# enum nft_dynset_ops in nf_tables.h
_DYNSET_OPS = {"ADD": 0, "UPDATE": 1, "DELETE": 2}


@dataclass(frozen=True)
class DynamicSetStatement:
    op: int
    set: _Value
    key: SetElementExpression
    data: SetElementExpression | None
    stateful: tuple[_Stateful, ...]
    span: SourceSpan


@dataclass(frozen=True)
class MeterStatement:
    name: str
    size: int
    key: SetElementExpression
    stmt: RuleStatement
    span: SourceSpan


@dataclass(frozen=True)
class RuleStatement:
    kind: str
    tokens: tuple[str, ...]
    span: SourceSpan
    rules: tuple[ModularRule, ...] = ()
    inner: RuleStatement | None = None
    operands: tuple[Operand, ...] = ()
    expressions: tuple[_Expression, ...] = ()
    meta_key: str | None = None
    ct_key: str | None = None
    ct_direction: int | None = None
    verdict: Verdict | VerdictMapExpression | None = None
    stateful: _Stateful | None = None
    log: LogStatement | None = None
    reject: RejectStatement | None = None
    statement_values: tuple[_Value, ...] = ()
    match: MatchExpression | None = None
    meta: MetaStatement | None = None
    ct: CtStatement | None = None
    payload: PayloadStatement | None = None
    nat: NatStatement | None = None
    tproxy: TproxyStatement | None = None
    synproxy: SynproxyStatement | None = None
    dup: DupStatement | None = None
    fwd: FwdStatement | None = None
    queue: QueueStatement | None = None
    optstrip: OptstripStatement | None = None
    objref: ObjectReferenceStatement | None = None
    chain: ChainStatement | None = None
    stateful_list: tuple[_Stateful, ...] = ()
    dynamic: DynamicSetStatement | None = None
    meter: MeterStatement | None = None


@dataclass(slots=True)
class ModularRule(Rule):
    """An emitter-compatible rule. Anonymous chains have no chain name."""

    family: str
    table: str
    chain: str | None
    command: str
    statements: tuple[RuleStatement, ...]
    comment: str | None
    comment_span: SourceSpan | None

    @property
    def num_stmts(self) -> int:
        return len(self.statements)


@dataclass(frozen=True)
class CommandHandle:
    family: str
    table: str | None
    name: str | None
    span: SourceSpan
    handle: int | None = None
    position: int | None = None
    index: int | None = None
    selector_span: SourceSpan | None = None


@dataclass(frozen=True)
class CommandBlock:
    handle: CommandHandle
    body: Tree
    members: tuple[Declaration | ModularRule, ...]
    span: SourceSpan


@dataclass(frozen=True)
class ModularCommand:
    verb: str
    body: Tree
    tokens: tuple[str, ...]
    span: SourceSpan
    expression: _Value | None = None
    object_type: str | None = None
    handle: CommandHandle | None = None
    payload: CommandBlock | ObjectDecl | ModularRule | SetExpression | CoreExpression | None = None
    allocation_span: SourceSpan | None = None


def _element_target(command):
    if command.verb in {"add", "create"} and isinstance(command.payload, SetExpression):
        handle = command.handle
        return command.verb, handle.family, handle.table, handle.name
    return None


@dataclass(frozen=True)
class ModularResult:
    tree: Tree
    declarations: tuple[Declaration, ...]
    rules: tuple[ModularRule, ...] = ()
    variables: tuple[Variable, ...] = ()
    expressions: tuple[_Expression, ...] = ()
    commands: tuple[ModularCommand, ...] = ()
    set_blocks: tuple[Tree | Variable, ...] = ()
    time_specs: tuple[TimeSpec, ...] = ()
    stateful: tuple[_Stateful, ...] = ()
    set_expressions: tuple[SetExpression, ...] = ()
    initializer_values: tuple[_Value, ...] = ()
    hashes: tuple[HashExpression, ...] = ()

    @property
    def effective_commands(self):
        """Merge adjacent literal elements with the same operation and target."""
        commands = []
        for target, group in groupby(self.commands, _element_target):
            if target is None:
                commands.extend(group)
                continue
            first = next(group)
            elements = list(first.payload.elements)
            for entry in group:
                elements.extend(entry.payload.elements)
            if len(elements) != len(first.payload.elements):
                first = replace(first, payload=replace(first.payload, elements=tuple(elements)))
            commands.append(first)
        return tuple(commands)


_KINDS = {
    "ct_expect": "ct expectation", "connlimit": "ct count", "limit": "limit",
    "secmark": "secmark", "synproxy": "synproxy",
}
_HOOK_NAMES = frozenset().union(*_HOOKS.values())

# Preserve native representation when known. Do not assign a machine
# byte order to a string or an opaque type.
_BYTEORDER = {
    **dict.fromkeys(("ipv4_addr", "ipv6_addr", "ether_addr", "ether_type", "inet_service",
                     "arp_op", "dscp", "ecn"), "big"),
    **dict.fromkeys(("mark", "tc_handle", "time", "uid", "gid", "iface_index",
                     "realm", "ct_state", "ct_status"), "host"),
}
_VARIABLE_TYPES = {
    "policy_expr": "policy", "extended_prio_spec": "integer",
    "flowtable_expr_member": "ifname", "flowtable_expr": "ifname",
    "dev_spec": "ifname", "queue_expr": "integer", "queue_stmt_expr_simple": "integer",
}


def _tokens(node):
    # A command may contain thousands of left-recursive block rows.
    tokens = []
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, Tree):
            stack.extend(reversed(item.children))
        else:
            tokens.append(str(item))
    return tokens


def _text(node):
    """Bison identifier/string values. Only QUOTED_STRING loses delimiters."""
    token, = node.children
    return str(token)[1:-1] if token.type == "QUOTED_STRING" else str(token)


def _members(block):
    """Unwind the left-recursive block spine once, skipping its empty seed."""
    rows = []
    while block.children:
        block, *row = block.children
        rows.append(row)
    return reversed(rows)


def _child(row, *names):
    return next((v for v in row if isinstance(v, Tree) and v.data in names), None)


def _lines(tree):
    """The numbered input spine is right-recursive, with an optional EOF command."""
    while tree.children:
        yield tree.children[0]
        if len(tree.children) == 1:
            break
        tree = tree.children[1]


def _fragment(text, scope):
    if scope == "input":
        return build_parser().parse(text)
    return build_parser(blocks=True).parse(text, start=scope)


class _ModularIncludes(IncludeResolver):
    """Splice whole rows into the numbered grammar's recursive lists."""

    def __init__(self, include_paths, max_depth):
        super().__init__(_fragment, include_paths, max_depth)
        self.token_sources = {}

    def _expand(self, tree, source_name, active, depth):
        # Record provenance before joining spines from different files.
        for node in tree.iter_subtrees_topdown():
            node.meta.source_name = source_name
            for child in node.children:
                if isinstance(child, Token):
                    self.token_sources[id(child)] = source_name
        self._expand_scope(tree, source_name, active, depth)

    def _expand_scope(self, node, source_name, active, depth):
        top = node.data == "input"
        rows = []
        entries = ([line] for line in _lines(node)) if top else _members(node)
        for row in entries:
            item = row[0]
            if top and item.data == "line":
                item = item.children[0]
            if (isinstance(item, Tree) and item.data == "common_block"
                    and item.children[0].type == "INCLUDE"):
                for fragment in self._fragments(item, node.data, source_name, active, depth):
                    if top:
                        rows.extend([line] for line in _lines(fragment))
                    else:
                        rows.extend(_members(fragment))
                continue
            rows.append(row)
            # Only recurse at block boundaries, never once per list member.
            stack = list(reversed(row))
            while stack:
                child = stack.pop()
                if isinstance(child, Tree):
                    if child.data in _INCLUDE_SCOPES:
                        self._expand_scope(child, source_name, active, depth)
                    else:
                        stack.extend(reversed(child.children))

        spine = Tree(node.data, [])
        for row in reversed(rows) if top else rows:
            if top and row[0].data == "base_cmd":
                children = row  # EOF command has no following input.
            else:
                children = [*row, spine] if top else [spine, *row]
            spine = Tree(node.data, children, node.meta)
        node.children = spine.children


class _Actions:
    def __init__(self, source):
        self.source = source
        self.anonymous_chain_count = 0
        self.token_sources = {}
        self.variables: dict[int, Variable] = {}
        self.initializers: dict[int, CoreExpression] = {}
        self.time_specs: dict[int, TimeSpec] = {}
        self.stateful: dict[int, _Stateful] = {}
        self.logs: dict[int, LogStatement] = {}
        self.rejects: dict[int, RejectStatement] = {}

    def span(self, node, end=None):
        start = node.meta if isinstance(node, Tree) else node
        last = start if end is None else (end.meta if isinstance(end, Tree) else end)
        source = getattr(start, "source_name", self.token_sources.get(id(node), self.source))
        return SourceSpan(start.line, start.column, last.end_line, last.end_column, source)

    def bind(self, tree):
        """Visit in source order. Bind a definition only after its initializer."""
        scopes = ChainMap()
        stack = [(tree, None, False)]
        while stack:
            node, parent, leaving = stack.pop()
            kind = node.data
            # Each left-recursive block spine represents a single scope.
            opens = kind in {"table_block", "chain_block", "subchain_block"} and kind != parent
            if leaving:
                if opens:
                    scopes = scopes.parents
                elif kind == "common_block":
                    self.directive(node, scopes)
                continue
            if opens:
                scopes = scopes.new_child()
            if opens or kind == "common_block":
                stack.append((node, parent, True))
            if kind == "xt_stmt":
                raise SemanticError(
                    "unsupported xtables compat expression, use iptables-nft with this ruleset",
                    self.span(node),
                )
            if kind == "synproxy_wscale":
                scale = node.children[1]
                if self.number(scale) > 14:
                    raise SemanticError("wscale must be in range 0-14", self.span(scale))
            elif kind == "log_stmt":
                self.logs[id(node)] = self.log_statement(node, scopes)
            elif kind == "set_elem_expr_option" and node.children[0].type == "TIMEOUT":
                # The numbered grammar uses time_spec for set_elem_time_spec.
                # Only an element timeout permits NFT_NEVER_TIMEOUT.
                spec = node.children[1]
                if spec.children[0] == "never":
                    self.time_specs[id(spec)] = TimeSpec(2**64 - 1, self.span(spec))
            elif kind == "time_spec" and id(node) not in self.time_specs:
                self.time_specs[id(node)] = self.time_spec(node)
            elif kind == "variable_expr":
                self.reference(node, parent, scopes)
            elif kind == "comment_spec" or (
                kind in {"set_elem_expr_option", "set_elem_option"} and node.children[0].type == "COMMENT"
            ):
                value = node.children[1]
                if len(_text(value).encode("utf-8")) > _COMMENT_MAX_BYTES:
                    raise SemanticError(
                        f"comment too long, {_COMMENT_MAX_BYTES} bytes maximum allowed", self.span(value)
                    )
            stack.extend((child, kind, False) for child in reversed(node.children)
                         if isinstance(child, Tree))

    def directive(self, node, scopes):
        verb, ident = node.children[:2]
        if verb.type == "INCLUDE":
            return  # Include expansion belongs to the command layer.
        name = _text(ident)
        local = scopes.maps[0]
        if verb.type == "UNDEFINE":
            if name not in local:
                raise SemanticError(f"undefined symbol '{name}'", self.span(ident))
            del local[name]
            return
        if verb.type == "DEFINE" and name in scopes:
            raise SemanticError(f"redefinition of symbol '{name}'", self.span(ident))
        initializer = _child(node.children, "initializer_expr")
        first = initializer.children[0]
        if isinstance(first, Tree):
            value = first  # Forward rhs_expr and list_rhs_expr unchanged.
        else:
            if first.type == "LBRACE":
                value = CoreExpression("set", (), self.span(initializer))
            else:
                # Bison assigns the negated uint64_t token to an int32_t.
                raw = -self.number(initializer.children[1])
                signed = (raw + (1 << 31)) % (1 << 32) - (1 << 31)
                value = CoreExpression("constant", signed, self.span(initializer), "integer", 32, "host")
            self.initializers[id(initializer)] = value
        local[name] = VariableDefinition(name, tuple(_tokens(initializer)), self.span(ident), value)

    def lookup_definition(self, name, ident, scopes):
        if name not in scopes:
            message = f"unknown identifier '{name}'"
            matches = get_close_matches(name, scopes, n=1)
            if matches:
                message += f"; did you mean identifier '{matches[0]}'?"
            raise SemanticError(message, self.span(ident))
        return scopes[name]

    def reference(self, node, parent, scopes):
        ident = node.children[1]
        name = _text(ident)
        definition = self.lookup_definition(name, ident, scopes)
        datatype = _VARIABLE_TYPES.get(parent)
        self.variables[id(node)] = Variable(name, datatype, self.span(node), definition)

    def log_prefix(self, string, scopes):
        def expand(match):
            definition = self.lookup_definition(match.group(1), string, scopes)
            # Follow aliases through their original bindings, even after a redefine.
            while len(definition.tokens) == 2 and definition.tokens[0] == "$":
                ref = next(definition.initializer.find_data("variable_expr"))
                definition = self.variables[id(ref)].definition
            if isinstance(definition.initializer, CoreExpression):
                if definition.initializer.kind == "constant":
                    return str(definition.initializer.value)
            elif len(definition.tokens) == 1:
                token = next(definition.initializer.scan_values(lambda item: isinstance(item, Token)))
                if token.type == "NUM":
                    return str(self.number(token))
                return str(token)[1:-1] if token.type == "QUOTED_STRING" else str(token)
            raise SemanticError("log prefix requires a scalar identifier", self.span(string))

        # str_preprocess leaves dollar signs followed by a digit literal.
        return re.sub(r"[$](?![0-9])([A-Za-z0-9_]*)", expand, _text(string))

    def log_statement(self, node, scopes):
        options = {}
        flags = logflags = 0
        for arg in node.children[1:]:
            keyword, value = arg.children
            name = str(keyword)
            if name == "flags":
                flag, *rest = value.children
                if flag.type == "TCP":
                    for item in rest[0].children:
                        if isinstance(item, Tree):
                            logflags |= _LOG_TCP_FLAGS[str(item.children[0])]
                else:
                    logflags |= _LOG_FLAGS[str(flag)]
                continue
            if name == "prefix":
                options[name] = self.log_prefix(value, scopes)
            elif name == "level":
                options[name] = _LOG_LEVELS.index(str(value.children[0]))
            else:
                if name == "queue-threshold":
                    name = "qthreshold"
                options[name] = self.number(value) & (0xffffffff if name == "snaplen" else 0xffff)
            flags |= _LOG_OPTIONS[name]
        return LogStatement(self.span(node), flags=flags, logflags=logflags, **options)

    def reject_statement(self, node):
        span = self.span(node)
        opts = _child(node.children, "reject_opts")
        if opts is None:
            return RejectStatement(span, type=-1, icmp_code=-1)
        protocol = str(opts.children[1])
        if protocol == "tcp":
            return RejectStatement(span, type=1)
        kind, family, datatype = _REJECT_CODES[protocol]
        operand = self.operand(opts.children[-1].children[0])
        expr = CoreExpression("symbol", str(operand.value), operand.span, datatype, 8, "big")
        return RejectStatement(span, type=kind, family=family, expr=expr)

    def meta(self, node):
        token = _meta_token(node.children[-1])
        spelling = str(token)
        name = _META_ALIASES.get(spelling, spelling)
        term = DatatypeTerm("meta_expr", ("meta", name))
        datatype = ("ether_addr" if name == "ibrhwaddr" else
                    resolve_datatype(term, "typeof", None, map_value=False))
        bits = 128 if datatype == "ifname" else _META_BITS.get(name, datatype_width(datatype))
        order = "big" if name in _META_BIG_ENDIAN else "host"
        return MetaExpression(_meta_key(token), spelling, len(node.children) == 2,
                              datatype, bits, order, self.span(node))

    def fib(self, node):
        _, fields, result = node.children
        flags = 0
        for field in fields.iter_subtrees_topdown():
            if field.data == "fib_flag":
                flags |= _FIB_FLAGS[str(field.children[0])]
        address_mask = _FIB_FLAGS["saddr"] | _FIB_FLAGS["daddr"]
        addresses = flags & address_mask
        if not addresses:
            raise SemanticError("fib: need either saddr or daddr", self.span(fields))
        if addresses == address_mask:
            raise SemanticError("fib: saddr and daddr are mutually exclusive", self.span(fields))
        if flags & _FIB_FLAGS["iif"] and flags & _FIB_FLAGS["oif"]:
            raise SemanticError("fib: iif and oif are mutually exclusive", self.span(fields))
        key = str(result.children[0])
        if key == "check":
            flags |= _FIB_PRESENT
        datatype = resolve_datatype(DatatypeTerm("fib_expr", (key,)), "typeof", None, map_value=False)
        return FibExpression(flags, _FIB_RESULTS[key], datatype, self.span(node))

    def socket(self, node):
        if len(node.children) == 2:
            key, = node.children[1].children
            level = 0
        else:
            _, key, _, number = node.children
            level = self.number(number) & 0xffffffff
        term = DatatypeTerm("socket_expr", ("socket", str(key)))
        datatype = resolve_datatype(term, "typeof", None, map_value=False)
        return SocketExpression("NFT_SOCKET_" + key.type, level, datatype, self.span(node))

    def offset(self, node):
        return self.number(node.children[1]) if node.children else 0

    def numgen(self, node):
        _, kind, _, modulus, offset = node.children
        mode = "NFT_NG_INCREMENTAL" if kind.children[0].type == "INC" else "NFT_NG_RANDOM"
        # The scanner accepts uint64_t. numgen_expr_alloc takes two uint32_t arguments.
        return NumgenExpression(mode, self.number(modulus) & 0xffffffff,
                                self.offset(offset) & 0xffffffff, self.span(node))

    def xfrm(self, node):
        _, direction, index, *rest = node.children
        spnum = self.number(index.children[1]) if index.children else 0
        if spnum > 255:
            raise SemanticError("value too large", self.span(index))
        key = rest[-1].children[0].type
        protocol = None
        datatype = "integer"
        if len(rest) == 2:
            protocol = _NF_PROTOCOLS[rest[0].children[0].type]
            ipv6 = protocol == "NFPROTO_IPV6"
            key += "_IP6" if ipv6 else "_IP4"
            datatype = "ipv6_addr" if ipv6 else "ipv4_addr"
        policy = {"IN": 0, "OUT": 1}[direction.children[0].type]
        return XfrmExpression("NFT_XFRM_KEY_" + key, policy, spnum, protocol, datatype, self.span(node))

    def route(self, node):
        proto = _child(node.children, "nf_key_proto")
        protocol = _NF_PROTOCOLS[proto.children[0].type] if proto is not None else None
        key = _ROUTE_KEYS[node.children[-1].children[0].type]
        if protocol == "NFPROTO_IPV6" and key == "NFT_RT_NEXTHOP4":
            key = "NFT_RT_NEXTHOP6"
        term = DatatypeTerm("rt_typeof_expr", tuple(_tokens(node)))
        datatype = resolve_datatype(term, "typeof", None, map_value=False)
        return RouteExpression(key, protocol, proto is None, datatype, self.span(node))

    @staticmethod
    def ct_key(node):
        # Both reads and assignments begin with CT, an optional direction
        # and a key. A statement's right-hand side is a separate expression.
        field = node.children[1]
        direction = -1
        if field.data == "ct_dir":
            direction = {"ORIGINAL": 0, "REPLY": 1}[field.children[0].type]
            field = node.children[2]
        token = field.children[-1]
        if isinstance(token, Tree):  # ct_key_dir_optional
            token, = token.children
        suffix = _CT_SUFFIX.get(token.type, token.type)
        if field.data == "ct_key_proto_field":
            suffix += "_" + field.children[0].type
        return "NFT_CT_" + suffix, direction

    def ct(self, node):
        key, direction = self.ct_key(node)
        term = DatatypeTerm("ct_expr", tuple(_tokens(node)))
        datatype = resolve_datatype(term, "typeof", None, map_value=False)
        return CtExpression(key, direction, datatype, self.span(node))

    def raw_length(self, node):
        token, = node.children
        bits = self.number(token)
        if bits > _MAX_EXPR_LEN_BITS:
            raise SemanticError(
                f"raw payload length {bits} exceeds upper limit of {_MAX_EXPR_LEN_BITS}",
                self.span(token),
            )
        if bits == 0:
            raise SemanticError("raw payload length cannot be 0", self.span(token))
        return bits

    def raw_payload(self, node):
        _, base, _, offset, _, length = node.children
        spelling, = _tokens(base)
        if spelling not in _PAYLOAD_BASES:
            raise SemanticError("unknown raw payload base", self.span(base))
        # payload_init_raw stores the offset as an unsigned int.
        start = self.number(offset) & 0xffffffff
        return RawPayloadExpression(_PAYLOAD_BASES[spelling], start, self.raw_length(length),
                                    self.span(node))

    def tcp_option_kind(self, node):
        while isinstance(node, Tree) and node.data in {
            "tcp_hdr_option_type", "tcp_hdr_option_sack", "optstrip_option_type",
        }:
            node, = node.children
        if node.type == "NUM":
            kind = self.number(node)
            if kind > 255:
                raise SemanticError("value too large", self.span(node))
            return kind
        return _TCP_OPTION_KINDS[node.type]

    def tcp_option_field_index(self, node):
        token = node if isinstance(node, Token) else next(node.scan_values(
            lambda item: isinstance(item, Token)))
        return _TCP_OPTION_FIELD_INDEX[token.type]

    @staticmethod
    def normalize_tcp_option(kind, field):
        if kind in {256, 257, 258}:
            pair = kind - 255
            kind = 5
            if field in {2, 3}:
                field += 2 * pair
        return kind, field

    def tcp_option_alloc(self, kind, field, node, flags=0):
        kind, field = self.normalize_tcp_option(kind, field)
        fields = _TCP_OPTION_DESCRIPTORS.get(kind)
        if fields is None:
            if kind > 255:
                raise SemanticError("Could not find a tcp option template", self.span(node.children[0]))
            if field in {0, 1}:
                key, offset, bits, datatype = _TCP_OPTION_COMMON_FIELDS[field]
            else:
                key, offset, bits, datatype = "TCPOPT_UNKNOWN", 0, 8, "integer"
        else:
            if field >= len(fields):
                raise SemanticError("Could not find a tcp option template", self.span(node.children[0]))
            key, offset, bits, datatype = fields[field]
        return TcpOptionExpression(kind, key, offset, bits, datatype, flags,
                                   self.span(node))

    def tcp_option(self, node):
        children = node.children
        if len(children) == 3:
            if children[2].data == "tcp_hdr_option_type":
                kind = self.tcp_option_kind(children[2])
                return self.tcp_option_alloc(kind, 0, node, _NFT_EXTHDR_F_PRESENT)
            kind_node, field_node = children[2].children
            kind = self.tcp_option_kind(kind_node)
            field = self.tcp_option_field_index(field_node)
            return self.tcp_option_alloc(kind, field, node)

        # TCP option @<type>,<offset>,<length> (tcpopt_init_raw).
        raw_kind = self.tcp_option_kind(children[3])
        initial = self.tcp_option_alloc(raw_kind, 0, node)
        offset_token = children[5]
        length_node = children[7]
        offset = self.number(offset_token) & 0xffffffff
        bits = self.raw_length(length_node)
        fields = _TCP_OPTION_DESCRIPTORS.get(raw_kind & 0xff)
        if fields is not None:
            match = next((item for item in fields if item[1] == offset and item[2] == bits), None)
            if match is not None:
                key, _, _, datatype = match
                return TcpOptionExpression(initial.kind, key, offset, bits, datatype, 0,
                                           self.span(node), is_raw=True)
        return TcpOptionExpression(initial.kind, "TCPOPT_UNKNOWN", offset, bits, "integer", 0,
                                   self.span(node), is_raw=True)

    def dccp_option(self, node):
        kind = self.number(node.children[2])
        if kind > 255:
            # Bison reports the first token of dccp_hdr_expr, not the number.
            raise SemanticError("value too large", self.span(node.children[0]))
        return DccpOptionExpression(kind, _dccp_option_kind(kind), "DCCPOPT_FIELD_TYPE",
                                    0, 8, "integer", _NFT_EXTHDR_F_PRESENT,
                                    self.span(node))

    @staticmethod
    def sctp_chunk_enum(node, values):
        token = node if isinstance(node, Token) else next(node.scan_values(
            lambda item: isinstance(item, Token)))
        return values[token.type]

    def sctp_chunk_type(self, node):
        return self.sctp_chunk_enum(node, _SCTP_CHUNK_TYPES)

    def sctp_chunk_common_field(self, node):
        return self.sctp_chunk_enum(node, _SCTP_CHUNK_COMMON_FIELDS)

    def sctp_chunk_data_field(self, node):
        return self.sctp_chunk_enum(node, _SCTP_CHUNK_DATA_FIELDS)

    def sctp_chunk_init_field(self, node):
        return self.sctp_chunk_enum(node, _SCTP_CHUNK_INIT_FIELDS)

    def sctp_chunk_sack_field(self, node):
        return self.sctp_chunk_enum(node, _SCTP_CHUNK_SACK_FIELDS)

    def sctp_chunk(self, node):
        alloc = next(node.find_data("sctp_chunk_alloc"))
        first, *rest = alloc.children
        if isinstance(first, Tree):
            chunk_type = self.sctp_chunk_type(first)
        else:
            chunk_type = _SCTP_CHUNK_TYPES[first.type]
        if rest:
            field_node, = rest
            if isinstance(field_node, Tree):
                field = getattr(self, field_node.data)(field_node)
            else:
                field = _SCTP_CHUNK_SPECIAL_FIELDS[field_node.type]
            flags = 0
        else:
            field = 0
            flags = _NFT_EXTHDR_F_PRESENT
        templates = _SCTP_CHUNK_TEMPLATES.get(chunk_type, _SCTP_CHUNK_COMMON_TEMPLATES)
        key, offset, bits, datatype = templates[field]
        return SctpChunkExpression(chunk_type, key, offset, bits, datatype,
                                   flags, self.span(node))

    def extension_header(self, node):
        tokens = tuple(_tokens(node))
        flags = 0
        if node.data == "exthdr_exists_expr":
            # exthdr_find_proto selects the generic descriptor and slot 1.
            protocol = "exthdr_" + tokens[1]
            template = _EXTHDR_FIELDS[tokens[1] + " nexthdr"]
            flags = _NFT_EXTHDR_F_PRESENT
        else:
            protocol = _HEADER_PROTOCOLS[node.data]
            if tokens[0] in _ROUTING_TEMPLATES and tokens[1] in {"addr", "sid"}:
                number = node.children[1].children[2]
                first, templates = _ROUTING_TEMPLATES[tokens[0]]
                slot = (first + self.number(number) - 1) & 0xff
                if not 0 < slot < len(templates):
                    label = "rt0 address" if tokens[0] == "rt0" else "srh sid"
                    raise SemanticError(f"unknown {label} index", self.span(number))
                template = templates[slot]
            else:
                template = _EXTHDR_FIELDS[" ".join(tokens)]
        return ExtensionHeaderExpression(protocol, *template, self.span(node),
                                         raw_type=_EXTHDR_TYPES[protocol], flags=flags)

    def header(self, node):
        protocol = _HEADER_PROTOCOLS[node.data]
        if protocol in _EXTHDR_TYPES:
            return self.extension_header(node)

        tokens = tuple(_tokens(node))
        if tokens[:2] == ("ip", "option"):
            option = tokens[2]
            field = tokens[3] if len(tokens) == 4 else "type"
            if (option == "ra" and field in {"ptr", "addr"}) or (option != "ra" and field == "value"):
                raise SemanticError("unknown ip option type/field", self.span(node.children[0]))
            key, offset, bits, datatype = _IP_OPTION_FIELDS[field]
            flags = _NFT_EXTHDR_F_PRESENT if field == "type" else 0
            return IpOptionExpression("IPOPT_" + option.upper(), key, offset, bits, datatype,
                                      flags, self.span(node))
        if tokens[:2] == ("tcp", "option"):
            return self.tcp_option(node)
        if tokens[:2] == ("dccp", "option"):
            return self.dccp_option(node)
        if tokens[:2] == ("sctp", "chunk"):
            return self.sctp_chunk(node)

        key, offset, bits = _HEADER_FIELDS[" ".join(tokens)]
        datatype = _HEADER_DATATYPES.get(key)
        if datatype is None:
            term = DatatypeTerm("payload_expr", tokens)
            datatype = resolve_datatype(term, "typeof", None, map_value=False)
        return HeaderExpression(protocol, key, offset, bits, datatype, self.span(node),
                                is_raw=node.data == "th_hdr_expr")

    def core_value(self, node):
        span = self.span(node)
        first = node.children[0]
        if node.data == "optstrip_stmt":
            # RESET selects the kind field without the option presence flag.
            return self.tcp_option_alloc(self.tcp_option_kind(node.children[-1]), 0, node)
        if node.data == "exthdr_exists_expr":
            return self.extension_header(node)
        if node.data in _HEADER_PROTOCOLS:
            return self.header(node)
        if node.data == "initializer_expr":
            return self.initializers.get(id(node))
        if node.data == "meta_expr":
            return self.meta(node)
        if node.data == "xfrm_expr":
            return self.xfrm(node)
        if node.data == "rt_expr":
            return self.route(node)
        if node.data == "ct_expr":
            return self.ct(node)
        if node.data == "payload_raw_expr":
            return self.raw_payload(node)
        if node.data == "socket_expr":
            return self.socket(node)
        if node.data == "tunnel_expr":
            key, = node.children[1].children
            datatype = "boolean" if key.type == "PATH" else "integer"
            return TunnelExpression("NFT_TUNNEL_" + key.type, datatype, span)
        if node.data == "numgen_expr":
            return self.numgen(node)
        if node.data == "fib_expr":
            return self.fib(node)
        if node.data == "osf_expr":
            _, ttl, field = node.children
            mode = _OSF_TTL[str(ttl.children[-1])] if ttl.children else 0
            return OsfExpression(mode, int(field.type == "HDRVERSION"), span)
        if node.data == "variable_expr":
            return CoreExpression("variable", self.variables[id(node)], span)
        if node.data == "chain_expr":
            if first.data == "variable_expr":
                return self.core_value(first)
            name = _text(first)
            return CoreExpression("constant", name, span, "string", len(name.encode()) * 8, "host")
        if node.data == "verdict_expr":
            name = str(first)
            target = self.core_value(node.children[1]) if len(node.children) > 1 else None
            return Verdict(name, _VERDICTS[name], target, span)
        if node.data == "protocol_value":
            if first.type == "REDIRECT":
                return CoreExpression("constant", 5, span, "icmp_type", 8, "host")
            return CoreExpression("constant", _RHS_PROTOCOLS[first.type], span, "inet_proto", 8, "host")
        if node.data == "boolean_expr":
            return CoreExpression("constant", first.children[0].type == "EXISTS", span,
                                  "boolean", 8, "host")
        if node.data == "set_ref_symbol_expr":
            return CoreExpression("set", _text(node.children[1]), span)
        if node.data == "integer_expr":
            # Bison defers typing until evaluation, using decimal spelling.
            return CoreExpression("symbol", str(self.number(first)), span)
        if node.data == "keyword_expr":
            return CoreExpression("symbol", str(first), span)
        if node.data == "symbol_expr" and first.data == "string":
            return CoreExpression("symbol", _text(first), span)
        return None

    def time_spec(self, node):
        token, = node.children
        span = self.span(token)
        # datatype.c time_parse: only a final "ms" is milliseconds.
        units = set()
        digits = ""
        total = 0
        for i, char in enumerate(token):
            if "0" <= char <= "9":
                if len(digits) == 8:
                    raise SemanticError("value too large", span)
                digits += char
                continue
            if char not in _TIME_UNITS:
                raise SemanticError("wrong time format", span)
            unit = "ms" if char == "m" and token[i:] == "ms" else char
            name, multiplier = _TIME_UNITS[unit]
            if unit in units:
                raise SemanticError(f"{name} has been specified twice", span)
            units.add(unit)
            total += int(digits or "0") * multiplier
            digits = ""
            if unit == "ms":
                break
        return TimeSpec(total if units else int(digits) * 1000, span)

    @staticmethod
    def byte_scale(unit):
        return _BYTE_SCALES[str(unit.children[0])]

    def byte_count(self, number, unit):
        return (self.number(number) * self.byte_scale(unit)) & 0xffffffffffffffff

    def stateful_value(self, node):
        children = node.children
        span = self.span(node)
        if node.data == "counter_stmt":
            counts = {"packets": 0, "bytes": 0}
            for arg in children[1:]:
                key, number = arg.children
                counts[str(key)] = self.number(number)
            return CounterStatement(counts["packets"], counts["bytes"], span)
        if node.data == "last_stmt":
            args = _child(children, "last_args")
            spec = _child(args.children, "time_spec") if args else None
            used = self.time_specs[id(spec)].milliseconds if spec else 0
            return LastStatement(used, spec is not None, span)
        if node.data == "connlimit_stmt":
            count = self.number(children[-1]) & 0xffffffff
            return ConnlimitStatement(count, int(children[-2].type == "OVER"), span)

        mode = _child(children, "quota_mode", "limit_mode")
        flags = int(mode is not None and mode.children[0].type == "OVER")
        if node.data in {"quota_stmt", "quota_config"}:
            number = next(c for c in children if isinstance(c, Token) and c.type == "NUM")
            total = self.byte_count(number, _child(children, "bytes_unit"))
            usage = _child(children, "quota_used")
            used = self.byte_count(*usage.children[1:]) if usage else 0
            return QuotaStatement(total, used, flags, span)

        return self.limit_value(node, flags)

    def limit_value(self, node, flags):
        rate = _child(node.children, "limit_rate_pkts", "limit_rate_bytes")
        burst = _child(node.children, "limit_burst_pkts", "limit_burst_bytes")
        interval = rate.children[-1]
        seconds = _LIMIT_SECONDS[str(interval.children[0])]
        rate_scale = burst_scale = None
        if rate.data == "limit_rate_pkts":
            kind = LimitType.NFT_LIMIT_PKTS
            amount = self.number(rate.children[0])
            size = 5 if burst is None else self.number(burst.children[1])
            # Only limit_args checks zero, before assignment to uint32_t.
            if node.data == "limit_stmt" and size == 0:
                raise SemanticError("packet limit burst must be > 0", self.span(burst))
        else:
            kind = LimitType.NFT_LIMIT_PKT_BYTES
            rate_scale = self.byte_scale(rate.children[1])
            amount = self.byte_count(*rate.children[:2])
            size = 0
            if burst is not None:
                burst_scale = self.byte_scale(burst.children[2])
                size = self.byte_count(*burst.children[1:])
        return LimitStatement(rate=amount, unit=seconds, burst=size & 0xffffffff,
                              type=kind, flags=flags, rate_byte_scale=rate_scale,
                              burst_byte_scale=burst_scale, span=self.span(node))

    def project(self, tree):
        """Forward wrappers once and associate values with the nearest stmt."""
        self.by_statement = {}
        self.projected = {}
        self.statement_roots = {}
        self.set_blocks = []
        roots = []
        stack = [(tree, None)]
        while stack:
            node, owner = stack.pop()
            if node.data == "stmt":
                owner = id(node)
                self.by_statement[owner] = []
            if node.data == "stmt_expr" and owner is not None:
                self.statement_roots.setdefault(owner, []).append(node)
            if node.data == "reject_stmt":
                reject = self.rejects[id(node)] = self.reject_statement(node)
                if reject.expr is not None:
                    if owner is not None:
                        self.by_statement[owner].append(reject.expr)
                    yield reject.expr
                continue
            if node.data in _STATEFUL_NODES:
                self.stateful[id(node)] = self.stateful_value(node)
            if node.data == "payload_raw_len":
                # TCP option slices share this production. Raw payload
                # selectors consume their length directly and skip children.
                self.raw_length(node)
            if node.data in _TUNNEL_HEADERS:
                tunnel, child = node.children
                protocol = "proto_" + str(tunnel)
                if child.data.endswith("_hdr_field"):
                    fields = _TUNNEL_FIELDS[" ".join(_tokens(node))]
                    value = HeaderExpression(protocol, *fields, self.span(node),
                                             inner_desc=None if tunnel == "gre" else protocol)
                    self.projected[id(node)] = value
                else:
                    while child.data in {"inner_expr", "inner_eth_expr", "inner_inet_expr"}:
                        child, = child.children
                    # Preserve the leaf location in the flat expression inventory.
                    value = replace(self.header(child), inner_desc=protocol)
                    self.projected[id(child)] = value
                    # Only VXLAN and Geneve widen the forwarded location.
                    self.projected[id(node)] = (
                        replace(value, span=self.span(node)) if tunnel in {"vxlan", "geneve"} else value
                    )
                if owner is not None:
                    self.by_statement[owner].append(value)
                yield value
                continue
            if node.data in {"set_expr", "initializer_expr", "hash_expr"}:
                roots.append(node)
            if node.data == "set_block_expr":
                child, = node.children
                self.set_blocks.append(self.variables[id(child)] if child.data == "variable_expr" else child)
            if node.data in _HEADER_PROTOCOLS or node.data in {
                "exthdr_exists_expr", "initializer_expr", "meta_expr", "fib_expr", "osf_expr",
                "socket_expr", "tunnel_expr", "numgen_expr", "optstrip_stmt",
                "xfrm_expr", "rt_expr", "ct_expr", "payload_raw_expr",
                "symbol_expr", "set_ref_symbol_expr", "integer_expr",
                "boolean_expr", "keyword_expr", "protocol_value", "verdict_expr", "variable_expr",
            }:
                value = self.core_value(node)
                if value is not None:
                    self.projected[id(node)] = value
                    if owner is not None:
                        self.by_statement[owner].append(value)
                    yield value
                    continue
            stack.extend((child, owner) for child in reversed(node.children) if isinstance(child, Tree))

        # Fold structured roots, including those outside rules, once all
        # leaf and stateful projections are available.
        self.set_expressions = []
        self.initializer_values = []
        self.hashes = []
        for root in roots:
            value = self.projected.get(id(root))
            if value is None:
                value = self.expression_value(root)
            if root.data == "set_expr":
                self.set_expressions.append(value)
            elif root.data == "hash_expr":
                self.hashes.append(value)
            else:
                self.initializer_values.append(value)

    def set_element(self, element, key, *, verdict=None):
        alloc, *tail = element.children
        options = _child(tail, "set_elem_expr_options", "set_elem_options")
        timeout = expiration = 0
        comment = comment_span = None
        if options is not None:
            for option in options.iter_subtrees_topdown():
                if option.data not in {"set_elem_expr_option", "set_elem_option"}:
                    continue
                keyword, value = option.children
                if keyword.type == "TIMEOUT":
                    timeout = self.time_specs[id(value)].milliseconds
                elif keyword.type == "EXPIRES":
                    expiration = self.time_specs[id(value)].milliseconds
                else:
                    if comment is not None:
                        raise SemanticError(
                            "You can only specify this once. This statement is duplicated.",
                            self.span(option),
                        )
                    comment, comment_span = _text(value), self.span(value)

        # Only splice the two direct statement lists, in source order.
        statements = tuple(
            self.stateful[id(item.children[0])]
            for group in (*alloc.children[1:], *tail) if group.data == "set_elem_stmt_list"
            for item in group.iter_subtrees_topdown() if item.data == "set_elem_stmt"
        )
        # Dynamic set/map elements keep @1. Meter keys extend through their options.
        key_span = self.span(alloc.children[0])
        location = key_span if element.data == "set_elem_expr_stmt" else self.span(element)
        fields = dict(key=key, span=location, key_span=key_span,
                      options=options, stateful=statements, timeout=timeout, expiration=expiration,
                      comment=comment, comment_span=comment_span)
        if verdict is not None:
            return VerdictMapEntry(**fields, verdict=verdict, element_tokens=tuple(_tokens(element)))
        return SetElementExpression(**fields)

    def set_member(self, node, resolve):
        _, element, *rest = node.children
        if element.data == "set_expr":
            return SetElementExpression(resolve(element), self.span(node), self.span(element))
        value = self.set_element(element, resolve(element.children[0].children[0]))
        if len(rest) == 3:
            # The mapping location covers the element before the colon.
            _, rhs, _ = rest
            return replace(value, key=MappingExpression(value.key, resolve(rhs), value.span))
        return value

    def expression_value(self, root):
        """Fold operator spines bottom-up, reusing the original projected leaves."""
        values = {}

        def resolve(node):
            if node.data in {"list_rhs_expr", "list_stmt_expr"}:
                # Unwind only once, when the completed list is consumed.
                items, commas = [], []
                cursor = node
                while cursor.data == node.data:
                    cursor, comma, right = cursor.children
                    items.append(values[id(right)])
                    commas.append(self.span(comma))
                items.append(values[id(cursor)])
                return ListExpression(tuple(reversed(items)), self.span(node), tuple(reversed(commas)))
            # Only the outermost dot needs to allocate a concatenation.
            if id(node) in values:
                return values[id(node)]
            parts, dots, spans = [], [], []
            cursor = node
            while id(cursor) not in values:
                left, dot, right = cursor.children
                parts.append(values[id(right)])
                dots.append(self.span(dot))
                # handle_concat_expr extends third and later operands to the dot.
                spans.append(self.span(dot, right) if len(left.children) == 3 else self.span(right))
                cursor = left
            parts.append(values[id(cursor)])
            spans.append(self.span(cursor))
            return ConcatExpression(tuple(reversed(parts)), self.span(node),
                                    tuple(reversed(dots)), tuple(reversed(spans)))

        for node in root.iter_subtrees():
            children = node.children
            if id(node) in self.projected:
                value = self.projected[id(node)]
            elif node.data == "set_list_member_expr":
                value = self.set_member(node, resolve)
            elif node.data == "set_list_expr":
                # Reuse a single accumulator along the left-recursive spine.
                if len(children) == 1:
                    value = [resolve(children[0])]
                else:
                    previous, _, member = children
                    value = values[id(previous)]
                    if member.data == "set_list_member_expr":
                        value.append(resolve(member))
            elif node.data == "set_expr":
                value = SetExpression(tuple(values[id(children[1])]), self.span(node))
                self.projected[id(node)] = value
            elif node.data == "hash_expr":
                jenkins = children[0].type == "JHASH"
                seeded = len(children) == 7
                # hash_expr_alloc narrows all three numeric arguments to uint32_t.
                value = HashExpression(
                    "NFT_HASH_JENKINS" if jenkins else "NFT_HASH_SYM",
                    self.number(children[3 if jenkins else 2]) & 0xffffffff,
                    seeded, self.number(children[5]) & 0xffffffff if seeded else 0,
                    self.offset(children[-1]) & 0xffffffff,
                    resolve(children[1]) if jenkins else None, self.span(node),
                )
                self.projected[id(node)] = value
            elif len(children) == 1 and isinstance(children[0], Tree):
                value = resolve(children[0])
            elif len(children) == 3 and isinstance(children[1], Token):
                left, op, right = children
                if op.type == "DOT":
                    continue
                if op.type in _BINARY_OPS:
                    value = BinaryExpression(_BINARY_OPS[op.type], resolve(left), resolve(right),
                                             self.span(node), self.span(op))
                elif node.data in {"prefix_stmt_expr", "prefix_rhs_expr"}:
                    # prefix_expr_alloc takes unsigned int, not the uint64_t NUM.
                    length = self.number(right) & 0xffffffff
                    value = PrefixExpression(resolve(left), length, self.span(node), self.span(right))
                elif node.data in {"range_stmt_expr", "range_rhs_expr", "queue_stmt_expr_simple"}:
                    low, high = resolve(left), resolve(right)
                    # Statement ranges always use range_expr_alloc. Only a
                    # match RHS can select Bison's symbol_range_expr_alloc.
                    symbolic = node.data == "range_rhs_expr" and all(
                        isinstance(item, CoreExpression) and item.kind == "symbol"
                        for item in (low, high)
                    )
                    constructor = SymbolRangeExpression if symbolic else RangeExpression
                    value = constructor(low, high, self.span(node))
                elif op.type == "MAP":
                    value = MapExpression(resolve(left), resolve(right), self.span(node))
                else:
                    value = node
            elif len(children) == 3 and children[0] == "(":
                value = resolve(children[1])
            elif node.data == "set_elem_key_expr" and children[0] == "*":
                value = CoreExpression("wildcard", "*", self.span(node))
            else:
                value = node
            values[id(node)] = value
        return resolve(root)

    def match_expression(self, relational):
        left, part = relational.children
        operator = _child(part.children, "relational_op")
        op = "OP_IMPLICIT"
        operator_span = None
        if operator is not None:
            token, = operator.children
            op = {"NEQ_SYMBOL": "OP_NEQ", "NOT": "OP_NEG"}.get(token.type, "OP_" + token.type)
            operator_span = self.span(token)
        span = self.span(relational)
        lhs = self.expression_value(left)
        rhs = part.children[-1]
        if len(rhs.children) == 3:
            value, slash, mask = rhs.children
            right = self.expression_value(value)
            if isinstance(right, ListExpression):
                right = right.as_bitmask()
            bits = self.expression_value(mask).as_bitmask()
            lhs = BinaryExpression("OP_AND", lhs, bits, span, self.span(slash))
            expression_span = span
        else:
            right = self.expression_value(rhs)
            # Bison uses @2 for explicit, unmasked relational expressions.
            expression_span = operator_span or span
        return MatchExpression(lhs, op, right, span, operator_span, expression_span)

    def verdict_map(self, node):
        key, _, mapping = node.children
        if len(mapping.children) == 1:
            mappings = self.expression_value(mapping.children[0])
        else:
            entries = []
            for member in mapping.iter_subtrees_topdown():
                if member.data != "verdict_map_list_member_expr":
                    continue
                _, element, _, verdict, _ = member.children
                key_node = element.children[0].children[0]
                entries.append(self.set_element(element, self.expression_value(key_node),
                                                verdict=self.projected[id(verdict)]))
            mappings = VerdictMapSet(tuple(entries), self.span(mapping))
        return VerdictMapExpression(
            tuple(_tokens(key)), self.span(key), tuple(_tokens(mapping)), self.span(mapping),
            self.span(node), self.expression_value(key), mappings,
        )

    def operand(self, node):
        if isinstance(node, Token):
            return Operand("symbol", str(node), self.span(node))
        if node.data == "variable_expr":
            return Operand("variable", self.variables[id(node)], self.span(node))
        return Operand("integer", self.number(node.children[0]), self.span(node))

    def operands(self, body):
        if body.data == "reject_stmt":
            for expr in body.find_data("reject_with_expr"):
                yield self.operand(expr.children[0])
        elif body.data == "queue_stmt":
            for expr in body.iter_subtrees_topdown():
                if expr.data == "queue_stmt_expr_simple":
                    for item in expr.children:
                        if isinstance(item, Tree):
                            yield self.operand(item.children[0] if item.data == "queue_expr" else item)

    def meta_statement(self, body, values):
        span = self.span(body)
        first = body.children[0]
        if first == "notrack":
            return MetaStatement("notrack", span)
        if first == "flow":
            return MetaStatement("flow_offload", span, flowtable=_text(body.children[-1]))
        key = _meta_key(_meta_token(_child(body.children, "meta_key", "meta_key_unqualified")))
        value, = values
        if first == "meta" and key == "NFT_META_SECMARK" and not isinstance(value, CtExpression):
            return MetaStatement("objref", span, key, value, object_type="NFT_OBJECT_SECMARK")
        return MetaStatement("meta", span, key, value)

    @staticmethod
    def translation_target(args, values):
        # Inspect only the argument production. A map inside an address
        # can contain its own family keywords, colons and statement values.
        proto = _child(args, "nf_key_proto")
        family = {"IP": 2, "IP6": 10}[proto.children[0].type] if proto else 0
        if len(values) == 2:
            return family, values[0], values[1]
        if ":" in args:
            return family, None, values[0]
        return family, values[0], None

    def nat_statement(self, body, values):
        alloc, *tail = body.children
        keyword = alloc.children[0] if isinstance(alloc, Tree) else alloc
        args = tail[0].children if tail else []
        flags_node = _child(args, "nf_nat_flags")
        family = flags = type_flags = 0
        addr = proto = None
        if body.data == "nat_stmt":
            # Each recursive nat_stmt_args assigns flags, so the outermost
            # group replaces earlier groups, including a prefix's NETMAP.
            while isinstance(args[0], Tree) and args[0].data == "nat_stmt_args":
                args = args[0].children
            family, addr, proto = self.translation_target(args, values)
            if "addr" in args:
                type_flags = _NAT_CONCAT
            elif "prefix" in args:
                type_flags, flags = _NAT_PREFIX, _NAT_NETMAP
        elif values:
            proto, = values  # Both redirect spellings and masquerade target ports.
        if flags_node is not None:
            flags = 0
            for flag in flags_node.find_data("nf_nat_flag"):
                flags |= _NAT_FLAGS[flag.children[0].type]
        # Bison allocates NAT at the keyword and TPROXY at the full statement.
        return NatStatement(_NAT_TYPES[str(keyword)], family, addr, proto, flags,
                            type_flags, self.span(keyword))

    def synproxy_statement(self, body):
        mss = wscale = flags = 0
        for arg in body.iter_subtrees_topdown():
            if arg.data != "synproxy_arg":
                continue
            first = arg.children[0]
            if isinstance(first, Tree):  # shared synproxy_wscale production
                wscale = self.number(first.children[1])
                flags |= _SYNPROXY_FLAGS["WSCALE"]
            else:
                if first.type == "MSS":
                    mss = self.number(arg.children[1]) & 0xffff
                flags |= _SYNPROXY_FLAGS[first.type]
        return SynproxyStatement(mss, wscale, flags, self.span(body.children[0]))

    def queue_statement(self, body):
        flags = 0
        for flag in body.find_data("queue_stmt_flag"):
            flags |= _QUEUE_FLAGS[flag.children[0].type]
        compat = _child(body.children, "queue_stmt_compat")
        if compat is None:
            return QueueStatement(self.expression_value(body.children[-1]), flags, self.span(body))

        # Legacy queue allocates at QUEUE. Each num replaces the previous
        # target and widens its location without changing the original leaf.
        target = None
        for arg in compat.iter_subtrees_topdown():
            if arg.data == "queue_stmt_arg" and len(arg.children) == 2:
                target = replace(self.expression_value(arg.children[1]), span=self.span(arg))
        return QueueStatement(target, flags, self.span(compat.children[0]))

    def statement_element(self, element):
        alloc = element.children[0]
        return self.set_element(element, self.expression_value(alloc.children[0]))

    def dynamic_statement(self, body, stateful):
        op = _child(body.children, "set_stmt_op").children[0]
        target = self.expression_value(_child(body.children, "set_ref_expr"))
        key, *data = (self.statement_element(item) for item in body.children
                      if isinstance(item, Tree) and item.data == "set_elem_expr_stmt")
        return DynamicSetStatement(_DYNSET_OPS[op.type], target, key, data[0] if data else None,
                                   stateful, self.span(body))

    def chain_statement(self, body, family, table, command):
        kind, opening, block, _ = body.children
        # Allocate before descending so nested anonymous chains have distinct,
        # deterministic IDs within the parse.
        self.anonymous_chain_count += 1
        chain_id = self.anonymous_chain_count
        span = self.span(body)
        name = str(kind.children[0])
        expr = Verdict(name, _VERDICTS[name], None, span, chain_id=chain_id)
        rules = tuple(self.rule(child, family, table, None, command)
                      for child in block.children if child.data == "rule")
        # Bison's empty production starts just after the opening brace.
        end = self.span(block) if block.children else self.span(opening)
        block_span = SourceSpan(opening.end_line, opening.end_column,
                                end.end_line, end.end_column, span.source_name)
        return ChainStatement(chain_id, expr, rules, block_span, span)

    def statement(self, node, family, table, command):
        body, = node.children
        # These wrapper productions forward their selected statement.
        if body.data in {"stateful_stmt", "objref_stmt"}:
            body, = body.children
        chain = self.chain_statement(body, family, table, command) if body.data == "chain_stmt" else None
        nested = chain.rules if chain else ()
        group = _child(body.children, "stateful_stmt_list")
        stateful_list = () if group is None else tuple(
            self.stateful[id(item.children[0])]
            for item in group.iter_subtrees_topdown() if item.data == "stateful_stmt"
        )
        dynamic = meter = inner = None
        if body.data in {"set_stmt", "map_stmt"}:
            dynamic = self.dynamic_statement(body, stateful_list)
        elif body.data == "meter_stmt":
            # A meter owns one nested statement. Its size is a uint32_t.
            size = self.number(body.children[3]) & 0xffffffff if body.children[2] == "size" else 0
            key = self.statement_element(_child(body.children, "meter_key_expr"))
            inner = self.statement(_child(body.children, "stmt"), family, table, command)
            meter = MeterStatement(_text(body.children[1]), size, key, inner, self.span(body))
        roots = self.statement_roots.get(id(node), ())
        values = tuple(self.expression_value(root) for root in roots)
        objref = None
        if body.data.startswith("objref_stmt_"):
            key = body.children[1] if body.data == "objref_stmt_ct" else body.children[0]
            expr, = values
            objref = ObjectReferenceStatement(_OBJECT_REFERENCES[str(key)], expr, self.span(body))
        meta = self.meta_statement(body, values) if body.data == "meta_stmt" else None
        ct_key, direction = self.ct_key(body) if body.data == "ct_stmt" else (None, None)
        synproxy = self.synproxy_statement(body) if body.data == "synproxy_stmt" else None
        queue = self.queue_statement(body) if body.data == "queue_stmt" else None
        optstrip = None
        if body.data == "optstrip_stmt":
            optstrip = OptstripStatement(self.projected[id(body)], self.span(body))
        dup = fwd = None
        if body.data == "dup_stmt":
            dup = DupStatement(values[0], values[1] if len(values) == 2 else None, self.span(body))
        elif body.data == "fwd_stmt":
            proto = _child(body.children, "nf_key_proto")
            family_id = {"IP": 2, "IP6": 10}[proto.children[0].type] if proto else 0
            fwd = FwdStatement(family_id, values[0] if proto else None, values[-1], self.span(body))
        nat = tproxy = None
        if body.data in {"nat_stmt", "masq_stmt", "redir_stmt"}:
            nat = self.nat_statement(body, values)
        elif body.data == "tproxy_stmt":
            tproxy = TproxyStatement(*self.translation_target(body.children, values), self.span(body))
        ct = payload = None
        if body.data == "ct_stmt":
            helper = ct_key == "NFT_CT_HELPER" and direction == -1
            ct = CtStatement("objref" if helper else "ct", ct_key, direction, values[0],
                             self.span(body), "NFT_OBJECT_CT_HELPER" if helper else None)
        elif body.data == "payload_stmt":
            target = self.expression_value(body.children[0])
            extension = isinstance(target, (ExtensionHeaderExpression, IpOptionExpression,
                                            TcpOptionExpression, DccpOptionExpression, SctpChunkExpression))
            payload = PayloadStatement("exthdr" if extension else "payload", target, values[0], self.span(body))
        expressions = tuple(self.by_statement[id(node)])
        verdict = None
        if body.data == "verdict_stmt":
            value, = body.children
            if value.data == "verdict_expr":
                # Reuse the projected verdict, including its bound chain target.
                verdict, = expressions
            else:
                verdict = self.verdict_map(value)
        match = self.match_expression(body.children[0]) if body.data == "match_stmt" else None
        return RuleStatement(str(body.data), tuple(_tokens(body)), self.span(body), nested, inner,
                             tuple(self.operands(body)), expressions, verdict=verdict, match=match,
                             statement_values=values, meta=meta, ct=ct, payload=payload,
                             nat=nat, tproxy=tproxy, synproxy=synproxy, queue=queue, dup=dup, fwd=fwd,
                             optstrip=optstrip, objref=objref, chain=chain, stateful_list=stateful_list,
                             dynamic=dynamic, meter=meter, stateful=self.stateful.get(id(body)),
                             log=self.logs.get(id(body)), reject=self.rejects.get(id(body)),
                             meta_key=meta.key if meta else None, ct_key=ct_key, ct_direction=direction)

    def rule(self, node, family, table, chain, command):
        # 10_base inlines rule_alloc. Only direct stmt children contribute
        # to this rule's count. Keep the comment in the raw emitter tokens.
        body, *suffix = node.children
        statements = tuple(self.statement(item, family, table, command) for item in body.children)
        comment = suffix[0].children[1] if suffix else None
        return ModularRule(
            _tokens(node), self.span(body), family, table, chain, command, statements,
            _text(comment) if comment is not None else None,
            self.span(comment) if comment is not None else None,
        )

    def object(self, name, kind, node, span):
        obj = ObjectDecl(kind, name, [], span)
        seen_comment = False
        rows = _members(node) if node.data.endswith("_block") else [[node]]
        for row in rows:
            item = row[0]
            if item.data == "stmt_separator":
                continue
            tokens = _tokens(item)
            if tokens[-1] in {";", "\n", "\r\n"}:
                tokens.pop()
            if item.data == "comment_spec":
                if seen_comment:
                    raise SemanticError("comment already set", self.span(item))
                seen_comment = True
            if item.data != "common_block":
                obj.options.append(tokens)
            obj.items.append(TokenStatement(str(item.data), tokens, self.span(item)))
        return obj

    def number(self, token):
        try:
            value = parse_integer(str(token))
            if value < 1 << 64:
                return value
        except ValueError:
            pass
        raise SemanticError("invalid unsigned integer", self.span(token))

    def priority(self, node):
        expr, *offset = node.children
        if expr.data == "int_num":
            number = self.number(expr.children[-1])
            # Bison int_num is uint32_t. Interpret the resulting bits as
            # the signed hook priority used by the execution graph.
            signed = -number if len(expr.children) == 2 else number
            return (signed + 2**31) % 2**32 - 2**31
        if expr.data == "variable_expr":
            return self.variables[id(expr)]
        name = str(expr.children[0])
        if offset:
            # snprintf into char[NFT_NAME_MAXLEN] in extended_prio_spec.
            name = f"{name} {offset[0]} {self.number(offset[1])}"[:255]
        return name

    def devices(self, node):
        if not node.children:
            return None
        value = node.children[-1]
        if value.data == "flowtable_expr":
            devices = self.flowtable(value)
            return (devices,) if isinstance(devices, Variable) else devices
        return (self.device(value),)

    def flowtable(self, node):
        if len(node.children) == 1:
            return self.variables[id(node.children[0])]
        # Preorder preserves the left-recursive list's source order and
        # ignores the optional trailing comma and newline.
        return tuple(self.device(member.children[0]) for member in node.iter_subtrees_topdown()
                     if member.data == "flowtable_expr_member")

    def datatype(self, node):
        atoms = []
        for atom in node.iter_subtrees_topdown():
            if atom.data != "data_type_atom_expr":
                continue
            spelling, = _tokens(atom)
            # The nftables classid spelling names the TC handle type.
            canonical = "tc_handle" if spelling == "classid" else spelling
            term = DatatypeTerm("type_identifier", (canonical,))
            name = resolve_datatype(term, "type", None, map_value=False)
            if name is None:
                raise SemanticError(f"unknown datatype {spelling}", self.span(atom))
            atoms.append(DatatypeAtom(
                spelling, name, datatype_width(name), _BYTEORDER.get(name), self.span(atom)
            ))
        return tuple(atoms)

    def typeof_atom(self, selector, family, map_value, *, check=True):
        expr, = selector.children
        syntax = str(expr.data)
        tokens = tuple(_tokens(expr))
        # The tunnel expression ops have no build_udata callback. This is
        # independent of whether a selector's datatype can be inferred.
        if check and syntax == "tunnel_expr":
            context = "map data type" if map_value else "primary expression type"
            raise SemanticError(f"{context} 'tunnel' lacks typeof serialization", self.span(expr))
        term = DatatypeTerm(syntax, tokens)
        # Adapt numbered grammar spellings to the shared datatype resolver.
        lookup = term
        if syntax == "meta_expr":
            meta = self.meta(expr)
            return DatatypeAtom(" ".join(tokens), meta.datatype, meta.bits, meta.byteorder, meta.span, term)
        if syntax == "xfrm_expr":
            state = self.xfrm(expr)
            bits = 32 if state.datatype == "integer" else datatype_width(state.datatype)
            order = "host" if state.key == "NFT_XFRM_KEY_REQID" else "big"
            return DatatypeAtom(" ".join(tokens), state.datatype, bits, order, state.span, term)
        if syntax == "exthdr_exists_expr":
            return DatatypeAtom(" ".join(tokens), "boolean", 1, None, self.span(expr), term)
        if syntax == "rt_expr":
            lookup = DatatypeTerm("rt_typeof_expr", tokens)
        elif syntax in {"payload_expr", "exthdr_expr"} and (
            expr.children[0].data in _HEADER_PROTOCOLS or expr.children[0].data in _TUNNEL_HEADERS
        ):
            header = self.projected[id(expr.children[0])]
            if isinstance(header, (TcpOptionExpression, DccpOptionExpression,
                                   SctpChunkExpression)) and \
                    header.flags & _NFT_EXTHDR_F_PRESENT:
                return DatatypeAtom(" ".join(tokens), "boolean", 1, None,
                                    header.span, term)
            return DatatypeAtom(" ".join(tokens), header.datatype, header.bits, header.byteorder,
                                header.span, term)
        elif syntax == "payload_expr" and len(tokens) != 2:
            syntax = str(expr.children[0].data)
            if syntax == "payload_raw_expr":
                raw = self.raw_payload(expr.children[0])
                return DatatypeAtom(" ".join(tokens), raw.datatype, raw.bits, raw.byteorder,
                                    raw.span, term)
            elif tokens[:2] == ("tcp", "option"):
                syntax = "tcp_option_expr"
            lookup = DatatypeTerm(syntax, tokens)
        name = resolve_datatype(lookup, "typeof", family, map_value=map_value)
        return DatatypeAtom(" ".join(tokens), name, datatype_width(name) if name else None,
                            _BYTEORDER.get(name), self.span(expr), term)

    def typeof(self, node, family):
        # Only traverse the concatenation spine. A selector can itself
        # contain nested expressions, e.g. the input of a jhash.
        items = []
        while len(node.children) > 1:
            node, _, right = node.children
            items.append(right.children[0])
        items.append(node.children[0].children[0])
        return tuple(self.typeof_atom(item, family, False) for item in reversed(items))

    def typeof_data(self, data, family):
        first = data.children[0]
        if isinstance(first, Tree):
            if len(first.children) == 1:
                return (self.typeof_atom(first.children[0], family, True),), False
            # Bison appends the final selector directly to the checked prefix.
            prefix, _, last = first.children
            final = self.typeof_atom(last, family, True, check=False)
            return (*self.typeof(prefix, family), final), False
        if first.type == "INTERVAL":
            return self.typeof(data.children[1], family), True
        span = self.span(first)
        if first.type == "QUEUE":
            return (DatatypeAtom("queue", "queue", 16, "host", span),), False
        if first != "verdict":
            raise SemanticError(f"map data type '{first}' lacks typeof serialization", span)
        placeholder = Verdict("accept", _VERDICTS["accept"], None, span, constant=False)
        return (DatatypeAtom("verdict", "verdict", None, None, span, verdict=placeholder),), False

    def collection(self, block, name, family):
        kind = block.data.removesuffix("_block")
        for row in _members(block):
            key = _child(row, "typeof_key_expr")
            parts = key.children if key is not None else row
            inferred = _child(parts, "typeof_expr")
            if inferred is not None:
                atoms = self.typeof(inferred, family)
                data = _child(parts, "typeof_data_expr")
                values, interval = self.typeof_data(data, family) if data is not None else (None, False)
                yield CollectionType(name, kind, atoms, values, self.span(parts[0], data or inferred),
                                     "typeof", interval)
                continue
            types = [item for item in parts if isinstance(item, Tree) and item.data == "data_type_expr"]
            if types:
                yield CollectionType(name, kind, self.datatype(types[0]),
                                     self.datatype(types[1]) if len(types) > 1 else None,
                                     self.span(parts[0], types[-1]))

    def device(self, value):
        if value.data == "variable_expr":
            return self.variables[id(value)]
        name = _text(value)
        if not name or len(name.encode()) >= 16:
            message = "interface name too long" if name else "empty interface name"
            raise SemanticError(message, self.span(value))
        return name

    def hook(self, chain, node):
        _, chain_type, _, hook, dev, priority = node.children
        if hook not in _HOOK_NAMES:
            raise SemanticError("unknown chain hook", self.span(hook))
        return BaseChainHook(
            chain, str(chain_type.children[0]), str(hook), self.devices(dev),
            self.priority(priority.children[1]), self.span(node), self.span(chain_type),
            self.span(hook), self.span(priority),
        )

    def declaration(self, row, family, table, command):
        def scoped(value):
            return Declaration(family, table, value, command)

        spec = _child(row, "obj_spec", "obj_identifier", "chain_spec", "chain_identifier",
                      "flowtable_spec", "flowtable_identifier", "set_spec", "set_identifier")
        if spec is None:
            return
        name = _text(spec.children[-1])
        collection = _child(row, "set_block", "map_block")
        if collection is not None:
            for clause in self.collection(collection, name, family):
                yield scoped(clause)
            return
        flowtable = _child(row, "flowtable_block")
        if flowtable is not None:
            for entry in _members(flowtable):
                devices = _child(entry, "flowtable_expr")
                if devices is not None:
                    yield scoped(DeviceList(name, "flowtable", self.flowtable(devices), self.span(devices)))
                priority = _child(entry, "prio_spec")
                if priority is not None:
                    yield scoped(FlowtablePriority(name, self.priority(priority.children[1]), self.span(priority)))
            return
        block = _child(row, "chain_block")
        if block is not None:
            for entry in _members(block):
                policy = _child(entry, "policy_spec")
                if policy is not None:
                    expr = policy.children[1]
                    item = expr.children[0]
                    value = (self.variables[id(item)] if item.data == "variable_expr"
                             else {"accept": 1, "drop": 0}[str(item.children[0])])
                    yield scoped(ChainPolicy(name, value, self.span(expr)))
                devices = _child(entry, "flowtable_expr")
                if devices is not None:
                    yield scoped(DeviceList(name, "chain", self.flowtable(devices), self.span(devices)))
                hook = _child(entry, "hook_spec")
                if hook is not None:
                    yield scoped(self.hook(name, hook))
                rule = _child(entry, "rule")
                if rule is not None:
                    yield self.rule(rule, family, table, name, command)
            return
        for prefix, kind in _KINDS.items():
            config = _child(row, prefix + "_block", prefix + "_config")
            if config is not None:
                end = next((v for v in row if isinstance(v, Token) and v.type == "RBRACE"), config)
                yield scoped(self.object(name, kind, config, self.span(row[0], end)))
                return

    def commands(self, tree):
        for line in _lines(tree):
            base = line if line.data == "base_cmd" else line.children[0]
            if base.data == "base_cmd":
                body = base.children[-1]
                expression = self.expression_value(body.children[0]) if body.data == "describe_cmd" else None
                yield ModularCommand(body.data.removesuffix("_cmd"), body,
                                     tuple(_tokens(base)), self.span(line), expression)

    def command_handle(self, spec):
        if spec.data.endswith("_or_id_spec"):
            spec, = spec.children
        if spec.data.endswith("id_spec") and spec.data != "ruleid_spec":
            scope, _, number = spec.children
            if spec.data == "tableid_spec":
                family, table = scope, None
            else:
                family, ident = scope.children
                table = _text(ident)
            return CommandHandle((_tokens(family) or ["ip"])[0], table, None, self.span(spec),
                                 handle=self.number(number), selector_span=self.span(number))
        selector = None
        if spec.data in {"rule_position", "ruleid_spec"}:
            target = spec.children[0]
            if len(spec.children) > 1:
                selector = spec.children[1]
        else:
            target = spec
        table = target if target.data == "table_spec" else target.children[0]
        family, ident = table.children
        name = None if target is table else _text(target.children[1])
        handle = CommandHandle((_tokens(family) or ["ip"])[0], _text(ident), name, self.span(spec))
        if selector is None:
            return handle
        number = selector.children[1]
        value = self.number(number)
        location = self.span(number if selector.data == "handle_spec" else selector)
        if spec.data == "ruleid_spec":
            return replace(handle, handle=value, selector_span=location)
        if selector.data == "index_spec":
            # Bison reserves zero for an omitted index.
            return replace(handle, index=(value + 1) & 0xffffffffffffffff, selector_span=location)
        return replace(handle, position=value, selector_span=location)

    def collect(self, entry):
        """Project one command and share its members with the flat inventories."""
        cmd = entry.body
        if entry.verb not in {"add", "create", "delete", "destroy", "insert", "replace"}:
            return entry, ()
        row = cmd.children
        forwarded = _child(row, "table_or_id_spec", "chain_or_id_spec", "set_or_id_spec", "obj_or_id_spec")
        if forwarded is not None:
            # Delete/destroy allocations follow in 90-04.
            return replace(entry, handle=self.command_handle(forwarded)), ()
        spec = _child(row, "rule_position", "ruleid_spec", "table_spec", "obj_spec",
                      "chain_spec", "flowtable_spec", "set_spec")
        if spec is None:
            return entry, ()
        handle = self.command_handle(spec)
        scope = handle.family, handle.table
        rule = _child(row, "rule")
        if rule is not None:
            payload = self.rule(rule, *scope, handle.name, entry.verb)
            members = (payload,)
            kind = "RULE"
        else:
            block = _child(row, "table_block")
            rows = _members(block) if block is not None else [row]
            members = tuple(value for items in rows for value in self.declaration(items, *scope, entry.verb))
        if entry.verb in {"delete", "destroy"}:
            return entry, members
        location = self.span(cmd)
        if rule is None:
            kind = row[0].type
            if spec.data == "obj_spec":
                if kind == "CT":
                    kind = {"HELPER": "CT_HELPER", "TIMEOUT": "CT_TIMEOUT",
                            "EXPECTATION": "CT_EXPECT", "COUNT": "CONNLIMIT"}[row[1].type]
                if members:
                    payload = members[0].value
                else:
                    config = next((item for item in row if isinstance(item, Tree)
                                   and item.data.endswith(("_block", "_config"))), None)
                    name = "ct " + str(row[1]) if row[0].type == "CT" else str(row[0])
                    payload = (self.object(handle.name, name, config, location) if config is not None
                               else ObjectDecl(name, handle.name, [], location))
                    members = (Declaration(*scope, payload, entry.verb),)
            elif kind == "ELEMENT":
                kind = "ELEMENTS"
                payload = self.expression_value(_child(row, "set_block_expr"))
            else:
                if kind == "MAP":
                    kind = "SET"
                block = _child(row, "table_block", "chain_block", "set_block", "map_block", "flowtable_block")
                payload = None
                if block is not None:
                    opening = next(item for item in row if item == "{")
                    end = self.span(block) if block.children else self.span(opening)
                    span = SourceSpan(opening.end_line, opening.end_column,
                                      end.end_line, end.end_column, location.source_name)
                    payload = CommandBlock(handle, block, members, span)
        return replace(entry, object_type="CMD_OBJ_" + kind, handle=handle,
                       payload=payload, allocation_span=location), members


class ModularSyntaxError(ValueError):
    """Multiple syntax diagnostics collected without returning a partial result."""

    def __init__(self, errors):
        self.errors = tuple(errors)
        super().__init__("\n".join(map(str, errors)))


# Keep separators inside scanner strings and comments out of recovery.
_RECOVERY = re.compile(r'"[^"]*"|#[^\n]*|[;\n]')


def _parse_input(text, max_errors):
    if max_errors < 1:
        raise ValueError("max_errors must be positive")
    parser = build_parser()
    if max_errors == 1:
        return parser.parse(text)
    errors = []

    def recover(error):
        errors.append(error)
        token = getattr(error, "token", None)
        if len(errors) >= max_errors or getattr(token, "type", None) == "$END":
            return False
        cursor = error.interactive_parser
        # Discard the incomplete production back to a common_block boundary.
        state = cursor.parser_state
        while "INCLUDE" not in cursor.accepts():
            if not state.value_stack:
                return False
            state.value_stack.pop()
            state.state_stack.pop()
        if getattr(token, "type", None) in {"SEMICOLON", "NEWLINE"}:
            return True
        counter = cursor.lexer_thread.state.line_ctr
        for match in _RECOVERY.finditer(text, counter.char_pos):
            if match.group() in {";", "\n"}:
                counter.feed(text[counter.char_pos:match.end()])
                return True
        return False

    try:
        tree = parser.parse(text, on_error=recover)
    except UnexpectedInput as exc:
        raise ModularSyntaxError(errors) from exc
    if errors:
        raise ModularSyntaxError(errors)
    return tree


def parse_modular(text: str, source_name: str | None = None, *, resolve_includes=False,
                  include_paths=(), max_include_depth=DEFAULT_MAX_INCLUDE_DEPTH,
                  max_errors=1) -> ModularResult:
    """Project commands in source order. Only resolve_includes=True reads include files.

    The expressions tuple includes values and selectors. Structured roots
    are available through statement_values, match and the expression field
    on describe commands. set_blocks retains the original trees and bound
    variables. set_expressions, initializer_values and hashes expose
    structured literals, definition values and hash expressions in source order.

    The default raises the first Lark syntax error. With max_errors > 1,
    collect root input diagnostics up to the limit and raise ModularSyntaxError.
    Included fragments and semantic actions remain fail-fast.
    """
    tree = _parse_input(text, max_errors)
    actions = _Actions(source_name)
    if resolve_includes:
        resolver = _ModularIncludes(include_paths, max_include_depth)
        resolver.expand(tree, source_name)
        actions.token_sources = resolver.token_sources
    actions.bind(tree)
    expressions = tuple(actions.project(tree))
    commands, declarations, rules = [], [], []
    for entry in actions.commands(tree):
        command, members = actions.collect(entry)
        commands.append(command)
        for value in members:
            if isinstance(value, ModularRule):
                rules.append(value)
            else:
                declarations.append(value)
    return ModularResult(tree, tuple(declarations), tuple(rules), tuple(actions.variables.values()),
                         expressions, tuple(commands), tuple(actions.set_blocks),
                         tuple(actions.time_specs.values()), tuple(actions.stateful.values()),
                         tuple(actions.set_expressions), tuple(actions.initializer_values),
                         tuple(actions.hashes))
