"""Resolve nftables collection datatypes from the syntax retained in the AST."""
from __future__ import annotations

from .ast import DatatypeTerm


# Names from nftables' datatype registry and the protocol/meta/ct datatype tables.
_DATATYPES = frozenset("""
    verdict nf_proto integer bitmask string lladdr ipv4_addr ipv6_addr
    ether_addr ether_type arp_op inet_proto inet_service time mark icmp_type
    icmp_code icmpv6_type icmpv6_code icmpx_code tcp_flag dccp_pkttype
    iface_index iface_type ifname uid gid realm tc_handle pkt_type devgroup
    boolean ct_state ct_dir ct_status ct_event ct_label ct_id fib_addrtype
    day hour cgroupv2 ecn dscp mh_type igmp_type queue
""".split())

_OBJECT_VALUES = frozenset({
    "counter", "quota", "limit", "secmark", "synproxy",
})
_CT_OBJECT_VALUES = frozenset({"ct helper", "ct timeout", "ct expectation", "ct count"})
OBJECT_DATATYPES = _OBJECT_VALUES | _CT_OBJECT_VALUES
_ADDRESS_TYPES = {"ip": "ipv4_addr", "ip6": "ipv6_addr"}


def parse_integer(spelling: str) -> int:
    digits = spelling.removeprefix("-")
    base = 16 if digits.lower().startswith("0x") else 8 if digits.startswith("0") else 10
    return int(spelling, base)

_PAYLOAD_FIELDS = {
    "ether": {"saddr": "ether_addr", "daddr": "ether_addr", "type": "ether_type"},
    "vlan": {"id": "integer", "cfi": "integer", "dei": "integer", "pcp": "integer", "type": "ether_type"},
    "arp": {"operation": "arp_op", "ptype": "ether_type", "htype": "integer",
            "hlen": "integer", "plen": "integer"},
    "ip": {
        "saddr": "ipv4_addr", "daddr": "ipv4_addr", "protocol": "inet_proto",
        "dscp": "dscp", "ecn": "ecn",
        **dict.fromkeys(("version", "hdrlength", "length", "id", "frag-off", "ttl", "checksum"), "integer"),
    },
    "ip6": {
        "saddr": "ipv6_addr", "daddr": "ipv6_addr", "nexthdr": "inet_proto",
        "dscp": "dscp", "ecn": "ecn",
        **dict.fromkeys(("version", "flowlabel", "length", "hoplimit"), "integer"),
    },
    "tcp": {
        "flags": "tcp_flag",
        **dict.fromkeys(("sequence", "ackseq", "doff", "reserved", "window", "checksum", "urgptr"), "integer"),
    },
    "udp": {"length": "integer", "checksum": "integer"},
    "udplite": {"csumcov": "integer", "checksum": "integer"},
    "sctp": {"vtag": "integer", "checksum": "integer"},
    "icmp": {"type": "icmp_type",
             **dict.fromkeys(("code", "checksum", "id", "sequence", "gateway", "mtu"), "integer")},
    "icmpv6": {"type": "icmpv6_type", "taddr": "ipv6_addr", "daddr": "ipv6_addr", **dict.fromkeys(
        ("code", "checksum", "id", "sequence", "parameter-problem", "packet-too-big", "max-delay"), "integer",
    )},
    "dccp": {"type": "dccp_pkttype"},
    "igmp": {"type": "igmp_type", "mrt": "integer", "checksum": "integer", "group": "integer"},
    "ah": {"nexthdr": "inet_proto", "hdrlength": "integer", "spi": "integer", "sequence": "integer"},
    "esp": {"spi": "integer", "sequence": "integer"},
    "comp": {"nexthdr": "inet_proto", "flags": "integer", "cpi": "integer"},
}
_PORT_HEADERS = {"tcp", "udp", "udplite", "sctp", "dccp", "th"}

_META_FIELDS = {
    **dict.fromkeys(("length", "nftrace", "cpu", "cgroup", "random", "secmark", "ibrpvid", "broute"), "integer"),
    **dict.fromkeys(("iifname", "oifname", "sdifname", "ibrname", "obrname", "iifkind", "oifkind"), "ifname"),
    **dict.fromkeys(("iif", "oif", "sdif"), "iface_index"),
    **dict.fromkeys(("iiftype", "oiftype"), "iface_type"),
    **dict.fromkeys(("iifgroup", "oifgroup"), "devgroup"),
    "nfproto": "nf_proto", "l4proto": "inet_proto", "protocol": "ether_type",
    "ibrvproto": "ether_type", "priority": "tc_handle", "mark": "mark",
    "skuid": "uid", "skgid": "gid", "rtclassid": "realm", "pkttype": "pkt_type",
    "ipsec": "boolean", "time": "time", "day": "day", "hour": "hour",
}
_UNQUALIFIED_META = frozenset("""
    mark iif iifname iiftype oif oifname oiftype skuid skgid nftrace rtclassid
    ibrname obrname pkttype cpu iifgroup oifgroup cgroup ipsec time day hour
""".split())

_CT_FIELDS = {
    "state": "ct_state", "direction": "ct_dir", "status": "ct_status",
    "mark": "mark", "expiration": "time", "helper": "string", "label": "ct_label",
    "event": "ct_event", "l3proto": "nf_proto", "protocol": "inet_proto",
    "proto-src": "inet_service", "proto-dst": "inet_service", "id": "ct_id",
    **dict.fromkeys(("packets", "bytes", "avgpkt", "zone", "count", "secmark"), "integer"),
}
_FIB_RESULTS = {"oif": "iface_index", "oifname": "ifname", "type": "fib_addrtype", "check": "boolean"}
_SOCKET_FIELDS = {"transparent": "boolean", "wildcard": "boolean", "mark": "mark", "cgroupv2": "cgroupv2"}


def _infer(term: DatatypeTerm, family: str | None) -> str | None:
    tokens = term.tokens
    syntax = term.syntax
    if syntax == "payload_expr":
        header, field = tokens
        if header in _PORT_HEADERS and field in {"sport", "dport"}:
            return "inet_service"
        return _PAYLOAD_FIELDS.get(header, {}).get(field)
    if syntax == "meta_expr":
        return _META_FIELDS.get(tokens[1])
    if syntax == "symbol_expr" and tokens[0] in _UNQUALIFIED_META:
        return _META_FIELDS.get(tokens[0])
    if syntax == "ct_expr":
        field = tokens[-1]
        if field in {"saddr", "daddr"}:
            protocol = tokens[-2] if tokens[-2] in _ADDRESS_TYPES else family
            return _ADDRESS_TYPES.get(protocol)
        return _CT_FIELDS.get(field)
    if syntax == "fib_expr":
        return _FIB_RESULTS.get(tokens[-1])
    if syntax == "socket_expr":
        return _SOCKET_FIELDS.get(tokens[1])
    if syntax == "rt_typeof_expr":
        if tokens[-1] == "nexthop":
            return _ADDRESS_TYPES.get(tokens[1])
        return {"classid": "realm", "mtu": "integer", "ipsec": "boolean", "secpath": "boolean"}.get(tokens[-1])
    if syntax == "socket_level_expr":
        return _SOCKET_FIELDS["cgroupv2"]
    if syntax == "frag_id_expr":
        return "integer"
    if syntax == "tunnel_typeof_expr":
        return "boolean" if tokens[-1] == "path" else "integer"
    if syntax == "tcp_option_expr":
        return "boolean" if len(tokens) == 3 else "integer"
    if syntax == "osf_expr":
        key = tokens[3] if tokens[1] == "ttl" else tokens[1]
        return "string" if key in {"name", "version"} else None
    if syntax == "numgen_expr" and tokens[1] in {"inc", "random"}:
        return "integer"
    if syntax == "at_expr" and len(tokens) == 6 and tokens[1] in {"ll", "nh", "th", "ih"}:
        return "integer"
    return None


def resolve_datatype(
    term: DatatypeTerm, origin: str, family: str | None, *, map_value: bool,
) -> str | None:
    """Return a datatype name, or None when the source does not determine one here."""
    name = " ".join(term.tokens)
    if map_value and (name in _OBJECT_VALUES or name in {"verdict", "queue"}):
        return name
    if map_value and origin == "typeof" and name in _CT_OBJECT_VALUES:
        return name
    if origin == "type":
        return name if name in _DATATYPES else None
    return _infer(term, family)
