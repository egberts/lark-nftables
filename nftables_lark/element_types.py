"""Check statically recognizable collection elements in their nftables type context."""
from __future__ import annotations

import ipaddress
import re
import socket

from .ast import ElementValue
from .datatypes import OBJECT_DATATYPES, parse_integer


_INTEGER = re.compile(r"-?(?:0[xX][0-9a-fA-F]+|[0-9]+)\Z")
_LINK_ADDRESS = re.compile(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2})*\Z")
_STRING_TYPES = {"string", "ifname"}
_ADDRESS_WIDTHS = {"ipv4_addr": 32, "ipv6_addr": 128}
_NUMERIC_WIDTHS = {
    **_ADDRESS_WIDTHS,
    **dict.fromkeys(("inet_proto", "nf_proto", "icmp_type", "icmp_code", "icmpv6_type", "icmpv6_code",
                     "icmpx_code", "tcp_flag", "dccp_pkttype", "igmp_type", "mh_type", "day", "ct_dir",
                     "pkt_type"), 8),
    **dict.fromkeys(("inet_service", "ether_type", "iface_type", "arp_op", "queue"), 16),
    **dict.fromkeys(("mark", "iface_index", "uid", "gid", "realm", "tc_handle", "devgroup",
                     "ct_state", "ct_status", "ct_event", "ct_id", "fib_addrtype", "hour"), 32),
    "cgroupv2": 64, "time": 64, "ct_label": 128, "boolean": 1, "ecn": 2, "dscp": 6,
}


def datatype_width(name: str) -> int | None:
    """Return the known width in bits, leaving variable-size types unspecified."""
    return _NUMERIC_WIDTHS.get(name)


def _address_datatype(spelling):
    # inet_aton parses native IPv4 octal/hex and abbreviated notation without
    # asking the system resolver to look up a hostname.
    try:
        address = ipaddress.ip_interface(spelling)
    except ValueError:
        host, slash, prefix = spelling.partition("/")
        if any(char.isspace() for char in host):
            return None
        if not slash or (prefix.isascii() and prefix.isdigit() and len(prefix.lstrip("0")) <= 2):
            try:
                socket.inet_aton(host)
            except (OSError, ValueError):
                return None
            if not slash or int(prefix.lstrip("0") or "0") <= 32:
                return "ipv4_addr"
        return None
    return "ipv4_addr" if address.version == 4 else "ipv6_addr"


def _numeric_mismatch(spelling, expected):
    if expected not in _NUMERIC_WIDTHS and expected not in {"integer", "bitmask", "lladdr", "ether_addr"}:
        return "an integer literal"
    try:
        number = parse_integer(spelling)
    except ValueError:
        return "an invalid integer literal"
    width = 48 if expected == "ether_addr" else _NUMERIC_WIDTHS.get(expected)
    if width is not None and not 0 <= number < 2 ** width:
        return f"an integer outside the {width}-bit unsigned range"
    return None


def _scalar_mismatch(value, expected):
    syntax = value.syntax
    tokens = value.tokens
    if syntax == "verdict_expr":
        return None if expected == "verdict" else "a verdict"
    signed_integer = syntax == "value_unary" and len(tokens) == 2 and tokens[0] == "-"
    if syntax not in {
        "identifier", "symbol_expr", "string_expr", "integer_expr",
        "ipv4_expr", "ipv4_cidr_expr", "ipv6_expr", "mac_expr", "protocol_value",
        "wildcard_expr",
    } and not signed_integer:
        return None  # A variable or computed expression needs more than literal checking.

    spelling = "".join(tokens)
    if syntax == "string_expr":
        spelling = spelling[1:-1]
    if syntax == "wildcard_expr":
        return "a wildcard"
    if expected == "verdict":
        return "a value without a verdict"
    if expected in _STRING_TYPES:
        if expected == "ifname" and "\\" not in spelling and len(spelling.encode("utf-8")) > 15:
            return "an interface name longer than 15 bytes"
        return None
    if expected in OBJECT_DATATYPES:
        return None if syntax in {"identifier", "symbol_expr", "string_expr"} else "a value without an object name"

    if _INTEGER.fullmatch(spelling):
        return _numeric_mismatch(spelling, expected)
    if _LINK_ADDRESS.fullmatch(spelling) and (syntax == "mac_expr" or expected in {"lladdr", "ether_addr"}):
        if expected == "lladdr" or (expected == "ether_addr" and spelling.count(":") == 5):
            return None
        return "an incompatible link-layer address literal"
    address = _address_datatype(spelling)
    if address is not None:
        return None if address == expected else f"an {address} literal"
    if syntax in {"ipv4_expr", "ipv4_cidr_expr", "ipv6_expr", "mac_expr"}:
        return "an incompatible or malformed address literal"
    if expected in _ADDRESS_WIDTHS:
        if ":" in spelling or "/" in spelling or any(char.isspace() for char in spelling):
            return "an invalid address or hostname"
        return None  # Hostnames are valid inputs and can require a resolver.
    if expected in {"lladdr", "ether_addr", "integer", "bitmask"}:
        return "an incompatible text literal"
    # Ports, protocols, IDs, and other named numeric types can accept symbolic
    # names supplied by nftables or the local environment.
    return None


def _component_mismatches(value, expected):
    if value.syntax == "range":
        for endpoint in value.parts:
            yield from _component_mismatches(endpoint, expected)
        return
    if value.syntax == "prefix":
        base, length = value.parts
        yield from _component_mismatches(base, expected)
        if length.syntax == "integer_expr" and expected in _NUMERIC_WIDTHS:
            try:
                bits = parse_integer(length.tokens[0])
            except ValueError:
                return
            if not 0 <= bits <= _NUMERIC_WIDTHS[expected]:
                yield length.span, f"prefix length {bits} is outside the range for {expected}"
        return
    mismatch = _scalar_mismatch(value, expected)
    if mismatch:
        yield value.span, f"expected {expected}, got {mismatch} ({' '.join(value.tokens)!r})"


def datatype_mismatches(value: ElementValue, types: tuple[str | None, ...], *, key: bool):
    """Yield source-located mismatches for one key or value and its expected components."""
    if key and value.syntax == "wildcard_expr":
        return
    if value.syntax in {"variable_expr", "at_expr", "set_literal", "operation", "unresolved_constant"}:
        return
    if value.syntax == "range" and len(types) > 1:
        for endpoint in value.parts:
            yield from datatype_mismatches(endpoint, types, key=key)
        return

    components = value.parts if value.syntax == "concatenation" else (value,)
    if len(components) != len(types):
        expected = " . ".join(datatype or "?" for datatype in types)
        yield value.span, f"expected {len(types)} component(s) ({expected}), got {len(components)}"
        return
    for component, datatype in zip(components, types):
        if datatype is not None:
            yield from _component_mismatches(component, datatype)
