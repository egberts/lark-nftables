"""Static attachment and packet protocol checks for Pass 2."""
from __future__ import annotations

from .constant_eval import evaluate_constant
from .datatypes import parse_integer


_IP_HOOKS = {"prerouting", "input", "forward", "output", "postrouting"}
_HOOKS = {
    "ip": _IP_HOOKS, "ip6": _IP_HOOKS, "bridge": _IP_HOOKS,
    "inet": _IP_HOOKS | {"ingress"},
    "arp": {"input", "output"}, "netdev": {"ingress", "egress"},
}
_IP_FAMILIES = {"ip", "ip6", "inet"}
_CHAIN_TYPES = {
    "filter": _HOOKS,
    "nat": dict.fromkeys(_IP_FAMILIES, _IP_HOOKS - {"forward"}),
    "route": dict.fromkeys(_IP_FAMILIES, {"output"}),
}
_PACKET_FAMILIES = {"ip": {"ip"}, "ip6": {"ip6"}, "inet": {"ip", "ip6"}, "arp": {"arp"}}
_NETWORK_HEADERS = {"ip", "ip6", "arp"}
_TUNNEL_HEADERS = {"vxlan", "geneve", "gre", "gretap"}
_PROTOCOLS = {
    "icmp": 1, "igmp": 2, "tcp": 6, "udp": 17, "dccp": 33,
    "icmpv6": 58, "ipv6-icmp": 58, "icmp6": 58, "sctp": 132, "udplite": 136,
}
_NFPROTO = {"ip": "ip", "ipv4": "ip", 2: "ip", "ip6": "ip6", "ipv6": "ip6", 10: "ip6", "arp": "arp", 3: "arp"}
_NAT_HOOKS = {
    "snat": {"input", "postrouting"}, "masquerade": {"postrouting"},
    "dnat": {"prerouting", "output"}, "redirect": {"prerouting", "output"},
}
_REJECT_HOOKS = {family: _IP_HOOKS - {"postrouting"} for family in _IP_FAMILIES}
_REJECT_HOOKS["inet"] = _REJECT_HOOKS["inet"] | {"ingress"}
_REJECT_HOOKS["bridge"] = {"input", "prerouting"}


def attachment_problems(site, has_hook):
    """Yield errors at declarations without relying on current kernel state."""
    family = site.table[0]
    if site.kinds == ("flowtable",):
        if family not in _IP_FAMILIES:
            yield "family-context", f"Flowtables are unavailable in family {family!r}", site.span
        for hook in site.hooks:
            if hook.name != "ingress":
                yield "hook-context", f"Flowtable {site.name!r} requires the ingress hook", hook.span
        return
    for hook in site.hooks:
        chain_type = _CHAIN_TYPES.get(hook.chain_type)
        if chain_type is None:
            yield "chain-context", f"Unknown base chain type {hook.chain_type!r}", hook.type_span
        elif family not in chain_type:
            yield "family-context", (
                f"Base chain type {hook.chain_type!r} is unavailable in family {family!r}"
            ), hook.type_span
        elif hook.name not in chain_type[family]:
            yield "hook-context", (
                f"Hook {hook.name!r} is unavailable for a {hook.chain_type} chain in family {family!r}"
            ), hook.span
        elif hook.name in {"ingress", "egress"} and not hook.has_device:
            yield "hook-context", f"Base chain {site.name!r} at hook {hook.name!r} has no device attachment", hook.span
        elif hook.has_device and hook.name not in {"ingress", "egress"}:
            yield "hook-context", f"Hook {hook.name!r} does not support a device attachment", hook.span
    if not has_hook:
        for span in site.policies:
            yield "chain-context", f"Policy on regular chain {site.name!r} requires a base chain hook", span


def _scalar(value):
    if value.syntax == "integer_expr":
        return parse_integer(value.tokens[0])
    if value.syntax in {"protocol_value", "symbol_expr", "identifier"}:
        return value.tokens[0]
    return None


def _guard_values(fact, references):
    values = []
    for expression in fact.values:
        value = evaluate_constant(expression, references, lambda span, message: None)
        if value.syntax == "set_literal":
            if any(member.value is not None for member in value.members):
                return ()
            values.extend(_scalar(member.key) for member in value.members)
        else:
            values.append(_scalar(value))
    return tuple(values) if None not in values else ()


def _statement_problems(name, family, hook):
    if name in _NAT_HOOKS:
        if family not in _IP_FAMILIES:
            yield "family-context", f"{name} is unavailable in family {family!r}"
        elif hook is not None and hook.chain_type != "nat":
            yield "chain-context", f"{name} requires a nat chain"
        elif hook is not None and hook.name not in _NAT_HOOKS[name]:
            yield "hook-context", f"{name} is unavailable at hook {hook.name!r}"
    elif name == "fwd" and family != "netdev":
        yield "family-context", f"fwd is unavailable in family {family!r}"
    elif name == "flow":
        if family not in _IP_FAMILIES:
            yield "family-context", f"Flow offload is unavailable in family {family!r}"
        elif hook is not None and hook.name != "forward":
            yield "hook-context", f"Flow offload requires the forward hook, found {hook.name!r}"
    elif name == "reject":
        if family == "arp":
            yield "family-context", "reject is unavailable in family 'arp'"
        elif hook is not None and family in _REJECT_HOOKS and hook.name not in _REJECT_HOOKS[family]:
            yield "hook-context", f"reject is unavailable at hook {hook.name!r} in family {family!r}"


def rule_problems(rule, hook, references):
    family = rule.table[0]
    families = _PACKET_FAMILIES.get(family, _NETWORK_HEADERS)
    protocols = None
    # Tunnel selectors can change which header a following expression sees.
    tunneled = any(fact.kind == "header" and fact.name in _TUNNEL_HEADERS for fact in rule.facts)
    for fact in rule.facts:
        name = fact.name
        if fact.kind == "statement":
            for code, message in _statement_problems(name, family, hook):
                yield code, message, fact.span
        if tunneled:
            continue
        network = transport = set()
        if fact.kind == "header":
            if name in _NETWORK_HEADERS:
                network = {name}
            elif name in _PROTOCOLS:
                network = {"ip", "ip6"}
                transport = {_PROTOCOLS[name]}
        elif fact.kind == "guard":
            values = _guard_values(fact, references)
            if name in {"nfproto", "meta nfproto"}:
                if family in _IP_FAMILIES and all(value in _NFPROTO for value in values):
                    network = {_NFPROTO[value] for value in values}
            else:
                transport = {value if isinstance(value, int) else _PROTOCOLS.get(value) for value in values}
                # IPv6's immediate next header may be an extension header.
                if None in transport or (name == "ip6 nexthdr" and not transport.issubset(_PROTOCOLS.values())):
                    transport = set()
        elif fact.kind == "rewrite-protocol":
            protocols = None

        if network and families:
            previous = families
            families = families & network
            if not families:
                yield "family-context", (
                    f"{name} conflicts with the packet family in this rule ({', '.join(sorted(previous))})"
                ), fact.span
        if transport:
            if protocols is None:
                protocols = transport
            elif protocols:
                protocols = protocols & transport
                if not protocols:
                    yield "protocol-context", f"{name} conflicts with the transport protocol in this rule", fact.span
