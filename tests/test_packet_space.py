from itertools import product

import pytest

from nftables_lark.packet_space import TCP, UDP, IPv4Packet, IPv4PacketSpace, IPv4Region, Interval


def test_inclusive_adjacent_intervals():
    left = Interval(0, 1)
    right = Interval(2, 3)
    assert left.intersection(right) is None
    assert left.intersection(Interval(1, 2)) == Interval(1, 1)

    space = IPv4PacketSpace((IPv4Region(source=left), IPv4Region(source=right)))
    expected = IPv4PacketSpace((IPv4Region(source=Interval(0, 3)),))
    assert space.difference(expected).is_empty()
    assert expected.difference(space).is_empty()


def test_ipv4_full_space_distinguishes_unavailable_ports_from_zero():
    full = IPv4PacketSpace.full()
    empty = IPv4PacketSpace()
    assert empty.is_empty() and empty.representative() is None
    assert full.intersection(empty).is_empty()
    assert full.difference(full).is_empty()
    assert full.union(empty).regions == full.regions

    last_address = Interval(2**32 - 1, 2**32 - 1)
    tcp = Interval(TCP, TCP)
    no_ports = IPv4Region(source=last_address, protocol=tcp)
    zero = Interval(0, 0)
    max_port = Interval(65535, 65535)
    visible = IPv4Region(source=last_address, protocol=tcp, source_port=zero, destination_port=max_port)
    assert no_ports.intersection(visible) is None
    assert full.intersection(IPv4PacketSpace((no_ports,))).representative() == IPv4Packet(2**32 - 1, 0, TCP)
    assert full.intersection(IPv4PacketSpace((visible,))).representative() == IPv4Packet(2**32 - 1, 0, TCP, 0, 65535)

    ports_only = full.difference(IPv4PacketSpace((IPv4Region(),)))
    assert {region.protocol for region in ports_only.regions} == {tcp, Interval(UDP, UDP)}
    assert all(region.source_port == region.destination_port == Interval(0, 65535) for region in ports_only.regions)


def test_invalid_packet_regions():
    with pytest.raises(ValueError, match="low endpoint"):
        Interval(9, 8)
    with pytest.raises(TypeError, match="integers"):
        Interval(0, 1.5)
    with pytest.raises(ValueError, match="within"):
        IPv4Region(source=Interval(0, 2**32))
    with pytest.raises(ValueError, match="within"):
        IPv4Region(protocol=Interval(0, 256))
    with pytest.raises(ValueError, match="specified together"):
        IPv4Region(protocol=Interval(TCP, TCP), source_port=Interval(0, 0))
    with pytest.raises(ValueError, match="single TCP or UDP"):
        IPv4Region(protocol=Interval(1, 1), source_port=Interval(0, 0), destination_port=Interval(0, 0))
    with pytest.raises(ValueError, match="within"):
        IPv4Region(protocol=Interval(UDP, UDP), source_port=Interval(-1, 0), destination_port=Interval(0, 0))


def test_space_operations_match_exhaustive_small_packet_fixture():
    all_values = Interval(0, 2)
    low = Interval(0, 1)
    high = Interval(1, 2)
    tcp = Interval(TCP, TCP)
    left = IPv4PacketSpace((IPv4Region(all_values, low, tcp, all_values, high),
                            IPv4Region(low, all_values, tcp)))
    right = IPv4PacketSpace((IPv4Region(high, all_values, tcp, low, low),
                             IPv4Region(all_values, high, tcp)))

    def count(space, packet):
        return sum(
            region.source.low <= packet.source <= region.source.high
            and region.destination.low <= packet.destination <= region.destination.high
            and region.protocol.low <= packet.protocol <= region.protocol.high
            and ((region.source_port is None and packet.source_port is None)
                 or (region.source_port is not None and packet.source_port is not None
                     and region.source_port.low <= packet.source_port <= region.source_port.high
                     and region.destination_port.low <= packet.destination_port <= region.destination_port.high))
            for region in space.regions
        )

    union = left.union(right)
    intersection = left.intersection(right)
    difference = left.difference(right)
    for source, destination, ports in product(range(3), range(3), [(None, None), *product(range(3), repeat=2)]):
        packet = IPv4Packet(source, destination, TCP, *ports)
        in_left = destination <= 1 and ports[1] in (1, 2) if ports[0] is not None else source <= 1
        in_right = source >= 1 and max(ports) <= 1 if ports[0] is not None else destination >= 1
        assert count(union, packet) == (in_left or in_right)
        assert count(intersection, packet) == (in_left and in_right)
        assert count(difference, packet) == (in_left and not in_right)
    for result in (union, intersection, difference):
        assert count(result, result.representative()) == 1
