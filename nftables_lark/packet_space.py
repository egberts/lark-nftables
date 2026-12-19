"""Interval sets over IPv4 packet fields and visible transport ports."""
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True, slots=True)
class Interval:
    """A nonempty, inclusive integer interval."""

    low: int
    high: int

    def __post_init__(self):
        if not isinstance(self.low, int) or not isinstance(self.high, int):
            raise TypeError("interval endpoints must be integers")
        if self.low > self.high:
            raise ValueError("interval low endpoint exceeds its high endpoint")

    def intersection(self, other: "Interval") -> "Interval | None":
        low = max(self.low, other.low)
        high = min(self.high, other.high)
        return Interval(low, high) if low <= high else None


TCP = 6
UDP = 17
_ADDRESSES = Interval(0, 2**32 - 1)
_PROTOCOLS = Interval(0, 255)
_PORTS = Interval(0, 65535)
MARK_RANGE = Interval(0, 2**32 - 1)
_FIELD_LIMITS = (_ADDRESSES.high, _ADDRESSES.high, _PROTOCOLS.high, MARK_RANGE.high, MARK_RANGE.high,
                 _PORTS.high, _PORTS.high)


@dataclass(frozen=True, slots=True)
class IPv4Packet:
    """A representative tuple of modeled fields."""

    source: int
    destination: int
    protocol: int
    source_port: int | None = None
    destination_port: int | None = None
    meta_mark: int = 0
    ct_mark: int = 0


@dataclass(frozen=True, slots=True)
class IPv4Region:
    """A product of intervals with a fixed transport-port visibility."""

    source: Interval = _ADDRESSES
    destination: Interval = _ADDRESSES
    protocol: Interval = _PROTOCOLS
    source_port: Interval | None = None
    destination_port: Interval | None = None
    meta_mark: Interval = MARK_RANGE
    ct_mark: Interval = MARK_RANGE

    def __post_init__(self):
        if (self.source_port is None) != (self.destination_port is None):
            raise ValueError("transport port intervals must be specified together")
        if self.source_port is not None and (
            self.protocol.low != self.protocol.high or self.protocol.low not in (TCP, UDP)
        ):
            raise ValueError("visible ports require a single TCP or UDP protocol")
        for field, maximum in zip(self._intervals(), _FIELD_LIMITS):
            if field.low < 0 or field.high > maximum:
                raise ValueError(f"packet field interval must be within 0..{maximum}")

    def _intervals(self) -> tuple[Interval, ...]:
        header = (self.source, self.destination, self.protocol, self.meta_mark, self.ct_mark)
        if self.source_port is None:
            return header
        assert self.destination_port is not None
        return (*header, self.source_port, self.destination_port)

    @staticmethod
    def _from_intervals(intervals: list[Interval]) -> "IPv4Region":
        source, destination, protocol, meta_mark, ct_mark, *ports = intervals
        return IPv4Region(source, destination, protocol, *ports, meta_mark=meta_mark, ct_mark=ct_mark)

    def intersection(self, other: "IPv4Region") -> "IPv4Region | None":
        if (self.source_port is None) != (other.source_port is None):
            return None
        shared = []
        for left, right in zip(self._intervals(), other._intervals()):
            overlap = left.intersection(right)
            if overlap is None:
                return None
            shared.append(overlap)
        return self._from_intervals(shared)

    def difference(self, other: "IPv4Region") -> tuple["IPv4Region", ...]:
        shared = self.intersection(other)
        if shared is None:
            return (self,)

        remaining = list(self._intervals())
        pieces = []
        # Peel off slices outside the overlap, narrowing one field at a time.
        for index, overlap in enumerate(shared._intervals()):
            original = remaining[index]
            if original.low < overlap.low:
                remaining[index] = Interval(original.low, overlap.low - 1)
                pieces.append(self._from_intervals(remaining))
            if overlap.high < original.high:
                remaining[index] = Interval(overlap.high + 1, original.high)
                pieces.append(self._from_intervals(remaining))
            remaining[index] = overlap
        return tuple(pieces)

    def representative(self) -> IPv4Packet:
        return IPv4Packet(self.source.low, self.destination.low, self.protocol.low,
                          None if self.source_port is None else self.source_port.low,
                          None if self.destination_port is None else self.destination_port.low,
                          self.meta_mark.low, self.ct_mark.low)


def _subtract(regions: Iterable[IPv4Region], excluded: Iterable[IPv4Region]) -> tuple[IPv4Region, ...]:
    remaining = tuple(regions)
    for cut in excluded:
        remaining = tuple(piece for region in remaining for piece in region.difference(cut))
        if not remaining:
            break
    return remaining


@dataclass(frozen=True, slots=True)
class IPv4PacketSpace:
    """A finite union of disjoint IPv4 regions."""

    regions: tuple[IPv4Region, ...] = ()

    def __post_init__(self):
        disjoint = []
        for region in self.regions:
            disjoint.extend(_subtract((region,), disjoint))
        object.__setattr__(self, "regions", tuple(disjoint))

    @classmethod
    def full(cls) -> "IPv4PacketSpace":
        """Include all IPv4 tuples, with separate visible TCP and UDP ports."""
        return cls((
            IPv4Region(),
            IPv4Region(protocol=Interval(TCP, TCP), source_port=_PORTS, destination_port=_PORTS),
            IPv4Region(protocol=Interval(UDP, UDP), source_port=_PORTS, destination_port=_PORTS),
        ))

    def is_empty(self) -> bool:
        return not self.regions

    def intersection(self, other: "IPv4PacketSpace") -> "IPv4PacketSpace":
        return IPv4PacketSpace(tuple(
            overlap for left in self.regions for right in other.regions
            if (overlap := left.intersection(right)) is not None
        ))

    def difference(self, other: "IPv4PacketSpace") -> "IPv4PacketSpace":
        return IPv4PacketSpace(_subtract(self.regions, other.regions))

    def union(self, other: "IPv4PacketSpace") -> "IPv4PacketSpace":
        return IPv4PacketSpace(self.regions + other.regions)

    def representative(self) -> IPv4Packet | None:
        return self.regions[0].representative() if self.regions else None
