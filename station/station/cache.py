"""The device's Charging Loop cache algorithm (Imatra ADR-005), one for
ISO 15118-2 and ISO 15118-20: a request hits when its payload type is the
pair's and its first ``req_bits`` bits are those of the cached request (all of
it when absent); the answer is sent as it is, or with a fresh time stamp
written at ``res_ts_bit`` when that is set. No EXI is decoded here."""

from __future__ import annotations

TS_BITS = 64  # eight 7-bit EXI groups
TS_MIN, TS_MAX = 1 << 49, (1 << 56) - 1


def prefix_match(cached: bytes, req: bytes, bits: int | None) -> bool:
    """The first ``bits`` bits of req equal those of cached (None: all bytes)."""
    if bits is None:
        return cached == req
    if bits < 0 or len(cached) * 8 < bits or len(req) * 8 < bits:
        return False
    full, rest = divmod(bits, 8)
    if cached[:full] != req[:full]:
        return False
    if rest:
        m = (0xFF << (8 - rest)) & 0xFF
        return cached[full] & m == req[full] & m
    return True


def write_ts(msg: bytes, at: int, t: int) -> bytes:
    """A copy of msg with t (microseconds) as an EXI unsigned integer of eight
    7-bit groups, least significant first, each octet with its continuation
    bit, MSB first into the bit stream at bit offset ``at``."""
    if not TS_MIN <= t <= TS_MAX:
        raise ValueError(f"time stamp {t} outside [2^49, 2^56)")
    if at < 0 or at + TS_BITS > len(msg) * 8:
        raise ValueError(f"time stamp field at bit {at} outside {len(msg)} bytes")
    b = bytearray(msg)
    bit = at
    for g in range(TS_BITS // 8):
        octet = (t >> (7 * g)) & 0x7F
        if g < TS_BITS // 8 - 1:
            octet |= 0x80
        for i in range(7, -1, -1):
            m = 1 << (7 - (bit & 7))
            if (octet >> i) & 1:
                b[bit >> 3] |= m
            else:
                b[bit >> 3] &= ~m & 0xFF
            bit += 1
    return bytes(b)


def read_ts(msg: bytes, at: int) -> int:
    """The time stamp write_ts wrote (tests)."""
    t = 0
    for g in range(TS_BITS // 8):
        octet = 0
        for i in range(8):
            bit = at + 8 * g + i
            octet = (octet << 1) | ((msg[bit >> 3] >> (7 - (bit & 7))) & 1)
        t |= (octet & 0x7F) << (7 * g)
    return t


def next_ts(now_us: int, pair_ts: int, last: int) -> int:
    """Every time stamp the EV gets rises (V2G20-1537): above the device's
    clock, the pair's own and the last one written."""
    return max(now_us, pair_ts + 1, last + 1)
