"""The station's protocol logic, every message checked against the contracts."""

import asyncio
import base64
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "station"), str(ROOT / "conformance")]

from conformance import load  # noqa: E402
from station.core import Station  # noqa: E402

C = load()
b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731


class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


def make():
    sent = []
    clock = Clock()
    st = Station("dev-01", lambda s, p, q, r: sent.append((f"dev/dev-01/{s}", json.loads(json.dumps(p)), q, r)),
                 clock=clock)
    return st, sent, clock


def check(sent):
    problems = [str(p) for t, p, _q, _r in sent for p in C.check(t, p)]
    assert problems == [], problems


def of(sent, suffix):
    return [p for t, p, _q, _r in sent if t.endswith("/" + suffix)]


def down(st, seq, exi=b"\x80res", cl=None, close=False):
    m = {"v": 1, "conn": st.conn.id, "seq": seq, "pt": 32769, "exi": b64(exi), "t_srv_rx": 1, "t_srv_tx": 2}
    if cl:
        m["cl"] = cl
    if close:
        m["close"] = True
    st.on_message("v2g/down", json.dumps(m).encode())


def pair(ver, req=b"\x80loop", res=b"\x80loopres", ttl=1200, cid=0, term=None):
    p = {"ver": ver, "req": b64(req), "res": b64(res), "ttl_s": ttl}
    if cid:
        p["command_id"] = cid
    if term:
        p["term"] = [b64(x) for x in term]
    return p


def test_session_with_cache():
    async def go():
        st, sent, clock = make()
        st.loop = asyncio.get_running_loop()
        st.connected()
        st.plug_in()
        st.ev_open("TLSv1.2 ECDHE-ECDSA-AES128-SHA256")
        # a session-setup request goes to the server and gets its answer
        t = asyncio.create_task(st.ev_request(b"\x80setup", 20))
        await asyncio.sleep(0)
        down(st, 1, b"\x80setupres")
        assert await t == (b"\x80setupres", False)
        # the first loop request: a miss; the answer brings the pair
        t = asyncio.create_task(st.ev_request(b"\x80loop", 13))
        await asyncio.sleep(0)
        down(st, 2, b"\x80loopres", cl=pair(1, cid=7))
        assert await t == (b"\x80loopres", False)
        assert of(sent, "cmd/ack")[-1]["result"] == "installed" and of(sent, "cmd/ack")[-1]["command_id"] == 7
        assert of(sent, "cp")[-1]["ev"] == "C"
        # loop hits: answered locally; one sampled copy per loop_sample_s
        ups = len(of(sent, "v2g/up"))
        for _ in range(3):
            assert await st.ev_request(b"\x80loop", 13) == (b"\x80loopres", False)
        sampled = [u for u in of(sent, "v2g/up")[ups:] if u.get("sampled")]
        assert len(sampled) == 1
        clock.t += 31
        await st.ev_request(b"\x80loop", 13)
        assert len([u for u in of(sent, "v2g/up") if u.get("sampled")]) == 2
        # an older pair is stale, a pair for another connection is dropped
        st.on_message("cl/push", json.dumps({"v": 1, "conn": st.conn.id, "cl": pair(1)}).encode())
        assert of(sent, "cmd/ack")[-1]["result"] == "stale"
        n = len(of(sent, "cmd/ack"))
        st.on_message("cl/push", json.dumps({"v": 1, "conn": "other", "cl": pair(5)}).encode())
        assert len(of(sent, "cmd/ack")) == n
        # end of session
        t = asyncio.create_task(st.ev_request(b"\x80stop", 12))
        await asyncio.sleep(0)
        down(st, st.conn.seq, b"\x80stopres", close=True)
        assert await t == (b"\x80stopres", True)
        st.ev_closed("server closed the connection")
        st.unplug()
        assert of(sent, "cp")[-1]["event"] == "unplugged" and "plugged_ms" in of(sent, "cp")[-1]
        plugged = [c for c in of(sent, "cp") if c.get("event") == "plugged"][0]
        assert all(u["plug"] == plugged["plug"] for u in of(sent, "v2g/up"))
        check(sent)
    asyncio.run(go())


def test_ttl_expiry_runs_the_termination_scenario():
    async def go():
        st, sent, clock = make()
        st.loop = asyncio.get_running_loop()
        st.plug_in()
        st.ev_open("")
        t = asyncio.create_task(st.ev_request(b"\x80loop", 13))
        await asyncio.sleep(0)
        down(st, 1, b"\x80loopres", cl=pair(1, ttl=60, term=[b"\x80stopcs", b"\x80pd", b"\x80ss"]))
        await t
        clock.t += 30
        st.on_message("ctrl", json.dumps({"v": 1, "cmd": "ttl_renew", "ttl_s": 60, "t_srv": 1}).encode())
        clock.t += 50  # renewed: still valid
        assert await st.ev_request(b"\x80loop", 13) == (b"\x80loopres", False)
        clock.t += 61  # silent past the TTL
        out = [await st.ev_request(b"\x80loop", 13) for _ in range(4)]
        assert out == [(b"\x80stopcs", False), (b"\x80pd", False), (b"\x80ss", False), (None, True)]
        st.on_message("cl/push", json.dumps({"v": 1, "conn": st.conn.id, "cl": pair(2)}).encode())
        assert of(sent, "cmd/ack")[-1]["result"] == "rejected"
        assert any(tr.get("term") for tr in of(sent, "trace"))
        check(sent)
    asyncio.run(go())


def test_no_answer_closes():
    async def go():
        st, sent, _ = make()
        st.loop = asyncio.get_running_loop()
        st.plug_in()
        st.ev_open("")
        assert await st.ev_request(b"\x80setup", 20, timeout=0.05) == (None, True)
        check(sent)
    asyncio.run(go())


def test_config_power_cp_set_and_basic_mode():
    st, sent, clock = make()
    st.connected()
    st.on_message("config", json.dumps({"v": 1, "ver": 3, "rev": 1, "heartbeat_s": 30, "hlc_wait_s": 5,
                                        "telemetry_s": 10}).encode())
    assert of(sent, "status")[-1]["config_ver"] == 3
    st.on_message("config", json.dumps({"v": 1, "ver": 2, "rev": 0, "heartbeat_s": 99}).encode())
    assert st.config["heartbeat_s"] == 30  # older version ignored
    st.plug_in()
    clock.t += 6
    st.basic_if_no_hlc()
    assert of(sent, "cp")[-1]["mode"] == "basic" and of(sent, "cp")[-1]["ev"] == "C"
    st.on_message("power/set", json.dumps({"v": 1, "ver": 1, "command_id": 9, "limit_a": 10, "ttl_s": 600,
                                           "t_srv": 1}).encode())
    ack = of(sent, "cmd/ack")[-1]
    assert ack["result"] == "applied" and ack["command_id"] == 9 and ack["kind"] == "power"
    assert of(sent, "cp")[-1]["limit_a"] == 10
    st.on_message("power/set", json.dumps({"v": 1, "ver": 1, "limit_a": 12, "ttl_s": 600, "t_srv": 1}).encode())
    assert of(sent, "cmd/ack")[-1]["result"] == "stale"
    clock.t += 10
    st.telemetry()
    tel = of(sent, "telemetry/energy")[-1]
    assert tel["i_a"] == [10.0] and tel["p_total_w"] == 2300 and tel["e_wh"] > 0
    st.on_message("power/set", json.dumps({"v": 1, "ver": 2, "limit_a": 0, "ttl_s": 600, "t_srv": 1}).encode())
    assert of(sent, "cmd/ack")[-1]["result"] == "cleared"
    st.on_message("cp/set", json.dumps({"v": 1, "mode": "transit"}).encode())
    assert of(sent, "cp")[-1]["mode"] == "transit" and of(sent, "cp")[-1]["out"] == "transit"
    st.on_message("cp/set", json.dumps({"v": 1, "cmd": "restart", "via": "X1", "hold_s": 3}).encode())
    assert of(sent, "cp")[-2]["out"] == "X1"
    st.on_message("cp/set", b"not json")
    check(sent)
    if os.environ.get("CONTRACT_OUT"):
        with open(os.environ["CONTRACT_OUT"], "w") as f:
            for t, p, _q, _r in sent:
                f.write(json.dumps({"topic": t, "payload": p}) + "\n")


def test_retain_and_qos_follow_the_contract():
    st, sent, _ = make()
    st.connected()
    st.plug_in()
    st.heartbeat()
    for t, _p, q, r in sent:
        if t.endswith(("/status", "/cp")):
            assert q == 1 and r is True, t


def test_iso20_cache_one_algorithm():
    """ISO 15118-20 (ADR-005): the loop request changes every time; the pair
    compares its payload type and first req_bits bits, writes a rising time
    stamp into each answer and reports the last one in v2g/up."""
    from station.cache import TS_MIN, read_ts

    async def go():
        st, sent, clock = make()
        st.loop = asyncio.get_running_loop()
        st.plug_in()
        st.ev_open("TLSv1.3 TLS_AES_256_GCM_SHA384")
        req = bytes(range(16))
        res = bytes(24)
        term = [bytes(24), bytes(20), bytes(20)]
        cl = pair(1, req=req, res=res, ttl=60, term=term)
        cl.update({"kind": "prefix", "pt": 0x8003, "req_bits": 92, "res_ts_bit": 92, "ts": TS_MIN + 10,
                   "term_pt": [0x8003, 0x8002, 0x8002], "term_ts_bit": [92, 92, 92]})
        t = asyncio.create_task(st.ev_request_pt(0x8003, req, 24))
        await asyncio.sleep(0)
        m = {"v": 1, "conn": st.conn.id, "seq": 1, "pt": 0x8003, "exi": b64(res), "cl": cl,
             "t_srv_rx": 1, "t_srv_tx": 2}
        st.on_message("v2g/down", json.dumps(m).encode())
        assert await t == (res, False, 0x8003)
        # the tail differs (time stamp, the EV's values): still a hit, from the cache
        other = req[:11] + bytes([req[11] & 0xF0 | 0x0F]) + b"\xff\xff\xff\xff"
        answers = [await st.ev_request_pt(0x8003, other, 24) for _ in range(3)]
        assert all(a[1:] == (False, 0x8003) and len(a[0]) == len(res) for a in answers)
        stamps = [read_ts(a[0], 92) for a in answers]
        assert stamps == sorted(set(stamps)) and stamps[0] > TS_MIN + 10
        assert answers[0][0][:11] == res[:11]  # only the time stamp field (bits 92..155) changes
        # a different message type (first bits) or payload type is a miss
        n = len(of(sent, "v2g/up"))
        t = asyncio.create_task(st.ev_request_pt(0x8002, req, 24))
        await asyncio.sleep(0)
        assert len(of(sent, "v2g/up")) == n + 1 and of(sent, "v2g/up")[-1]["pt"] == 0x8002
        assert of(sent, "v2g/up")[-1]["last_ts"] == stamps[-1]
        t.cancel()
        # silent past the TTL: the termination answers, each with its payload type and a rising stamp
        clock.t += 61
        out = [await st.ev_request_pt(0x8003, other, 24) for _ in range(3)]
        assert [o[2] for o in out] == [0x8003, 0x8002, 0x8002]
        tstamps = [read_ts(o[0], 92) for o in out]
        assert tstamps == sorted(set(tstamps)) and tstamps[0] > stamps[-1]
        check(sent)
    asyncio.run(go())


def test_iso2_pair_with_req_bits_is_the_same_as_byte_compare():
    """ISO 15118-2 pairs from the -20 engine carry pt, req_bits (the whole
    request) and no time stamp: the answer goes out unchanged."""
    async def go():
        st, sent, _ = make()
        st.loop = asyncio.get_running_loop()
        st.plug_in()
        st.ev_open("")
        t = asyncio.create_task(st.ev_request(b"\x80loop", 13))
        await asyncio.sleep(0)
        cl = pair(1)
        cl.update({"pt": 0x8001, "req_bits": len(b"\x80loop") * 8, "term_pt": []})
        down(st, 1, b"\x80loopres", cl=cl)
        await t
        assert await st.ev_request(b"\x80loop", 13) == (b"\x80loopres", False)
        assert (await st.ev_request(b"\x80loo!", 13, timeout=0.01)) == (None, True)
        check(sent)
    asyncio.run(go())
