# Test charging station

A charging station with the Chargetronic module built in: `type station`,
`topology: integrated`. It sets its own PWM and speaks ISO 15118-2 or ISO 15118-20
AC to the EV.

## Does

| Side | Messages | Notes |
|---|---|---|
| Imatra | `v2g/up`, `v2g/down`, `trace` | requests, `open` / `closed`, `sampled` |
| Imatra | `cl/push`, `ctrl` (`ttl_renew`), `cmd/ack` | Charging Loop cache, one algorithm for both protocol versions (Imatra ADR-005, `station/cache.py`): payload type and the first `req_bits` bits compared, a rising time stamp written at `res_ts_bit` when set, `last_ts` in `v2g/up` |
| Imatra | `config` | applies `loop_sample_s`, `ttl_s`, `heartbeat_s`, `cache_enabled`, `digital_mode`, `hlc_wait_s`, `telemetry_s` |
| Imatra | `status`, `cp`, `cp/set`, `power/set` | the station sets its own PWM |
| Imatra | `telemetry/energy` | values derived from the current limit |
| Test layer | `cred/req` → `cred/res` | certificate for the deployment |
| Test layer | `sign/req` → `sign/res` | remote signing of the TLS handshake with the EV: `ecdsa-p256-sha256` (TLS 1.2), `ecdsa-p521-sha512` (TLS 1.3) |
| EV | SDP, V2GTP, ISO 15118-2 AC EIM, TLS 1.2 ECDHE-ECDSA | virtual link (IPv6 link-local), no SLAC |
| EV | ISO 15118-20 AC EIM (payload types 0x8002, 0x8003, 0x8101), TLS 1.3 | chosen when the EV's ClientHello offers TLS 1.3: TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256, groups secp521r1 or x448, the P-521 SECC certificate of the test layer (`secc20` in the bootstrap package); the vehicle certificate is asked for but its chain is not checked (as in Imatra) |

Settings come only from the bootstrap package issued by the test layer.

## Allowed by the contract, never produced

- `battery_pct` in `status`: the station has no battery of its own, so the
  `supply` rule never opens a window.
- Final SoC read (DIN 70121): triggered only for DIN-only EVs; the test EV
  uses ISO 15118-2 AC.

## Does not

- SLAC, PLC modem driver, CP hardware, meter.
- Ed448 certificates (ISO 15118-20 allows them next to P-521).
- Any production endpoint, root or credential.

## Run

Started with the rest of the harness by [`../compose/up.sh`](../compose/up.sh).
On its own:

```sh
python -m station --bootstrap dev-01.json --v2g-subnet fd15:118::/64   # with the test layer
python -m station --device-id dev-01 --cert c.pem --key k.pem --ca ca.pem --address mqtt:8883  # PKI_MODE=own
```

After the EV closed its last connection the station unplugs (10 s), and
plugs in again after `--replug-s` seconds (0 = never).

Values the station cannot know without decoding EXI are stubs: telemetry
current is the basic-mode limit or 16 A; energy is integrated from it.

## Requirements

TK-1, TK-2, TK-3, TK-4, TK-6, TK-8, TK-9, TK-11, TK-12, TK-13 — see
[`../docs/requirements.md`](../docs/requirements.md).
