# Josev patch

`josev-0.31.2-chargetronic.patch` changes Josev 0.31.2 (SwitchEV iso15118,
Apache License 2.0; the patch is under the same licence) where its ISO 15118-20
AC EV does not do what the standard asks. Upstream development of Josev has
stopped, so the patch is kept here and applied when the EV image is built
(`../Dockerfile`). The settings are read from the environment by the new
module `iso15118/evcc/harness_ext.py`; without them the EV behaves as before,
apart from the fixes in the first three rows.

| What | Upstream 0.31.2 | Patched | Requirement |
|---|---|---|---|
| Header time stamps | seconds of local time | microseconds of SECC time: SessionSetupReq carries UTC, SessionSetupRes sets the offset, every later stamp rises | V2G20-1534 to -1537 |
| EVPowerProfile TimeAnchor | 0 | Scheduled: the schedule's TimeAnchor; Dynamic: now in SECC time | V2G20-1861 |
| A failed TCP/TLS connection | the EV waits forever | a new SDP cycle after `EV_RETRY_DELAY_S` (2 s); when all cycles are used up the process ends (the entrypoint starts it again) | — |
| Notifications in AC_ChargeLoopRes | the session ends on anything but Terminate and ServiceRenegotiation | ScheduleRenegotiation: renegotiation on the side stream 0x8101 (AC_ChargeParameterDiscovery → ScheduleExchange, repeated while Ongoing → PowerDelivery ScheduleRenegotiation), then the loop on the main stream; Pause: PowerDelivery Stop and SessionStop Pause, or a standby period (`EV_ON_PAUSE=standby`); ExitStandby: PowerDelivery Start; MeteringConfirmation (PnC only): ignored | V2G20-1045 to -1050, -2317, -2714, -1850, -1854, -1960 |
| Answers on 0x8101 | decoded with the common schema | the waiting state names the schema (AC for AC_ChargeParameterDiscoveryRes) | V2G20-1047 |
| Control mode | the first parameter set offered | `EV_CONTROL_MODE` = dynamic (default) or scheduled; the connector of the set picked (single-phase, three-phase) is logged | V2G20-1464 |
| TLS 1.3 key exchange | pinned to secp256r1 (not allowed) | OpenSSL's default list, or one group from `EV_TLS_GROUP` (secp521r1, X448) | V2G20-2319, -2674 |
| MeterInfoRequested | always false | `EV_METER_INFO=1`: true in every AC_ChargeLoopReq; the MeterInfo received is logged | V2G20-1082 |
| EV-initiated renegotiation | none | `EV_RENEG_AFTER_LOOPS=N`: once, after N loops | V2G20-1046, -1846 |
| EV-initiated standby | none | `EV_STANDBY_AFTER_LOOPS=N`: PowerDelivery Standby (profile at 0 W) after N loops, PowerDelivery Start after `EV_STANDBY_LOOPS` (3) loops in standby | V2G20-2193, -2116, -2113, -1393 |
| Faulty power profile (test only) | none | `EV_PROFILE_SCALE=N`: the Scheduled EVPowerProfile asks N times the offered power | V2G20-478 |
| Service renegotiation (ServiceRenegotiation in the loop answer) | PowerDelivery Stop and SessionStop ServiceRenegotiation, then nothing sent (the EV waits) and a stop reason that ends the session | after SessionStopRes: ServiceDiscoveryReq in the same session, the services and parameter sets negotiated afresh | — |
| Loop pace (test only) | `chargeLoopDelay` of the config | `EV_LOOP_DELAY_S=N`: N s between charge loops, so the station can change something while the EV charges | — |
| PowerDelivery after a pause asked by the SECC | — | SessionStopReq with ChargingSession Pause | V2G20-1540 |

This EV sends one request at a time: during a renegotiation the main loop
waits for the side stream (three exchanges, well inside the loop's timeouts).

Checked without a network (`../tests/test_patch.py`, in the EV image:
`docker compose -f compose/harness.yml run --rm --no-deps --entrypoint python ev /ev/tests/test_patch.py`):
for both control modes, the EV's next request for each SECC answer, encoded
and decoded with Josev's EXI codec. The same requests were stepped through
Kemi's ISO 15118-20 engine (same code as Imatra's): renegotiation on 0x8101,
standby entry and MeterInfo are accepted; leaving the standby period with
PowerDelivery Start is refused (FAILED_SequenceError, "PowerDelivery(Start)
while charging"), a server bug to fix in Imatra and Kemi.

To change the patch: install `iso15118==0.31.2` in a fresh virtual
environment, copy its `iso15118` package into an empty git repository, commit,
apply the patch (`patch -p1`), change, and write `git diff -- '*.py'` back
here.
