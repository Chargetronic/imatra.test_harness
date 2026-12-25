"""In-process checks of the Josev patch (../patches): for both control modes, the
EV's next request for each SECC answer, encoded and decoded with Josev's EXI
codec (Java). No network, no station. Run in the EV image:

    python /ev/tests/test_patch.py

Exit code 0: all checks passed."""
import asyncio, os, sys, types
os.environ.setdefault("EV_CONTROL_MODE", "scheduled")
from iso15118.shared.settings import load_shared_settings
load_shared_settings()
from iso15118.shared.exi_codec import EXI
from iso15118.shared.exificient_exi_codec import ExificientEXICodec
EXI().set_exi_codec(ExificientEXICodec())
from iso15118.shared.messages.enums import Namespace, ISOV20PayloadTypes, ServiceV20, ControlMode, Protocol
from iso15118.shared.messages.v2gtp import V2GTPMessage
from iso15118.shared.messages.iso15118_20 import common_messages as cm, common_types as ct, ac
from iso15118.evcc.evcc_config import EVCCConfig
from iso15118.evcc.controller.simulator import SimEVController
from iso15118.evcc.states import iso15118_20_states as S
from iso15118.evcc import harness_ext
from iso15118.shared.comm_session import SessionStateMachine

SID = os.environ.get("SID", "0102030405060708")
cfg = EVCCConfig(supportedProtocols=["ISO_15118_20_AC"], supportedEnergyServices=["AC"], useTls=True, enforceTls=True)

def session(mode):
    cs = types.SimpleNamespace()
    cs.session_id = SID
    cs.protocol = Protocol.ISO_15118_20_AC
    cs.selected_energy_service = types.SimpleNamespace(service=ServiceV20.AC)
    cs.control_mode = mode
    cs.ev_controller = SimEVController(cfg)
    cs.config = types.SimpleNamespace(max_supporting_points=1024)
    cs.stop_reason = None
    cs.charging_session_stop_v20 = None
    cs.renegotiation_requested = False
    cs.selected_charging_type_is_ac = True
    cs.ev_processing = None
    cs.schedule_exchange_res = None
    return cs

def hdr(): return ct.MessageHeader(session_id=SID, timestamp=harness_ext.clock.now())
def status(n): return ct.EVSEStatus(notification_max_delay=0, evse_notification=n)
def rat(v): return ct.RationalNumber(exponent=0, value=v)

def loop_res(mode, n=None, meter=False):
    kw = dict(header=hdr(), response_code=ct.ResponseCode.OK)
    if n: kw["evse_status"] = status(n)
    if meter: kw["meter_info"] = ct.MeterInfo(meter_id="SECC", charged_energy_reading_wh=1234)
    if mode == ControlMode.SCHEDULED:
        kw["scheduled_params"] = ac.ScheduledACChargeLoopResParams()
    else:
        kw["dynamic_params"] = ac.DynamicACChargeLoopResParams(evse_target_active_power=rat(11000))
    return ac.ACChargeLoopRes(**kw)

def sched_res(mode, ongoing=False):
    kw = dict(header=hdr(), response_code=ct.ResponseCode.OK,
              evse_processing=ct.Processing.ONGOING if ongoing else ct.Processing.FINISHED)
    if not ongoing:
        if mode == ControlMode.SCHEDULED:
            entry = cm.PowerScheduleEntry(duration=86400, power=rat(11000))
            ps = cm.PowerSchedule(time_anchor=harness_ext.clock.now(), schedule_entry_list=cm.PowerScheduleEntryList(entries=[entry]))
            pl = cm.PriceLevelSchedule(time_anchor=ps.time_anchor, schedule_id=1, num_price_levels=1, schedule_entries=cm.PriceLevelScheduleEntryList(entries=[cm.PriceLevelScheduleEntry(duration=86400, price_level=0)]))
            st = cm.ScheduleTuple(schedule_tuple_id=1, charging_schedule=cm.ChargingSchedule(power_schedule=ps, price_level_schedule=pl))
            kw["scheduled_params"] = cm.ScheduledScheduleExchangeResParams(schedule_tuples=[st])
        else:
            kw["dynamic_params"] = cm.DynamicScheduleExchangeResParams()
    return cm.ScheduleExchangeRes(**kw)

def ac_cpd_res():
    return ac.ACChargeParameterDiscoveryRes(header=hdr(), response_code=ct.ResponseCode.OK,
        ac_params=ac.ACChargeParameterDiscoveryResParams(evse_max_charge_power=rat(11000), evse_min_charge_power=rat(1380), evse_nominal_frequency=rat(50)))

def pd_res(): return cm.PowerDeliveryRes(header=hdr(), response_code=ct.ResponseCode.OK)

def roundtrip(msg, ns):
    """SECC -> EV: encode as the SECC would and decode as the EV does."""
    exi = EXI().to_exi(msg, ns)
    return EXI().from_exi(exi, ns)

async def step(state_cls, cs, res, ns):
    st = state_cls(cs)
    await st.process_message(roundtrip(res, ns), None)
    # the session sends what its current state holds: a state must not make
    # another state object (that one would become the current state)
    assert cs.current_state is st, f"{state_cls.__name__}: current state replaced by {type(cs.current_state).__name__}"
    v = st.next_v2gtp_msg
    out = None
    if v is not None:
        pt = v.payload_type
        # decode the EV's request in the namespace its payload type / state implies
        rx_ns = {ISOV20PayloadTypes.AC_MAINSTREAM: Namespace.ISO_V20_AC}.get(pt, Namespace.ISO_V20_COMMON_MSG)
        if pt == ISOV20PayloadTypes.SCHEDULE_RENEGOTIATION and st.next_state is S.RenegACChargeParameterDiscovery:
            rx_ns = Namespace.ISO_V20_AC
        out = EXI().from_exi(v.payload, rx_ns)
        return st.next_state, pt, out
    return st.next_state, None, None

def name(o): return type(o).__name__

async def main():
    fails = 0
    def check(cond, what):
        nonlocal fails
        print(("ok   " if cond else "FAIL ") + what)
        fails += 0 if cond else 1

    harness_ext.clock.sync(1_700_000_000_000_000)
    for mode in (ControlMode.SCHEDULED, ControlMode.DYNAMIC):
        m = mode.name
        cs = session(mode); cs.schedule_exchange_res = sched_res(mode)
        # plain loop
        ns_, pt, req = await step(S.ACChargeLoop, cs, loop_res(mode, meter=True), Namespace.ISO_V20_AC)
        check(ns_ is S.ACChargeLoop and pt == ISOV20PayloadTypes.AC_MAINSTREAM and name(req) == "ACChargeLoopReq", f"{m}: loop goes on")
        check(req.header.timestamp > 1_700_000_000_000_000, f"{m}: header time stamp in microseconds of SECC time ({req.header.timestamp})")
        # SECC asks for a schedule renegotiation
        ns_, pt, req = await step(S.ACChargeLoop, cs, loop_res(mode, ct.EVSENotification.SCHEDULE_RENEGOTIATION), Namespace.ISO_V20_AC)
        check(ns_ is S.RenegACChargeParameterDiscovery and pt == ISOV20PayloadTypes.SCHEDULE_RENEGOTIATION and name(req) == "ACChargeParameterDiscoveryReq",
              f"{m}: ScheduleRenegotiation -> AC_ChargeParameterDiscoveryReq on 0x8101")
        # answer on 0x8101: decoding namespace from the state
        sm = types.SimpleNamespace(comm_session=types.SimpleNamespace(protocol=Protocol.ISO_15118_20_AC), current_state=S.RenegACChargeParameterDiscovery(cs),
                                   v20_payload_type_to_namespace={})
        ns_rx = SessionStateMachine.get_exi_ns(sm, ISOV20PayloadTypes.SCHEDULE_RENEGOTIATION)
        check(ns_rx == Namespace.ISO_V20_AC, f"{m}: 0x8101 answer to it decoded with the AC schema")
        ns_, pt, req = await step(S.RenegACChargeParameterDiscovery, cs, ac_cpd_res(), Namespace.ISO_V20_AC)
        check(ns_ is S.RenegScheduleExchange and pt == ISOV20PayloadTypes.SCHEDULE_RENEGOTIATION and name(req) == "ScheduleExchangeReq", f"{m}: -> ScheduleExchangeReq on 0x8101")
        ts1 = req.header.timestamp
        ns_, pt, req = await step(S.RenegScheduleExchange, cs, sched_res(mode, ongoing=True), Namespace.ISO_V20_COMMON_MSG)
        check(ns_ is S.RenegScheduleExchange and name(req) == "ScheduleExchangeReq" and req.header.timestamp > ts1, f"{m}: Ongoing -> the same request again, later time stamp")
        new = sched_res(mode)
        ns_, pt, req = await step(S.RenegScheduleExchange, cs, new, Namespace.ISO_V20_COMMON_MSG)
        check(ns_ is S.RenegPowerDelivery and pt == ISOV20PayloadTypes.SCHEDULE_RENEGOTIATION and name(req) == "PowerDeliveryReq"
              and req.charge_progress == cm.ChargeProgress.SCHEDULE_RENEGOTIATION and req.ev_power_profile is not None,
              f"{m}: Finished -> PowerDeliveryReq(ScheduleRenegotiation) with a profile on 0x8101")
        if mode == ControlMode.SCHEDULED:
            check(req.ev_power_profile.time_anchor == new.scheduled_params.schedule_tuples[0].charging_schedule.power_schedule.time_anchor,
                  f"{m}: profile TimeAnchor = the schedule's")
        else:
            check(req.ev_power_profile.time_anchor > 1_700_000_000_000_000, f"{m}: profile TimeAnchor = now (SECC time)")
        ns_, pt, req = await step(S.RenegPowerDelivery, cs, pd_res(), Namespace.ISO_V20_COMMON_MSG)
        check(ns_ is S.ACChargeLoop and pt == ISOV20PayloadTypes.AC_MAINSTREAM and name(req) == "ACChargeLoopReq", f"{m}: PowerDeliveryRes -> back to the loop on the main stream")
        # Pause (default: pause the session)
        cs2 = session(mode); cs2.schedule_exchange_res = sched_res(mode)
        ns_, pt, req = await step(S.ACChargeLoop, cs2, loop_res(mode, ct.EVSENotification.PAUSE), Namespace.ISO_V20_AC)
        check(ns_ is S.PowerDelivery and req.charge_progress == cm.ChargeProgress.STOP and cs2.charging_session_stop_v20 == cm.ChargingSession.PAUSE,
              f"{m}: Pause -> PowerDelivery Stop, then SessionStop Pause")
        ns_, pt, req = await step(S.PowerDelivery, cs2, pd_res(), Namespace.ISO_V20_COMMON_MSG)
        check(ns_ is S.SessionStop and name(req) == "SessionStopReq" and req.charging_session == cm.ChargingSession.PAUSE, f"{m}: SessionStopReq(Pause)")
        # Terminate
        cs3 = session(mode); cs3.schedule_exchange_res = sched_res(mode)
        ns_, pt, req = await step(S.ACChargeLoop, cs3, loop_res(mode, ct.EVSENotification.TERMINATE), Namespace.ISO_V20_AC)
        check(ns_ is S.PowerDelivery and req.charge_progress == cm.ChargeProgress.STOP and cs3.charging_session_stop_v20 == cm.ChargingSession.TERMINATE, f"{m}: Terminate -> Stop, then SessionStop Terminate")
        # ServiceRenegotiation (the station's phases changed): Stop, SessionStop
        # ServiceRenegotiation, then ServiceDiscoveryReq in the same session
        csr = session(mode); csr.schedule_exchange_res = sched_res(mode)
        csr.service_renegotiation_supported, csr.matched_services_v20, csr.service_details_to_request = True, ["old"], []
        ns_, pt, req = await step(S.ACChargeLoop, csr, loop_res(mode, ct.EVSENotification.SERVICE_RENEGOTIATION), Namespace.ISO_V20_AC)
        check(ns_ is S.PowerDelivery and req.charge_progress == cm.ChargeProgress.STOP, f"{m}: ServiceRenegotiation -> PowerDelivery Stop")
        ns_, pt, req = await step(S.PowerDelivery, csr, pd_res(), Namespace.ISO_V20_COMMON_MSG)
        check(ns_ is S.SessionStop and req.charging_session == cm.ChargingSession.SERVICE_RENEGOTIATION, f"{m}: SessionStopReq(ServiceRenegotiation)")
        ns_, pt, req = await step(S.SessionStop, csr, cm.SessionStopRes(header=hdr(), response_code=ct.ResponseCode.OK), Namespace.ISO_V20_COMMON_MSG)
        check(ns_ is S.ServiceDiscovery and name(req) == "ServiceDiscoveryReq" and csr.stop_reason is None
              and csr.matched_services_v20 == [] and csr.charging_session_stop_v20 is None,
              f"{m}: SessionStopRes -> ServiceDiscoveryReq, session kept, services negotiated afresh")
        # ExitStandby outside standby: ignored
        cs4 = session(mode); cs4.schedule_exchange_res = sched_res(mode)
        ns_, pt, req = await step(S.ACChargeLoop, cs4, loop_res(mode, ct.EVSENotification.EXIT_STANDBY), Namespace.ISO_V20_AC)
        check(ns_ is S.ACChargeLoop and name(req) == "ACChargeLoopReq", f"{m}: ExitStandby outside standby -> loop goes on")
        # Pause answered by standby, then ExitStandby
        harness_ext.ON_PAUSE = "standby"
        ns_, pt, req = await step(S.ACChargeLoop, cs4, loop_res(mode, ct.EVSENotification.PAUSE), Namespace.ISO_V20_AC)
        check(ns_ is S.PowerDelivery and req.charge_progress == cm.ChargeProgress.STANDBY, f"{m}: Pause (EV_ON_PAUSE=standby) -> PowerDelivery Standby")
        ns_, pt, req = await step(S.PowerDelivery, cs4, pd_res(), Namespace.ISO_V20_COMMON_MSG)
        check(ns_ is S.ACChargeLoop and name(req) == "ACChargeLoopReq", f"{m}: PowerDeliveryRes(Standby) -> the loop goes on (V2G20-2113)")
        for _ in range(40):  # the simulator is "not ready" at random: Ongoing PowerDelivery first
            ns_, pt, req = await step(S.ACChargeLoop, cs4, loop_res(mode, ct.EVSENotification.EXIT_STANDBY), Namespace.ISO_V20_AC)
            if req.ev_processing == ct.Processing.FINISHED: break
            cs4.h_standby = True
        check(ns_ is S.PowerDelivery and req.charge_progress == cm.ChargeProgress.START, f"{m}: ExitStandby -> PowerDelivery Start")
        harness_ext.ON_PAUSE = "pause"
        # meter info requested by setting
        harness_ext.METER_INFO = True
        ns_, pt, req = await step(S.ACChargeLoop, session(mode), loop_res(mode), Namespace.ISO_V20_AC)
        check(req.meter_info_requested is True, f"{m}: MeterInfoRequested from EV_METER_INFO")
        harness_ext.METER_INFO = False
        # EV-initiated renegotiation and standby
        harness_ext.RENEG_AFTER_LOOPS = 2
        cs5 = session(mode); cs5.schedule_exchange_res = sched_res(mode)
        a = await step(S.ACChargeLoop, cs5, loop_res(mode), Namespace.ISO_V20_AC)
        b = await step(S.ACChargeLoop, cs5, loop_res(mode), Namespace.ISO_V20_AC)
        check(a[0] is S.ACChargeLoop and b[0] is S.RenegACChargeParameterDiscovery, f"{m}: EV_RENEG_AFTER_LOOPS=2 -> renegotiation after the 2nd loop")
        harness_ext.RENEG_AFTER_LOOPS = 0
        harness_ext.STANDBY_AFTER_LOOPS, harness_ext.STANDBY_LOOPS = 1, 2
        cs6 = session(mode); cs6.schedule_exchange_res = sched_res(mode)
        a = await step(S.ACChargeLoop, cs6, loop_res(mode), Namespace.ISO_V20_AC)
        check(a[0] is S.PowerDelivery and a[2].charge_progress == cm.ChargeProgress.STANDBY, f"{m}: EV_STANDBY_AFTER_LOOPS=1 -> Standby")
        b = await step(S.ACChargeLoop, cs6, loop_res(mode), Namespace.ISO_V20_AC)
        c = await step(S.ACChargeLoop, cs6, loop_res(mode), Namespace.ISO_V20_AC)
        check(b[0] is S.ACChargeLoop and c[0] is S.PowerDelivery and c[2].charge_progress == cm.ChargeProgress.START,
              f"{m}: EV_STANDBY_LOOPS=2 -> PowerDelivery Start after 2 loops in standby")
        harness_ext.STANDBY_AFTER_LOOPS = 0
    # the parameter set picked and its connector (one phase offered: single-phase sets only)
    import logging
    seen = []
    class H(logging.Handler):
        def emit(self, rec): seen.append(rec.getMessage())
    lg = logging.getLogger("iso15118.evcc.controller.simulator"); lg.addHandler(H()); lg.setLevel(logging.INFO)
    P = cm.Parameter
    sets = [cm.ParameterSet(ParameterSetID=i, Parameter=[P(Name="Connector", intValue=1), P(Name="ControlMode", intValue=mode)])
            for i, mode in ((1, 1), (2, 2))]
    ms = cm.MatchedService(service=ServiceV20.AC, is_energy_service=True, is_free=True, parameter_sets=sets)
    harness_ext.CONTROL_MODE = "dynamic"
    sel = await SimEVController(cfg).select_energy_service_v20([ms])
    check(sel.parameter_set.id == 2 and any("Parameter set 2: connector single-phase" in m for m in seen),
          "single-phase parameter sets: the Dynamic one picked, its connector logged")
    print(f"{fails} failed")
    sys.exit(1 if fails else 0)

if __name__ == '__main__':
    asyncio.run(main())
