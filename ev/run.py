"""Start Josev's EVCC with the harness's settings.

Josev 0.31.2 runs unmodified; three hooks adjust it for ISO 15118-20 tests
(see README, "ISO 15118-20 limitations"):

- EV_TLS13=1: Josev pins the TLS key exchange to secp256r1; ISO 15118-20
  asks for secp521r1 or x448 (V2G20-2319, -2674). The hook keeps OpenSSL's
  default groups, which contain both.
- EV_CONTROL_MODE=scheduled: Josev takes the first parameter set the station
  offers (Imatra: Dynamic); the hook picks the one with ControlMode 1.
"""

import os
import ssl

if os.environ.get("EV_TLS13") == "1":
    ssl.SSLContext.set_ecdh_curve = lambda self, name: None

if os.environ.get("EV_CONTROL_MODE") == "scheduled":
    from iso15118.evcc.controller import simulator as sim
    from iso15118.shared.messages.iso15118_20.common_messages import SelectedEnergyService

    def _is_scheduled(param_set) -> bool:
        return any(getattr(p.name, "value", p.name) == "ControlMode" and p.int_value == 1
                   for p in param_set.parameters)

    async def select_scheduled(self, services):
        top = services[0]
        ps = next((p for p in top.parameter_sets if _is_scheduled(p)), top.parameter_sets[0])
        return SelectedEnergyService(service=top.service, is_free=top.is_free, parameter_set=ps)

    sim.SimEVController.select_energy_service_v20 = select_scheduled

from iso15118.evcc.main import run  # noqa: E402

run()
