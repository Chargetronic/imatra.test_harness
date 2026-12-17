"""Start Josev's EVCC (0.31.2 with the harness patch, patches/README.md).

The settings of the ISO 15118-20 EV (control mode, TLS group, MeterInfo,
renegotiation, standby, pause) are read from the environment by the patch
itself (iso15118/evcc/harness_ext.py); nothing is changed here any more.
"""

from iso15118.evcc.main import run

run()
