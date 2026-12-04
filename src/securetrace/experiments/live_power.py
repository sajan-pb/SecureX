"""Mac evaluation guard accepting the operator's external caffeinate assertions.

The explicit user battery waiver relaxes AC/system-sleep prevention only.
An external idle-sleep assertion and real sleep/clock monitoring remain mandatory.
"""

import re

from securetrace.experiments.power import StructuralGuard, command


def external_caffeinate(assertions, *, allow_battery=False):
    pids = sorted(set(int(p) for p in re.findall(r'pid\s+(\d+)\(caffeinate\)', assertions)))
    for pid in pids:
        lines = '\n'.join(line for line in assertions.splitlines() if re.search(rf'pid\s+{pid}\(caffeinate\)', line))
        required = ('PreventUserIdleSystemSleep',) if allow_battery else ('PreventUserIdleSystemSleep','PreventSystemSleep')
        if all(name in lines for name in required):
            return pid
    return None


class LiveGuard(StructuralGuard):
    def __init__(self, power_path, clock_path, *, allow_battery=False):
        super().__init__(power_path, clock_path, allow_battery=allow_battery)
        self.owner = external_caffeinate(command('/usr/bin/pmset','-g','assertions'), allow_battery=allow_battery)
