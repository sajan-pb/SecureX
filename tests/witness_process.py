"""Run the real witness store in a killable subprocess with local proof fixtures.

Only transport is in memory; persistence, checkpoint acceptance, receipt timers
and signing use the same production Witness implementation and SQLite schema.
"""

import argparse
import json
from pathlib import Path
import sys

from securetrace.config import load_settings
from securetrace.witness.store import Refusal
from tests.phase2_support import Clock, EvidenceLog


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--events', type=Path, required=True)
    args = parser.parse_args()
    settings = load_settings(args.config, environ={})
    clock = Clock()
    log = EvidenceLog(settings, json.loads(args.events.read_text()))
    witness = log.witness(clock)
    try:
        for line in sys.stdin:
            command = json.loads(line)
            clock.now = command.get('now', clock.now)
            try:
                if command['action'] == 'heartbeat':
                    value = witness.heartbeat(command['message'])
                elif command['action'] == 'checkpoint':
                    value = witness.add_checkpoint(log.note(), [])
                elif command['action'] == 'tick':
                    witness.tick()
                    value = {'ok': True}
                elif command['action'] == 'snapshot':
                    value = {'state': witness.state(), 'note': witness.latest_checkpoint(), 'records': witness.records()}
                else:
                    raise ValueError('Unknown command')
                print(json.dumps(value), flush=True)
            except Refusal as exc:
                print(json.dumps({'refusal': exc.code}), flush=True)
    finally:
        witness.close()


if __name__ == '__main__':
    main()
