"""Create durable signed messages from JSON-line commands, optionally deliver them.

Each stdout line follows a completed SQLite commit. Killing this process cannot
reset the counters or discard a committed message from its durable outbox.
"""

import argparse
from contextlib import nullcontext
import json
from pathlib import Path
import sys
import time

from securetrace.config import load_settings
from securetrace.sources.agent import SourceAgent
from securetrace.sources.delivery import SourceDelivery


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--source-id", required=True)
    parser.add_argument("--deliver", action="store_true")
    parser.add_argument("--heartbeat-loop", action="store_true", help="Emit heartbeats periodically even with no events")
    parser.add_argument("--heartbeat-count", type=int, help="Stop the heartbeat loop after this many messages")
    args = parser.parse_args()
    if args.heartbeat_count is not None and (not args.heartbeat_loop or args.heartbeat_count <= 0):
        parser.error("--heartbeat-count requires --heartbeat-loop and a positive count")
    settings = load_settings(args.config)
    agent = SourceAgent(args.source_id, settings.key_path, settings.data_dir)
    with SourceDelivery(agent, settings) if args.deliver else nullcontext() as delivery:
        if args.heartbeat_loop:
            count = 0
            try:
                while args.heartbeat_count is None or count < args.heartbeat_count:
                    started = time.monotonic()
                    message = agent.heartbeat()
                    print(json.dumps(message, sort_keys=True), flush=True)
                    if args.deliver:
                        delivery.notify()
                    count += 1
                    if args.heartbeat_count is None or count < args.heartbeat_count:
                        time.sleep(max(0, settings.heartbeat_interval_s - (time.monotonic() - started)))
            except KeyboardInterrupt:
                pass
            return
        for line in sys.stdin:
            command = json.loads(line)
            if command["action"] == "event":
                message = agent.event(command["event"], command.get("event_time"))
            elif command["action"] == "heartbeat":
                message = agent.heartbeat(command.get("sent_time"))
            else:
                raise ValueError("Expected event or heartbeat action")
            print(json.dumps(message, sort_keys=True), flush=True)
            if args.deliver:
                delivery.notify()


if __name__ == "__main__":
    main()
