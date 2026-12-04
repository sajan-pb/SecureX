"""Produce reproducible Module 9 inputs, schedules and a separate answer sheet.

No signatures, witness observations, measured results or export aliases are
invented here. The answer sheet expresses generator truth, to be checked
against the actual signed runs in later phases. It is never an export input.
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random

from securetrace.storage import write_new


GENERATOR_VERSION = 1
CASE_KINDS = ("quiet", "outage", "omission")
QUESTIONS = (
    ("service", "Which service is involved?"),
    ("gap", "Is there a reporting gap, and in which minute does it begin?"),
    ("discrepancy", "Do direct witness observations establish a discrepancy with the collected log?"),
    ("same_account", "Do the two marked events belong to the same account within this case?"),
    ("email", "Which fictional email belongs to the marked event?"),
)


def json_bytes(value: object) -> bytes:
    """Use a fixed UTF-8 representation with a final newline."""
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode()


def timestamp(start: datetime, seconds: int) -> str:
    return (start + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def build_fixture(seed: int) -> tuple[dict[str, bytes], dict]:
    """Return public-to-the-run input files plus custodian-only expected answers."""
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise ValueError("Seed must be a nonnegative integer")
    rng = random.Random(seed)
    files = {}
    answers = {"schema_version": 1, "generator_version": GENERATOR_VERSION, "seed": seed,
               "status": "expected_fixture_truth_not_observed", "cases": {}}
    # The marked sequence differs across the three cases for every seed.
    marked_sequences = rng.sample([2, 4, 6], 3)
    case_ids = []
    for index, kind in enumerate(CASE_KINDS):
        case_id = f"case-{kind}"
        case_ids.append(case_id)
        source_id = f"login-{kind}"
        start = datetime(2026, 11, 14, 9 + index, tzinfo=timezone.utc)
        accounts = [{"account_id": f"acct-{rng.getrandbits(64):016x}",
                     "email": f"student-{rng.getrandbits(64):016x}@example.invalid",
                     "client_address": f"192.0.2.{20 + index * 20 + account}"}
                    for account in range(2)]
        assignment = [0, 1, 0, 0, 1, 0]
        rng.shuffle(assignment)
        offsets = [5, 8, 12, 18, 22, 25] if kind == "quiet" else [5, 12, 20, 74, 104, 115]
        events = [{"source_id": source_id, "event_seq": seq,
                   "event_time": timestamp(start, offset),
                   "event": {"service_id": "campus-login", "category": "login_attempt",
                             "outcome": rng.choice(["success", "failure"]),
                             **accounts[assignment[seq - 1]]}}
                  for seq, offset in enumerate(offsets, 1)]
        event_bytes = b"".join((json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n").encode()
                               for event in events)
        files[f"{case_id}/events.jsonl"] = event_bytes

        # These are planned transmissions, not claims of receipt by the witness.
        heartbeat_plan = [{"hb_counter": counter, "send_at_s": seconds,
                           "last_event_seq": sum(offset <= seconds for offset in offsets)}
                          for counter, seconds in enumerate(range(0, 181, 2), 1)]
        controls = []
        if kind == "outage":
            controls = [{"action": "block_source_network", "start_s": 62, "end_s": 96,
                         "channels": ["events_to_log", "heartbeats_to_log", "heartbeats_to_witness"],
                         "on_recovery": "retry_buffered_events; do_not_replay_heartbeats"}]
        elif kind == "omission":
            controls = [{"action": "omit_event_at_collector", "event_seq": 4,
                         "heartbeats_to_witness": "deliver"}]
        files[f"{case_id}/schedule.json"] = json_bytes({
            "schema_version": 1, "seed": seed, "case_id": case_id,
            "source_id": source_id, "duration_s": 180, "heartbeat_interval_s": 2,
            "heartbeats": heartbeat_plan, "controls": controls,
            "is_observation": False,
        })

        marked = marked_sequences[index]
        marked_account = events[marked - 1]["event"]["account_id"]
        # Include both true and false relationships without fixing an account to a row.
        want_same = kind != "omission"
        partner = rng.choice([event["event_seq"] for event in events
                              if event["event_seq"] != marked
                              and (event["event"]["account_id"] == marked_account) == want_same])
        question_sheet = [{"id": name, "prompt": prompt} for name, prompt in QUESTIONS]
        question_sheet[3]["event_sequences"] = [marked, partner]
        question_sheet[4]["event_sequence"] = marked
        files[f"{case_id}/case.json"] = json_bytes({
            "schema_version": 1, "case_id": case_id, "source_id": source_id,
            "window_start": timestamp(start, 0), "window_end": timestamp(start, 180),
            "questions": question_sheet,
            "roles": {"service_owner": "Lab service owner", "incident_lead": "Lab incident lead",
                      "evidence_custodian": "Lab evidence custodian"},
        })

        gap = {"category": "no_gap", "minute": None}
        discrepancy = "no"
        if kind == "outage":
            # Last received heartbeat at 60 s, first blocked send at 62 s:
            # both are in the same minute for each required missed-HB threshold.
            gap = {"category": "definite_reporting_gap", "minute": timestamp(start, 60)}
            discrepancy = "undetermined"
        elif kind == "omission":
            gap = {"category": "post_collection_omission", "minute": timestamp(start, 60)}
            discrepancy = "yes"
        answers["cases"][case_id] = {
            "service": "campus-login", "gap": gap, "discrepancy": discrepancy,
            "same_account": want_same, "email": events[marked - 1]["event"]["email"],
            "marked_event_seq": marked, "partner_event_seq": partner,
            "truth_references": [f"{case_id}/events.jsonl", f"{case_id}/schedule.json"],
            "observation_references": [],
            "discrepancy_scope": "the incident interval; later recovery does not establish what was received during silence",
        }
    files["fixture.json"] = json_bytes({
        "schema_version": 1, "generator_version": GENERATOR_VERSION,
        "seed": seed, "cases": case_ids,
        "record_state": "unsigned_fixture_inputs", "aliases": "generated_fresh_in_phase_4",
    })
    return files, answers


def write_fixture(seed: int, output_dir: Path, answer_sheet: Path) -> dict[str, bytes]:
    """Write new fixture files and an answer sheet outside their directory tree."""
    root, sheet = Path(output_dir).resolve(), Path(answer_sheet).resolve()
    if sheet.is_relative_to(root) or root.is_relative_to(sheet):
        raise ValueError("Answer sheet must be outside the fixture input directory")
    files, answers = build_fixture(seed)
    targets = [root / name for name in files] + [sheet]
    if any(path.exists() or path.is_symlink() for path in targets):
        raise FileExistsError("Fixture or answer sheet already exists; use fresh destinations")
    for name, content in files.items():
        write_new(root / name, content)
    write_new(sheet, json_bytes(answers))
    return files
