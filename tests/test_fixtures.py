"""Check fixture truth, reproducibility and physical answer-sheet separation."""

import hashlib
import json
from pathlib import Path

import pytest

from securetrace.fixtures.generator import CASE_KINDS, build_fixture, json_bytes, write_fixture


@pytest.mark.parametrize("seed", [0, 7, 20261114, 4294967295])
def test_seed_reproduces_every_input_and_answer_byte(tmp_path, seed):
    for run in ("a", "b"):
        write_fixture(seed, tmp_path / run / "inputs", tmp_path / run / "custodian/answers.json")
    first = tmp_path / "a"
    second = tmp_path / "b"
    files = [path.relative_to(first) for path in first.rglob("*") if path.is_file()]
    assert files
    assert all((first / path).read_bytes() == (second / path).read_bytes() for path in files)


def test_changing_seed_changes_records_and_answers():
    files_a, answers_a = build_fixture(1)
    files_b, answers_b = build_fixture(2)
    assert files_a["case-quiet/events.jsonl"] != files_b["case-quiet/events.jsonl"]
    assert answers_a != answers_b


def test_frozen_checkpoint_seed_matches_saved_run():
    recorded = json.loads((Path(__file__).resolve().parents[1] /
                           "results/phase0/reproducibility.json").read_text())
    files, sheet = build_fixture(recorded["seed"])
    assert {name: hashlib.sha256(content).hexdigest() for name, content in files.items()} == recorded["runs"][0]["input_sha256"]
    assert hashlib.sha256(json_bytes(sheet)).hexdigest() == recorded["runs"][0]["answer_sheet_sha256"]


def test_all_question_answers_match_generated_records_across_many_seeds():
    for seed in range(100):
        files, sheet = build_fixture(seed)
        marked_positions = set()
        for kind in CASE_KINDS:
            case = f"case-{kind}"
            events = [json.loads(line) for line in files[f"{case}/events.jsonl"].splitlines()]
            truth = sheet["cases"][case]
            marked = events[truth["marked_event_seq"] - 1]
            partner = events[truth["partner_event_seq"] - 1]
            marked_positions.add(truth["marked_event_seq"])
            assert truth["email"] == marked["event"]["email"]
            assert truth["same_account"] == (marked["event"]["account_id"] == partner["event"]["account_id"])
            assert len({event["event"]["account_id"] for event in events}) >= 2
            assert len(events) > len({event["event"]["account_id"] for event in events})
            assert all(event["event"]["email"].endswith("@example.invalid") for event in events)
            assert all(event["event"]["client_address"].startswith("192.0.2.") for event in events)
            assert truth["observation_references"] == []
        assert len(marked_positions) == len(CASE_KINDS)


def test_three_scenarios_have_distinct_controls_and_truth():
    files, sheet = build_fixture(7)
    schedules = {kind: json.loads(files[f"case-{kind}/schedule.json"]) for kind in CASE_KINDS}
    assert schedules["quiet"]["controls"] == []
    assert schedules["outage"]["controls"][0]["action"] == "block_source_network"
    assert schedules["omission"]["controls"][0]["event_seq"] == 4
    assert [sheet["cases"][f"case-{kind}"]["discrepancy"] for kind in CASE_KINDS] == ["no", "undetermined", "yes"]
    for schedule in schedules.values():
        assert not schedule["is_observation"]
        assert [hb["hb_counter"] for hb in schedule["heartbeats"]] == list(range(1, len(schedule["heartbeats"]) + 1))


def test_answer_sheet_is_not_a_fixture_input_and_cannot_be_written_inside_inputs(tmp_path):
    files, answers = build_fixture(7)
    assert all("answer" not in path for path in files)
    assert json_bytes(answers) not in files.values()
    with pytest.raises(ValueError, match="outside"):
        write_fixture(7, tmp_path / "inputs", tmp_path / "inputs/answers.json")
    assert not (tmp_path / "inputs").exists()


def test_existing_fixture_is_not_overwritten(tmp_path):
    root, sheet = tmp_path / "inputs", tmp_path / "custodian/answers.json"
    write_fixture(7, root, sheet)
    before = sheet.read_bytes()
    with pytest.raises(FileExistsError):
        write_fixture(8, root, sheet)
    assert sheet.read_bytes() == before


@pytest.mark.parametrize("seed", [-1, True, 1.5])
def test_invalid_seeds_are_rejected(seed):
    with pytest.raises(ValueError):
        build_fixture(seed)
