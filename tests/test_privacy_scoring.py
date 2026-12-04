"""Keep answer generation separate from truth and insensitive to row ordering."""
from copy import deepcopy
import json

import pytest


def view():
    return {'view':'minimized','case_id':'case-opaque',
            'rows':[{'event_category':'login_attempt','sequence':8,'service_alias':'s_random',
                     'account_alias':'a_same','time_minute':'2026-11-14T09:00:00Z','witness_status':'signed_source_event'},
                    {'event_category':'login_attempt','sequence':3,'service_alias':'s_random',
                     'account_alias':'a_same','time_minute':'2026-11-14T09:00:00Z','witness_status':'signed_source_event'}],
            'questions':[{'id':'same_account','event_sequences':[3,8]},
                         {'id':'email','event_sequence':8}]}


def test_answer_generation_uses_marked_sequences_not_row_order_or_case_name():
    from securetrace.privacy.scoring import answer_view
    first=view();second=deepcopy(first)
    second['rows'].reverse();second['case_id']='case-outage-hint'
    assert answer_view(first)==answer_view(second)
    assert answer_view(first)['same_account']['answer'] is True
    assert answer_view(first)['email']['answer']=='requires_escalation'


def test_answer_generation_cannot_read_truth_or_alias_map(tmp_path,monkeypatch):
    from securetrace.privacy.scoring import answer_file
    from securetrace.privacy import scoring
    path=tmp_path/'view.json';path.write_text(json.dumps(view()))
    truth=tmp_path/'truth.json';truth.write_text('{"email":"secret"}')
    def leak(_):
        return json.loads(truth.read_text())
    monkeypatch.setattr(scoring,'answer_view',leak)
    with pytest.raises(PermissionError):
        answer_file(path)


def test_missing_marked_event_reports_insufficient_evidence():
    from securetrace.privacy.scoring import answer_view
    value=view();value['rows']=value['rows'][:1]
    assert answer_view(value)['same_account']['answer']=='insufficient evidence'


def test_gap_answer_cites_witness_reference_and_rounds_gap_minute():
    from securetrace.privacy.scoring import answer_view
    value=view()
    value['rows'].append({'event_category':'witness_observation','sequence':7,
                          'witness_status':{'reason':'silent_source','gap_minute':'2026-11-14T09:01:00Z'}})
    result=answer_view(value)
    assert result['gap']['answer']=={'category':'definite_reporting_gap','minute':'2026-11-14T09:01:00Z'}
    assert result['gap']['evidence']==['witness:7']
    assert result['discrepancy']['answer']=='undetermined'


def test_no_records_without_complete_case_status_is_insufficient_not_healthy():
    from securetrace.privacy.scoring import answer_view
    value=view()
    assert answer_view(value)['gap']['answer']=='insufficient evidence'
    value['rows'].append({'event_category':'case_status','sequence':0,
                          'witness_status':{'reason':'case_summary','complete_projection':True}})
    assert answer_view(value)['gap']['answer']=={'category':'no_gap','minute':None}
