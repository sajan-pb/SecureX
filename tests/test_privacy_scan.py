"""Count disclosed values across files, including decoded proof attachments."""
import base64
import json


def test_identifier_scan_counts_every_file_and_encoded_event_bytes(tmp_path):
    from securetrace.privacy.scan import scan_identifiers
    raw={'email':'person@example.invalid','account_id':'acct-fixture','client_address':'192.0.2.77'}
    text=json.dumps(raw)
    (tmp_path/'rows.jsonl').write_text(text+'\n'+text+'\n')
    (tmp_path/'proof.json').write_text(json.dumps({'event_bytes':base64.b64encode(text.encode()).decode()}))
    counts=scan_identifiers(tmp_path,{kind:[value] for kind,value in raw.items()})
    assert all(c['distinct_values']==1 and c['occurrences']==3 for c in counts['by_type'].values())
    assert counts['files_scanned']==2


def test_identifier_scan_clean_bundle_is_negative_control(tmp_path):
    from securetrace.privacy.scan import scan_identifiers
    (tmp_path/'minimized.jsonl').write_text('{"account_alias":"a_random"}\n')
    result=scan_identifiers(tmp_path,{'email':['person@example.invalid']})
    assert result['by_type']['email']=={'distinct_values':0,'occurrences':0}
