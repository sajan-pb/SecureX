"""Check draft provenance, copied tables, local links and explicit pending fields.

This validates transcription of existing artifacts; it does not produce new
attack observations, judge legal outcomes or replace missing Windows evidence.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re

root=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('report_writer',root/'scripts/write_report.py')
writer=importlib.util.module_from_spec(spec);spec.loader.exec_module(writer)
manifest=json.loads((root/'results/phase8/report-sources-v2.json').read_text())
for name,digest in {**manifest['files'],**manifest['outputs']}.items():
    assert hashlib.sha256((root/name).read_bytes()).hexdigest()==digest,name
report=(root/'REPORT_DRAFT.md').read_text();slides=(root/'SLIDES_OUTLINE.md').read_text()
checks=[]
for source,indices in [('results/phase3/complete-v2/attacks.md',(0,1,2)),
                       ('results/phase5/scoring/scoring.md',(0,)),
                       ('REPORT_NOTES.md',(0,)),('docs/RISK_REGISTER.md',(0,)),
                       ('results/phase5/recovery/drill.md',(0,))]:
    for index in indices:
        assert writer.table((root/source).read_text(),index) in report,(source,index)
        checks.append({'source':source,'table_index':index,'exact_match':True})
links=[]
for name,text in [('REPORT_DRAFT.md',report),('SLIDES_OUTLINE.md',slides)]:
    for link in re.findall(r'\]\(([^)]+)\)',text):
        if link.startswith(('https:','http:')): continue
        path=link.split('#')[0]
        assert (root/path).exists(),(name,path)
        links.append(path)
normalized=' '.join(report.split())
for required in ('weak by design','not a probability estimate','T11b, T12 and T13',
                 'full independent interoperability is not measured',
                 'true offset is not measured','Detection timers use witness receipt time',
                 'battery waiver was used for Stage A','**Phase 6R status: SKIPPED.**',
                 'HUMAN_FILL: Windows interpreter version','HUMAN_FILL: service owner',
                 'HUMAN_FILL: actual approval steps'):
    assert required in normalized,required
for heading in ('Abstract','Problem and course mapping','Design and attacker model','Experiments',
                'Integrity and reporting results','Privacy utility and disclosure','Policy, risk and recovery',
                'Evidence preparation','Limitations and unmeasured items','Future work','References'):
    assert '## '+heading in report,heading
slide_lines=re.findall(r'^\d+\. .+$',slides,re.MULTILINE)
assert len(slide_lines)==12
assert all('](' in line for line in slide_lines)
assert manifest['new_experiments_run'] is False
result={'passed':True,'source_files_rehashed':len(manifest['files']),
        'exact_copied_tables':checks,'existing_local_links_checked':len(links),
        'slides':len(slide_lines),'honest_framing_checked':True,
        'windows_output':'HUMAN_FILL; not measured','phase6r':'SKIPPED',
        'source_manifest':'results/phase8/report-sources-v2.json'}
print(json.dumps(result,indent=2))
