"""Protect phase-combination counts from invalid attempts and pooled thresholds."""

def test_combined_cells_keep_thresholds_separate_and_preserve_misses():
    from securetrace.experiments.phase3_summary import cells_for_rows
    rows=[{'attack':'T8','design':'H','instance':str(k),'valid':True,
           'expected':'D','observed':outcome}
          for k,outcome in ((2,'D'),(2,'ND'),(3,'D'),(4,'D'))]
    rows.append({**rows[0],'valid':False})
    cells=cells_for_rows(rows)
    assert len(cells)==3
    first=next(c for c in cells if c['instance']=='2')
    assert first['valid_n']==2
    assert first['matches_expected']==1
    assert first['observed_counts']=={'D':1,'ND':1}
    assert first['differs']


def test_combined_expected_nondetection_is_a_pass_not_a_detection():
    from securetrace.experiments.phase3_summary import cells_for_rows
    cells=cells_for_rows([{'attack':'T13','design':'H','instance':'',
                          'valid':True,'expected':'ND','observed':'ND'}])
    assert cells[0]['matches_expected']==1
    assert cells[0]['observed_counts']=={'ND':1}
    assert not cells[0]['differs']
