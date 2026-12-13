import json
import sys
from types import SimpleNamespace
from unittest.mock import patch
import pytest
from wintrace import analysis, core, history


def section(rows, status='ok'):
    return {'rows': rows, 'status':status}


def test_combined_heuristic_and_network():
    procs=[{'pid':5,'name':'demo','path':r'C:\Users\test\AppData\demo.exe','signature':'NotSigned'}, {'pid':6,'name':'normal','path':r'C:\Users\test\Downloads\normal.exe','signature':'Valid'}]
    net=analysis.enrich_network([{'pid':5,'remote':'8.8.8.8:443'},{'pid':6,'remote':'1.1.1.1:443'}],procs)
    assert net[0]['name']=='demo'
    alerts=analysis.findings({'processes':section(procs),'connections':section(net)})
    assert len(alerts)==1 and alerts[0]['score']==15
    risk=analysis.risk_summary({'processes':section(procs)},alerts)
    assert risk['score']==15 and risk['findings']==0 and 'connections' in risk['incomplete']


@pytest.mark.parametrize('remote,expected',[('8.8.8.8:443',True),('127.0.0.1:443',False),('192.168.0.1:80',False),('[2606:4700:4700::1111]:443',True),('',False),('bad',False)])
def test_external(remote,expected):
    assert analysis.external(remote)==expected


def test_persistence_and_unknown_not_treated_as_malware():
    secs={'startup':section([{'Name':'A','Command':r'C:\Users\x\AppData\x.exe'}]),'services':section([{'Name':'B','StartMode':'Manual','PathName':r'C:\Users\x\Downloads\x.exe'}]),'processes':section([{'pid':1,'path':r'C:\Users\x\Downloads\x.exe','signature':'Unknown'}])}
    assert len(analysis.findings(secs))==2
    assert all(r['score']==0 for r in analysis.findings(secs))


def test_compare_and_partial():
    a={'sections':{'processes':section([{'pid':1,'name':'A','started_at':'1'}]),'services':section([{'Name':'S'}])}}
    b={'sections':{'processes':section([{'pid':1,'name':'A','started_at':'2'}]),'services':section([],'unavailable')}}
    result=analysis.compare(a,b)
    assert len(result['rows'])==2
    assert 'services' in result['skipped']
    assert all(r['category']=='processes' for r in result['rows'])


def test_load_snapshot(tmp_path):
    p=tmp_path/'s.json'; p.write_text(json.dumps({'schema':1,'sections':{'processes':section([{'pid':1}])}}))
    assert analysis.load_snapshot(p)['schema']==1
    p.write_text('{"schema":1,"sections":{"processes":{"rows":[1]}}}')
    with pytest.raises(ValueError): analysis.load_snapshot(p)


def test_html_escapes_untrusted_data(tmp_path):
    p=tmp_path/'report.html'
    analysis.export_html({'sections':{'<script>':section([{'name':'<img src=x onerror=alert(1)>'}])}},p)
    text=p.read_text(encoding='utf-8')
    assert '<script>' not in text and '<img ' not in text and '&lt;img' in text


def test_pe_metadata_mock(tmp_path):
    p=tmp_path/'sample.exe'; p.write_bytes(b'MZ')
    pe=SimpleNamespace(FILE_HEADER=SimpleNamespace(Machine=34404,TimeDateStamp=123),OPTIONAL_HEADER=SimpleNamespace(Subsystem=3,AddressOfEntryPoint=4096), sections=[], DIRECTORY_ENTRY_IMPORT=[SimpleNamespace(dll=b'kernel32.dll',imports=[SimpleNamespace(name=b'GetLastError',ordinal=None)])],parse_data_directories=lambda **kw:None,close=lambda:None)
    fake=SimpleNamespace(PE=lambda *a,**k:pe,DIRECTORY_ENTRY={'IMAGE_DIRECTORY_ENTRY_IMPORT':1},PEFormatError=ValueError)
    with patch.dict(sys.modules,{'pefile':fake}):
        assert analysis.pe_metadata(p)['imports'][0]['functions']==['GetLastError']
        p.write_bytes(b'not PE')
        assert analysis.pe_metadata(p)['status']=='not_pe'


def test_system_events():
    raw=json.dumps([{'id':7045,'name':'demo','time_utc':'2026-01-01','path':'x.exe'}])
    result=history.system_events(lambda *a,**k:raw)
    assert result['rows'][0]['source']=='System 7045'
    assert result['status']=='ok'


def test_live_sample():
    with patch.object(core,'processes',return_value=[{'pid':1}]),patch.object(core,'connections',return_value=[]):
        result=core.live_sample()
    assert result['sections']['processes']['rows']==[{'pid':1}]


def test_timeline():
    result=analysis.timeline({'history':section([{'time_utc':'2026-01-01','name':'A'}]),'processes':section([{'started_at':'2026-01-02','name':'B'}])},'')
    assert [x['name'] for x in result]==['B','A']
