import json
from unittest.mock import Mock
from wintrace.history import collect, query_source, MAX_EVENTS


def test_history_sources_partial():
    ps = Mock(side_effect=[json.dumps([{'time_utc':'2026-12-13T01:00:00Z', 'path':r'C:\Windows\notepad.exe', 'pid':'0x10'}]), RuntimeError('unavailable')])
    result = collect(ps)
    assert result['status'] == 'partial'
    assert result['rows'][0]['name'] == 'notepad.exe'
    assert result['rows'][0]['source'] == 'Security 4688'
    assert result['sources']['Sysmon 1']['status'] == 'unavailable'
    assert 'Get-WinEvent' in ps.call_args_list[0].args[0]
    assert f'-MaxEvents {MAX_EVENTS}' in ps.call_args_list[0].args[0]


def test_history_empty():
    assert collect(Mock(return_value='[]'))['status'] == 'ok'
    assert collect(Mock(return_value='[]'))['rows'] == []


def test_history_unavailable():
    assert collect(Mock(side_effect=RuntimeError('denied')))['status'] == 'unavailable'


def test_history_sorted():
    ps = Mock(side_effect=[json.dumps([{'time_utc':'2026-01-01','path':'a.exe'}]),json.dumps([{'time_utc':'2026-01-02','path':'b.exe'}])])
    assert [x['name'] for x in collect(ps)['rows']] == ['b.exe','a.exe']


def test_history_limit():
    ps = Mock(return_value=json.dumps([{'path':'a.exe'}]*MAX_EVENTS))
    assert collect(ps)['sources']['Security 4688']['limit_reached']
