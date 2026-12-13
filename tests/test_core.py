import hashlib
import json
from unittest.mock import patch
import pytest
import psutil
from wintrace import core


def test_hash(tmp_path):
    p = tmp_path / 'sample.txt'
    p.write_bytes(b'WinTrace')
    with patch.object(core, 'WINDOWS', False):
        result = core.inspect_file(p)
    assert result['sha256'] == hashlib.sha256(b'WinTrace').hexdigest()
    assert result['size'] == 8
    assert result['signature'] == 'Not checked'


def test_signature_path_is_not_code(tmp_path):
    p = tmp_path / "a'b.txt"
    p.write_text('test')
    with patch.object(core, 'WINDOWS', True), patch.object(core, 'powershell', return_value='{"status":"NotSigned"}') as ps:
        result = core.inspect_file(p)
    assert result['signature'] == 'NotSigned'
    assert str(p) not in ps.call_args.args[0]
    assert ps.call_args.kwargs['extra_env']['WINTRACE_FILE'] == str(p.resolve())


def test_directory_rejected(tmp_path):
    with pytest.raises(ValueError):
        core.inspect_file(tmp_path)


def test_addresses():
    assert core.address(('127.0.0.1', 80)) == '127.0.0.1:80'
    assert core.address(('::1', 443)) == '[::1]:443'
    assert core.address(()) == ''


@pytest.mark.parametrize('raw,expected', [('[]', []), ('', []), ('{"Name":"A"}', [{'Name':'A'}]), ('[{"Name":"A"}]', [{'Name':'A'}])])
def test_inventory_json(raw, expected):
    with patch.object(core, 'powershell', return_value=raw):
        assert core.inventory('services') == expected


def test_unknown_inventory():
    with pytest.raises(ValueError):
        core.inventory('other')


def test_scan_partial_failure():
    seen = []
    with patch.object(core, 'processes', return_value=[{'pid':1}]), patch.object(core, 'connections', side_effect=psutil.AccessDenied()), patch.object(core, 'inventory', return_value=[]):
        report = core.scan(seen.append)
    assert len(seen) == 9
    assert report['sections']['processes']['status'] == 'ok'
    assert report['sections']['connections']['status'] == 'unavailable'
    assert report['sections']['connections']['rows'] == []


def test_export(tmp_path):
    dest = tmp_path / 'report.json'
    report = {'text': 'Проверка'}
    core.export_report(report, dest)
    assert json.loads(dest.read_text(encoding='utf-8')) == report


def test_signature_error_is_reported(tmp_path):
    p = tmp_path / 'sample.txt'
    p.write_text('test')
    with patch.object(core, 'WINDOWS', True), patch.object(core, 'powershell', side_effect=RuntimeError('failed')):
        result = core.inspect_file(p)
    assert result['signature'] == 'Not checked'
    assert result['signature_error'] == 'failed'
