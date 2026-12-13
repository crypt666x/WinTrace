"""Read-only integration smoke test on a Windows runner; no report is uploaded."""
import sys,os,platform
from pathlib import Path
from tempfile import TemporaryDirectory
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from wintrace.core import scan,inspect_file,live_sample,export_report
from wintrace.analysis import export_html,load_snapshot,compare
assert platform.system()=='Windows', 'Windows required'
r=scan(lambda section: print('Checking',section,flush=True))
expected={'processes','connections','services','drivers','startup','history','tasks','findings','timeline'}
assert expected==set(r['sections'])
for name,section in r['sections'].items():
    assert section['status'] in ('ok','partial','unavailable') and isinstance(section['rows'],list)
    print(name,section['status'],len(section['rows']))
assert r['sections']['processes']['status']=='ok' and r['sections']['processes']['rows']
for name in ('services','drivers','startup','tasks'):
    assert r['sections'][name]['status']=='ok',f'{name} inventory failed on runner'
p=Path(os.environ['SystemRoot'])/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
f=inspect_file(p); assert len(f['sha256'])==64 and f['pe']['status']=='ok'
assert f['signature'] != 'Not checked', (
    f"Authenticode error: {f.get('signature_error', 'No details')}"
)
s=live_sample(); assert s['sections']['processes']['status']=='ok'
with TemporaryDirectory() as d:
    j=Path(d)/'snapshot.json'; h=Path(d)/'report.html'; export_report(r,j); export_html(r,h)
    assert not compare(load_snapshot(j),r)['rows'] and h.stat().st_size>0
print('Windows smoke completed. Event-log coverage may be partial.')
