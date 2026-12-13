import json
from unittest.mock import patch
import pytest
from wintrace import core, analysis
from wintrace.signatures import collect, command_path, path_key


def sec(rows): return {'status':'ok','rows':rows}

@pytest.mark.parametrize('name',['Discord','OneDrive','Roblox'])
@pytest.mark.parametrize('status',['Valid','NotSigned','Unknown'])
def test_ordinary_startup_no_warning(name,status):
    path=rf'C:\Users\Test\AppData\Local\{name}\{name}.exe'
    rows=[{'Name':name,'Command':path,'executable_path':path,'signature':status,'signer':'Example publisher'}]
    out=analysis.findings({'startup':sec(rows)})
    assert not any(x['score']>=20 for x in out)


def test_combined_findings_and_details():
    path=r'C:\Example\program.exe'
    out=analysis.findings({'startup':sec([{'Name':'example','executable_path':path,'Command':path,'signature':'NotSigned'}]),'processes':sec([{'name':'program','path':path.upper(),'pid':55,'signature':'NotSigned'}]),'connections':sec([{'pid':55,'remote':'8.8.8.8:443'}])})
    assert len(out)==1 and out[0]['score']>=40
    assert len(out[0]['sources'])==2
    assert out[0]['reason'] in analysis.finding_details(out[0])


def test_name_never_overrides_signature():
    out=analysis.findings({'processes':sec([{'name':'OneDrive.exe','path':r'C:\Example\OneDrive.exe','signature':'HashMismatch','signer':'Microsoft'}])})
    assert out[0]['score']>=40


def test_command_parsing():
    assert command_path(r'"%LOCALAPPDATA%\Example App\app.exe" --start',{'LOCALAPPDATA':r'C:\Users\x\AppData\Local'})==r'C:\Users\x\AppData\Local\Example App\app.exe'
    assert command_path(r'C:\Program Files\Example\app.exe --start')==''
    assert command_path(r'\\server\share\app.exe')==''
    assert command_path('app.exe')==''


def test_single_batch_and_dedup():
    path=r'C:\Example\test.exe'
    def fake(script,**kwargs):
        assert json.loads(kwargs['extra_env']['WINTRACE_PATHS'])=={'paths':[path]}
        return json.dumps({'rows':{'path':path.upper(),'signature':'Valid','signer':'Publisher','thumbprint':'123'}})
    assert collect([path,path.upper()],fake)[path_key(path)]['thumbprint']=='123'


def test_batch_failure_preserves_success():
    paths=[fr'C:\Example\{i}.exe' for i in range(17)]
    def fake(script,**kwargs):
        batch=json.loads(kwargs['extra_env']['WINTRACE_PATHS'])['paths']
        if len(batch)>1: raise RuntimeError('batch failed')
        return json.dumps({'rows':[{'path':batch[0],'signature':'Valid'}]})
    out=collect(paths,fake)
    assert out[path_key(paths[0])]['signature']=='Unknown'
    assert out[path_key(paths[-1])]['signature']=='Valid'


def test_coverage_and_persistence_certificate():
    path=r'C:\Users\test\AppData\Local\app.exe'
    sections={'processes':sec([{'path':path},{'pid':4,'path':''}]),'startup':sec([{'Name':'example','Command':f'"{path}" --test'}]),'services':sec([]),'tasks':sec([])}
    with patch.object(core,'WINDOWS',True),patch.object(core,'signatures',return_value={path_key(path):{'signature':'Valid','signer':'Publisher'}}):
        coverage=core.attach_signatures(sections)
    assert coverage['checked']==2 and coverage['no_path']==1
    assert sections['startup']['rows'][0]['signer']=='Publisher'
    assert not any(r['score']>=20 for r in analysis.findings(sections))
