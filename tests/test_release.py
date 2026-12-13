import io, json, urllib.error
import pytest
from wintrace import settings, updates
from wintrace.dashboard import summarize
from wintrace.i18n import translate, data_text

@pytest.mark.parametrize('bad',['https://github.com/a/b','a/../b','a/..','a/b?x=1','a/b#c','a/b/c',None,'/b'])
def test_invalid_repo(bad):
    assert not settings.valid_repository(bad)

def test_settings_roundtrip(tmp_path):
    p=tmp_path/'nested'/'settings.json'
    data={'language':'en','monitor_seconds':15,'auto_updates':True,'repository':'owner/WinTrace','api_key':'secret'}
    settings.save(data,p)
    assert settings.load(p)=={k:v for k,v in data.items() if k!='api_key'}
    assert 'secret' not in p.read_text()

def test_invalid_settings(tmp_path):
    p=tmp_path/'settings.json'; p.write_text('{bad')
    assert settings.load(p)==settings.DEFAULTS
    assert settings.normalize({'language':'xx','monitor_seconds':True,'auto_updates':True,'repository':'bad'})==settings.DEFAULTS

class Fake:
    def __init__(self,tag): self.tag=tag
    def open(self,req,timeout):
        assert req.full_url=='https://api.github.com/repos/owner/WinTrace/releases/latest'
        assert timeout==10
        return io.BytesIO(json.dumps({'tag_name':self.tag}).encode())

@pytest.mark.parametrize('tag,status',[('v0.5.1','available'),('v0.5.0','current'),('v0.4.9','current'),('v0.10.0','available')])
def test_update(tag,status):
    assert updates.check('owner/WinTrace',opener=Fake(tag))['status']==status

@pytest.mark.parametrize('tag',['nightly','v1.2.3-beta','1.2','v01.2.3'])
def test_bad_tag(tag):
    with pytest.raises(ValueError): updates.check('owner/WinTrace',opener=Fake(tag))

def test_no_release():
    class NotFound:
        def open(self,req,timeout): raise urllib.error.HTTPError(req.full_url,404,'missing',None,None)
    assert updates.check('owner/WinTrace',opener=NotFound())=={'status':'not_found'}

def test_dashboard_no_scan():
    assert summarize(None)['risk']=='—'
    assert summarize(None)['risk_value'] is None

def test_dashboard_partial():
    r=summarize({'sections':{'processes':{'status':'partial','rows':[{}]},'connections':{'status':'unavailable','rows':[]}},'risk':{'score':0,'findings':0,'signature_coverage':{'checked':3,'total':9}}})
    assert r['risk']=='0/100' and r['processes']=='1+' and r['connections']=='—' and r['signatures']=='3/9' and r['incomplete']

def test_translation():
    assert translate('Обзор','en')=='Overview'
    assert translate('Обзор','ru')=='Обзор'
    assert data_text('У файла отсутствует цифровая подпись.','en')=='The file is unsigned.'
