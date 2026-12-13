"""Local preferences; never store API keys."""
from pathlib import Path
import os, json, re, tempfile
DEFAULTS = {'language':'ru','monitor_seconds':5,'auto_updates':False,'repository':''}
REPO = re.compile(r'^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}$')

def valid_repository(value):
    return isinstance(value,str) and bool(REPO.fullmatch(value)) and value.split('/')[1] not in ('.','..')

def settings_path():
    root = Path(os.environ.get('WINTRACE_CONFIG_DIR') or os.environ.get('LOCALAPPDATA') or Path.home()/'.config')
    return root/'WinTrace'/'settings.json'

def normalize(data):
    result = DEFAULTS.copy()
    if not isinstance(data,dict): return result
    if data.get('language') in ('ru','en'): result['language']=data['language']
    if type(data.get('monitor_seconds')) is int and 5<=data['monitor_seconds']<=60: result['monitor_seconds']=data['monitor_seconds']
    if valid_repository(data.get('repository')): result['repository']=data['repository']
    result['auto_updates']=data.get('auto_updates') is True and bool(result['repository'])
    return result

def load(path=None):
    p=Path(path or settings_path())
    try:
        if p.stat().st_size>65536: return DEFAULTS.copy()
        return normalize(json.loads(p.read_text(encoding='utf-8')))
    except (OSError,ValueError): return DEFAULTS.copy()

def save(data,path=None):
    p=Path(path or settings_path()); p.parent.mkdir(parents=True,exist_ok=True)
    fd,name=tempfile.mkstemp(dir=p.parent,prefix='.settings-',suffix='.tmp')
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f: json.dump(normalize(data),f,ensure_ascii=False,indent=2)
        os.replace(name,p)
    finally:
        if os.path.exists(name): os.unlink(name)
