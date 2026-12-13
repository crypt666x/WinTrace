"""Opt-in check of public GitHub release metadata; never downloads or executes binaries."""
import json, re, urllib.request, urllib.error
from .settings import valid_repository
from . import __version__

VERSION = re.compile(r'^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')
def version_tuple(value):
    m=VERSION.fullmatch(str(value))
    if not m: raise ValueError('Expected a stable release tag such as v1.0.0.')
    return tuple(map(int,m.groups()))

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl): return None

def check(repository, current=__version__, opener=None):
    if not valid_repository(repository): raise ValueError('Use owner/repository.')
    url=f'https://api.github.com/repos/{repository}/releases/latest'
    req=urllib.request.Request(url,headers={'Accept':'application/vnd.github+json','User-Agent':'WinTrace/'+current,'X-GitHub-Api-Version':'2022-11-28'})
    try:
        with (opener or urllib.request.build_opener(NoRedirect())).open(req,timeout=10) as response:
            raw=response.read(1024*1024+1)
            if len(raw)>1024*1024: raise ValueError('Release response too large.')
            data=json.loads(raw)
    except urllib.error.HTTPError as e:
        if e.code==404: return {'status':'not_found'}
        raise RuntimeError(f'GitHub HTTP {e.code}') from e
    if not isinstance(data,dict) or data.get('draft') or data.get('prerelease'): raise ValueError('No stable release metadata.')
    latest=data.get('tag_name','')
    return {'status':'available' if version_tuple(latest)>version_tuple(current) else 'current','latest':latest,'url':f'https://github.com/{repository}/releases/latest'}
