"""Read-only Authenticode inventory with bounded batches and explicit coverage."""
import json
import ntpath
import re
import subprocess


def path_key(path):
    return ntpath.normcase(ntpath.normpath(str(path))) if path else ''


def local_path(path):
    return bool(re.fullmatch(r'[A-Za-z]:[\\/][^\x00\r\n]+', str(path or ''))) and not ':' in str(path)[2:]


def command_path(command, env=None):
    """Conservatively identify a literal absolute executable; never execute commands."""
    env = {k.casefold(): v for k,v in (env or {}).items()}
    value = str(command or '').strip()
    value = re.sub(r'%([^%]+)%', lambda m: env.get(m[1].casefold(),m[0]), value)
    if value.startswith('"'):
        match = re.match(r'^"([^"\r\n]+)"(?:\s|$)', value)
        candidate = match[1] if match else ''
    else:
        candidate = value.split(None,1)[0] if value else ''
        # An unquoted string containing spaces in the executable path is ambiguous.
    if local_path(candidate) and ntpath.splitext(candidate)[1].casefold() in ('.exe','.com','.dll','.sys','.ps1','.bat','.cmd'):
        return ntpath.normpath(candidate)
    return ''


SCRIPT = r'''
$request = ConvertFrom-Json -InputObject $env:WINTRACE_PATHS
$rows = @(
  foreach ($p in $request.paths) {
    try {
      $drive = [System.IO.DriveInfo]::new($p.Substring(0,3))
      if ($drive.DriveType -ne [System.IO.DriveType]::Fixed) { throw 'Not a fixed local drive' }
      if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw 'File unavailable' }
      $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
      $c = $s.SignerCertificate
      [pscustomobject]@{path=$p;signature=[string]$s.Status;signature_message=[string]$s.StatusMessage;signer=[string]$c.Subject;issuer=[string]$c.Issuer;thumbprint=[string]$c.Thumbprint}
    } catch {
      [pscustomobject]@{path=$p;signature='Unknown';signature_error=$_.Exception.Message}
    }
  }
)
ConvertTo-Json -InputObject @{rows=$rows} -Depth 4 -Compress
'''


def collect(paths, powershell, limit=400):
    unique = {}
    for path in paths:
        if local_path(path): unique.setdefault(path_key(path),path)
    results = {}
    selected = list(unique.items())[:limit]
    for i in range(0,len(selected),16):
        batch = selected[i:i+16]
        try:
            raw = powershell(SCRIPT, timeout=45, extra_env={'WINTRACE_PATHS':json.dumps({'paths':[p for _,p in batch]},ensure_ascii=True)})
            data = json.loads(raw)
            rows = data['rows']
            if isinstance(rows,dict): rows=[rows]
            if not isinstance(rows,list): raise ValueError('Invalid signature response')
            requested = dict(batch)
            for row in rows:
                if not isinstance(row,dict): continue
                key = path_key(row.get('path'))
                if key in requested: results[key] = row
            for key,_ in batch:
                results.setdefault(key,{'signature':'Unknown','signature_error':'No result returned'})
        except (OSError,RuntimeError,ValueError,KeyError,TypeError,subprocess.TimeoutExpired) as e:
            for key,_ in batch:
                results[key]={'signature':'Unknown','signature_error':str(e)[:500]}
    for key in list(unique)[limit:]: results[key]={'signature':'Not checked','signature_error':'Scan limit reached'}
    return results
