from __future__ import annotations
import hashlib
import json
import os
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
import psutil
from .history import collect as collect_history, system_events
from . import analysis, signatures as sigcheck

SCHEMA = 1
WINDOWS = platform.system() == 'Windows'
PS_SCRIPTS = {
    'services': "Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName",
    'drivers': "Get-CimInstance Win32_SystemDriver | Select-Object Name,DisplayName,State,StartMode,PathName",
    'startup': "Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User",
    'tasks': "Get-ScheduledTask | Select-Object TaskName,TaskPath,@{n='State';e={$_.State.ToString()}},@{n='Actions';e={($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join '; '}},@{n='ExecutablePaths';e={@($_.Actions | ForEach-Object { $_.Execute })}}",
}

def utc_now():
    return datetime.now(timezone.utc).isoformat()


def processes():
    rows = []
    for proc in psutil.process_iter(['pid', 'name', 'exe', 'create_time'], ad_value=None):
        try:
            p = proc.info
            rows.append({'pid': p['pid'], 'name': p['name'] or '', 'path': p['exe'] or '', 'started_at': datetime.fromtimestamp(p['create_time'], timezone.utc).isoformat() if p.get('create_time') else ''})
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return sorted(rows, key=lambda x: x['pid'])


def address(value):
    if not value:
        return ''
    host, port = value[0], value[1]
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def connections():
    return [{'pid': c.pid, 'local': address(c.laddr), 'remote': address(c.raddr), 'status': c.status}
            for c in psutil.net_connections(kind='inet')]



def powershell(script, timeout=40, extra_env=None):
    if not WINDOWS:
        raise RuntimeError('This check requires Windows.')

    root = Path(os.environ.get('SystemRoot', r'C:\Windows'))
    exe = root / 'System32' / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe'

    env = {**os.environ, **(extra_env or {})}

    env = {
        k: v for k, v in env.items()
        if k.upper() != 'PSMODULEPATH'
    }

    prefix = (
        "$ErrorActionPreference='Stop'; "
        "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); "
    )

    result = subprocess.run(
        [
            str(exe),
            '-NoLogo',
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            prefix + script
        ],
        capture_output=True,
        encoding='utf-8',
        errors='replace',
        timeout=timeout,
        env=env,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)
    )

    if result.returncode:
        raise RuntimeError(
            result.stderr.strip()[:2000]
            or f'PowerShell exit {result.returncode}'
        )

    return result.stdout.strip()

    if kind not in PS_SCRIPTS:
        raise ValueError('Unknown inventory category')
    raw = powershell(f'@({PS_SCRIPTS[kind]}) | ConvertTo-Json -Depth 4 -Compress')
    if not raw:
        return []
    parsed = json.loads(raw)
    return parsed if isinstance(parsed, list) else [parsed] if isinstance(parsed, dict) else []


def inventory(kind):
    if kind not in PS_SCRIPTS:
        raise ValueError('Unknown inventory category')

    raw = powershell(
        f'@({PS_SCRIPTS[kind]}) | ConvertTo-Json -Depth 4 -Compress'
    )

    if not raw:
        return []

    parsed = json.loads(raw)

    if isinstance(parsed, list):
        return parsed
    if isinstance(parsed, dict):
        return [parsed]

    return []



def inspect_file(path):
    p = Path(path).resolve(strict=True)
    if not p.is_file():
        raise ValueError('Select a regular file.')
    before = p.stat()
    if before.st_size > 512 * 1024 * 1024:
        raise ValueError('File exceeds the 512 MiB limit.')
    digest = hashlib.sha256()
    with p.open('rb') as f:
        total = 0
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            total += len(chunk)
            if total > 512 * 1024 * 1024:
                raise ValueError('File grew beyond the size limit.')
            digest.update(chunk)
    after = p.stat()
    if before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
        raise RuntimeError('File changed during hashing. Retry.')
    row = {'name': p.name, 'path': str(p), 'size': after.st_size, 'sha256': digest.hexdigest(), 'signature': 'Not checked'}
    if WINDOWS:
        try:
            raw = powershell("$s=Get-AuthenticodeSignature -LiteralPath $env:WINTRACE_FILE; $s | Select-Object @{n='status';e={$_.Status.ToString()}},@{n='signer';e={$_.SignerCertificate.Subject}},@{n='issuer';e={$_.SignerCertificate.Issuer}},@{n='thumbprint';e={$_.SignerCertificate.Thumbprint}},@{n='signature_message';e={$_.StatusMessage}} | ConvertTo-Json -Compress", extra_env={'WINTRACE_FILE': str(p)})
            info = json.loads(raw)
            row.update(signature=info.get('status', 'Unknown'), signer=info.get('signer') or '')
            row.update({k:info.get(k) or '' for k in ('issuer','thumbprint','signature_message')})
        except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as e:
            row['signature_error'] = str(e)
    row['pe'] = analysis.pe_metadata(p)
    return row


def signatures(rows):
    return sigcheck.collect([r.get('path','') for r in rows], powershell)


def attach_signatures(sections):
    targets = []
    for row in sections['processes']['rows']:
        targets.append((row,row.get('path','')))
    for key, field in [('startup','Command'),('services','PathName'),('tasks','Actions')]:
        for row in sections[key]['rows']:
            if key == 'services' and str(row.get('StartMode','')).casefold() != 'auto': continue
            if key == 'tasks' and str(row.get('State','')).casefold() == 'disabled': continue
            if key == 'tasks':
                values = row.get('ExecutablePaths') or []
                if isinstance(values,str): values=[values]
                paths = [sigcheck.command_path('"'+str(v).strip('"')+'"',os.environ) for v in values]
                paths = [p for p in paths if p]
                path = paths[0] if len(values)==1 and len(paths)==1 else ''
            else:
                path = sigcheck.command_path(row.get(field,''),os.environ)
            row['executable_path']=path
            targets.append((row,path))
    signed = signatures([{'path':p} for _,p in targets]) if WINDOWS else {}
    checked=0; unavailable=0; unknown=0; errors=[]
    for row,path in targets:
        info = signed.get(sigcheck.path_key(path),{})
        row.update({k:v for k,v in info.items() if k!='path'})
        row.setdefault('signature','Not checked')
        row.setdefault('signer','')
        if row['signature'] in ('Valid','NotSigned','HashMismatch','NotTrusted'):
            checked+=1
        elif not path:
            unavailable+=1
        else:
            unknown+=1
            if info.get('signature_error') and info['signature_error'] not in errors: errors.append(info['signature_error'])
    return {'checked':checked,'no_path':unavailable,'unknown':unknown,'total':len(targets),'errors':errors[:5]}


def live_sample(_=None):
    sections={}
    for k,fn in [('processes',processes),('connections',connections)]:
        try: sections[k]={'status':'ok','rows':fn()}
        except (OSError,RuntimeError,psutil.Error) as e: sections[k]={'status':'unavailable','rows':[],'error':str(e)}
    return {'created_at':utc_now(),'sections':sections}


def scan(progress: Callable[[str], None] = lambda _: None):
    sections = {}
    checks = {'processes': processes, 'connections': connections,
              **{k: (lambda k=k: inventory(k)) for k in PS_SCRIPTS}}
    for name, func in checks.items():
        progress(name)
        try:
            sections[name] = {'status': 'ok', 'rows': func()}
        except (OSError, RuntimeError, ValueError, psutil.Error, subprocess.TimeoutExpired) as e:
            sections[name] = {'status': 'unavailable', 'rows': [], 'error': str(e)}
    progress('history')
    sections['history'] = collect_history(powershell)
    progress('signatures')
    proc = sections['processes']
    coverage = attach_signatures(sections)
    sections['connections']['rows']=analysis.enrich_network(sections['connections']['rows'],proc['rows'])
    alerts=analysis.findings(sections)
    risk=analysis.risk_summary(sections,alerts)
    risk['signature_coverage'] = coverage
    if coverage['unknown'] or coverage['no_path']: risk['incomplete'].append('Цифровые подписи: неполное покрытие')
    sections['findings']={'status':'partial' if risk['incomplete'] else 'ok','rows':alerts,'error':', '.join(risk['incomplete'])}
    progress('timeline')
    system = system_events(powershell)
    events = analysis.timeline(sections, utc_now()) + system['rows']
    timeline_status = 'ok' if sections['history']['status'] == system['status'] == 'ok' else 'partial' if events or 'ok' in (sections['history']['status'],system['status']) else 'unavailable'
    sections['timeline']={'status':timeline_status,'rows':sorted(events,key=lambda r:r.get('time_utc',''),reverse=True),'error':'; '.join(filter(None,[sections['history'].get('error',''),system.get('error','')])), 'system_limit_reached':system.get('limit_reached',False)}
    return {'schema': SCHEMA, 'created_at': utc_now(), 'sections': sections, 'risk':risk}


def export_report(report, path):
    # Reports contain potentially private local paths and addresses. No automatic upload.
    with Path(path).open('w', encoding='utf-8') as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
