"""Read-only process creation event history; does not enable or change logging."""
import json
import ntpath
import subprocess

SOURCES = {
    'Security 4688': ('Security', 4688, 'NewProcessName', 'NewProcessId'),
    'Sysmon 1': ('Microsoft-Windows-Sysmon/Operational', 1, 'Image', 'ProcessId'),
}
DAYS = 7
MAX_EVENTS = 1000


def query_source(powershell, name):
    log, event_id, image_field, pid_field = SOURCES[name]
    # All interpolated values are fixed constants, never user input.
    script = f"""
try {{
    $events = @(Get-WinEvent -FilterHashtable @{{LogName='{log}'; Id={event_id}; StartTime=(Get-Date).AddDays(-{DAYS})}} -MaxEvents {MAX_EVENTS} -ErrorAction Stop)
}} catch {{
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {{ '[]'; return }}
    throw
}}
$rows = @(foreach ($e in $events) {{
    $xml = [xml]$e.ToXml(); $fields = @{{}}
    foreach ($d in $xml.Event.EventData.Data) {{ $fields[[string]$d.Name] = [string]$d.'#text' }}
    if ($fields['{image_field}']) {{
        [pscustomobject]@{{time_utc=$e.TimeCreated.ToUniversalTime().ToString('o'); path=$fields['{image_field}']; pid=$fields['{pid_field}']}}
    }}
}})
ConvertTo-Json -InputObject $rows -Depth 3 -Compress
"""
    raw = powershell(script, timeout=60)
    parsed = json.loads(raw) if raw else []
    if not isinstance(parsed, list):
        raise ValueError('Unexpected event history format')
    rows = []
    for row in parsed:
        if not isinstance(row, dict) or not isinstance(row.get('path'), str) or not row['path']:
            continue
        rows.append({'source': name, 'time_utc': str(row.get('time_utc') or ''),
                     'name': ntpath.basename(row['path']), 'path': row['path'], 'pid': str(row.get('pid') or '')})
    return rows


def collect(powershell):
    rows, sources = [], {}
    for name in SOURCES:
        try:
            result = query_source(powershell, name)
            rows.extend(result)
            sources[name] = {'status': 'ok', 'count': len(result), 'limit_reached': len(result) >= MAX_EVENTS}
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            sources[name] = {'status': 'unavailable', 'error': str(exc)}
    count = sum(s['status'] == 'ok' for s in sources.values())
    status = 'ok' if count == len(SOURCES) else 'partial' if count else 'unavailable'
    return {'status': status, 'rows': sorted(rows, key=lambda r: r['time_utc'], reverse=True),
            'sources': sources, 'days': DAYS, 'max_events_per_source': MAX_EVENTS,
            'error': '; '.join(f'{name}: {s["error"]}' for name, s in sources.items() if s['status'] == 'unavailable')}


def system_events(powershell):
    """Recent service-installation and service start-mode events (existing logs only)."""
    script = """
try {
    $events = @(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'; Id=7045,7040; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 1000 -ErrorAction Stop)
} catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { '[]'; return }
    throw
}
$rows = @(foreach ($e in $events) {
    $xml = [xml]$e.ToXml(); $fields = @{}
    foreach ($d in $xml.Event.EventData.Data) { $fields[[string]$d.Name] = [string]$d.'#text' }
    [pscustomobject]@{time_utc=$e.TimeCreated.ToUniversalTime().ToString('o'); id=$e.Id; name=$(if ($e.Id -eq 7045) {$fields['ServiceName']} else {$fields['param1']}); path=$fields['ImagePath']}
})
ConvertTo-Json -InputObject $rows -Depth 3 -Compress
"""
    try:
        raw = powershell(script, timeout=60)
        data = json.loads(raw or '[]')
        if not isinstance(data,list): raise ValueError('Unexpected system event format')
        rows = [{'time_utc':str(r.get('time_utc') or ''),'event':'Установка службы' if r.get('id') == 7045 else 'Изменение типа запуска службы','name':str(r.get('name') or ''),'path':str(r.get('path') or ''),'source':'System '+str(r.get('id'))} for r in data if isinstance(r,dict) and r.get('id') in (7045,7040)]
        return {'status':'ok','rows':rows,'limit_reached':len(data)>=1000}
    except (OSError,RuntimeError,ValueError,subprocess.TimeoutExpired) as e:
        return {'status':'unavailable','rows':[],'error':str(e)}
