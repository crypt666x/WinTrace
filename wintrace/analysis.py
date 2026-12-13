"""Local defensive diagnostics; heuristic findings are not malware verdicts."""
from __future__ import annotations
import html
import json
from pathlib import Path
import ipaddress


def pe_metadata(path):
    """Parse PE headers and imports without executing the file."""
    try:
        import pefile
    except ImportError:
        return {'status': 'unavailable', 'error': 'Install pefile from requirements.txt'}
    p = Path(path)
    with p.open('rb') as f:
        if f.read(2) != b'MZ':
            return {'status': 'not_pe'}
    if p.stat().st_size > 64 * 1024 * 1024:
        return {'status': 'unavailable', 'error': 'PE parsing limit: 64 MiB'}
    pe = None
    try:
        pe = pefile.PE(str(p), fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
        decode = lambda b: b.decode('utf-8', errors='replace') if b else ''
        imports = []
        for entry in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', [])[:128]:
            imports.append({'library': decode(entry.dll), 'functions': [decode(i.name) if i.name else f'ordinal:{i.ordinal}' for i in entry.imports[:256]]})
        return {'status':'ok','machine':hex(pe.FILE_HEADER.Machine), 'timestamp_raw':pe.FILE_HEADER.TimeDateStamp,
                'subsystem':pe.OPTIONAL_HEADER.Subsystem, 'entry_point_rva':hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                'sections':[{'name':decode(s.Name.rstrip(b'\0')), 'size':s.SizeOfRawData, 'entropy':round(s.get_entropy(),2)} for s in pe.sections[:96]],
                'imports':imports, 'note':'Imports and timestamps alone do not establish intent; lists are bounded.'}
    except (pefile.PEFormatError, OSError, ValueError, OverflowError) as e:
        return {'status':'unavailable','error':str(e)}
    finally:
        if pe is not None: pe.close()


def user_location(path):
    p = str(path or '').replace('/', '\\').casefold()
    return any(x in p for x in ('\\appdata\\', '\\downloads\\', '\\temp\\', '%temp%', '%appdata%', '%localappdata%'))


def external(remote):
    if not remote: return False
    try:
        host = remote.rsplit(':', 1)[0].strip('[]').split('%')[0]
        return ipaddress.ip_address(host).is_global
    except ValueError: return False


def enrich_network(rows, processes):
    by_pid = {r.get('pid'):r for r in processes if r.get('pid') is not None}
    return [dict(r, name=by_pid.get(r.get('pid'),{}).get('name',''), path=by_pid.get(r.get('pid'),{}).get('path','')) for r in rows]


def findings(sections):
    from .signatures import path_key
    def rows(k): return sections.get(k,{}).get('rows',[])
    public = {r.get('pid') for r in rows('connections') if r.get('pid') is not None and external(r.get('remote',''))}
    entries = {}
    def register(row, path, name, source, network=False, command=''):
        key=path_key(path) or ('unresolved',source,str(name),str(command),str(row.get('pid','')))
        entry=entries.setdefault(key,{'name':name or '', 'path':path or '', 'sources':[], 'network':False, 'signature':'Not checked', 'signer':'', 'commands':[]})
        if source not in entry['sources']: entry['sources'].append(source)
        if command and command not in entry['commands']: entry['commands'].append(command)
        entry['network'] |= network
        status=row.get('signature','Not checked')
        priority={'Not checked':0,'Unknown':0,'UnknownError':0,'NotSupportedFileFormat':0,'NotSigned':1,'Valid':2,'NotTrusted':3,'HashMismatch':4}
        if priority.get(status,0)>=priority.get(entry['signature'],0):
            for field in ('signature','signer','issuer','thumbprint','signature_message','signature_error'):
                entry[field]=row.get(field,'Not checked' if field=='signature' else '')
    for p in rows('processes'):
        register(p,p.get('path',''),p.get('name',''),'Процессы',p.get('pid') in public)
    for key, field, name, label in [('startup','Command','Name','Автозагрузка'),('services','PathName','Name','Автоматические службы'),('tasks','Actions','TaskName','Планировщик')]:
        for p in rows(key):
            if key=='services' and str(p.get('StartMode','')).casefold()!='auto': continue
            if key=='tasks' and str(p.get('State','')).casefold()=='disabled': continue
            register(p,p.get('executable_path',''),p.get(name,''),label,command=p.get(field,''))
    result=[]
    for e in entries.values():
        sig=e['signature']; score=0; reasons=[]; evidence=[]
        persistent=any(s!='Процессы' for s in e['sources'])
        if persistent: evidence.append('Обнаружена запись автоматического запуска; сама по себе не является угрозой.')
        if e['network']: evidence.append('У активного процесса есть соединение с публичным IP; это также нормально для многих приложений.')
        if sig=='Valid':
            # Windows trust result, not a name-based allowlist or a safety verdict.
            continue
        if sig=='HashMismatch':
            score=60; reasons.append('Windows обнаружила несовпадение хеша цифровой подписи.')
        elif sig=='NotTrusted':
            score=25; reasons.append('Windows не доверяет цифровой подписи; это не обязательно означает заражение.')
            if persistent and e['network']: score=45; reasons.append('Дополнительно наблюдаются автозапуск и внешнее соединение.')
        elif sig=='NotSigned':
            reasons.append('У файла отсутствует цифровая подпись.')
            if persistent and e['network']:
                score=45; reasons.append('Одновременно наблюдаются автозапуск и внешнее соединение; требуется ручная проверка.')
            elif persistent or e['network']:
                score=15; reasons.append('Есть дополнительный контекст, недостаточный для вывода об угрозе.')
        else:
            reasons.append('Статус подписи не установлен; это ограничение проверки, а не признак заражения.')
        classification='Потенциальная угроза' if score>=40 else 'Требует внимания' if score>=20 else 'Неизвестно / информация'
        result.append(dict(e,score=score,classification=classification,category='RAT indicators' if score>=40 and persistent and e['network'] else 'Signature / inventory',reason=' '.join(reasons),evidence=evidence))
    return sorted(result,key=lambda r:(-r['score'],str(r['name']).casefold()))


def risk_summary(sections, alerts):
    keys = ('processes','connections','startup','services','tasks')
    incomplete = [k for k in keys if sections.get(k,{}).get('status') != 'ok']
    score = max((r['score'] for r in alerts),default=0)
    return {'score':score,'scale':100,'findings':sum(r['score']>=20 for r in alerts),'potential':sum(r['score']>=40 for r in alerts),'informational':sum(r['score']<20 for r in alerts),'incomplete':incomplete,
            'note':'Эвристический индекс, не вероятность заражения. Ноль означает отсутствие сработавших правил риска, а не безопасность.'}


def finding_details(row, language="ru"):
    from .i18n import translate, data_text
    t=lambda value: translate(value, language)
    fields=[('classification','Классификация'),('score','Индекс риска'),('name','Имя'),('path','Путь к файлу'),('signature','Статус Authenticode'),('signer','Субъект сертификата / издатель'),('issuer','Центр сертификации'),('thumbprint','Отпечаток сертификата'),('signature_message','Сообщение Windows'),('signature_error','Ошибка проверки'),('reason','Причина')]
    lines=[f"{t(label)}: {(data_text(row[key],language) if key in ('classification','reason') else row[key]) if row.get(key) not in (None,'') else t('Нет данных')}" for key,label in fields]
    for key,label in [('sources','Источники'),('evidence','Наблюдения'),('commands','Команды запуска (только текст)')]:
        lines.extend(['',t(label)+':',*(str(data_text(v,language) if key!='commands' else v) for v in row.get(key,[]))])
    lines.extend(['',t('Рекомендация: проверьте происхождение файла и результаты штатного антивируса. Не удаляйте системные файлы на основании одного эвристического результата.')])
    return '\n'.join(lines)


def timeline(sections, now):
    rows = [dict(r, event='Запуск программы') for r in sections.get('history',{}).get('rows',[])]
    for p in sections.get('processes',{}).get('rows',[]):
        if p.get('started_at'):
            rows.append({'time_utc':p['started_at'],'name':p.get('name',''),'path':p.get('path',''),'pid':p.get('pid'),'source':'Process snapshot','event':'Время старта активного процесса'})
    return sorted(rows, key=lambda r:r.get('time_utc',''), reverse=True)


FIELDS = {'processes':('pid','name','path','started_at'), 'connections':('pid','local','remote','status'),
          'services':('Name','State','StartMode','PathName'), 'drivers':('Name','State','StartMode','PathName'),
          'startup':('Name','Command','Location','User'), 'tasks':('TaskName','TaskPath','State','Actions')}


def compare(before, after):
    if not isinstance(before,dict) or not isinstance(after,dict): raise ValueError('Invalid snapshot')
    changes, skipped = [], []
    for key, fields in FIELDS.items():
        a = before.get('sections',{}).get(key,{}); b = after.get('sections',{}).get(key,{})
        if a.get('status') != 'ok' or b.get('status') != 'ok':
            skipped.append(key); continue
        def index(section):
            return {tuple(str(row.get(f,'')) for f in fields) for row in section['rows']}
        old,new = index(a),index(b)
        for kind, entries in [('Добавлено / новое состояние',new-old),('Удалено / прежнее состояние',old-new)]:
            for entry in sorted(entries):
                changes.append({'category':key,'change':kind,'detail':' | '.join(f'{f}: {v}' for f,v in zip(fields,entry))})
    return {'rows':changes,'skipped':skipped,'before':before.get('created_at'),'after':after.get('created_at')}


def load_snapshot(path):
    p=Path(path)
    if p.stat().st_size > 30*1024*1024: raise ValueError('Snapshot exceeds 30 MiB')
    data=json.loads(p.read_text(encoding='utf-8'))
    if not isinstance(data,dict) or data.get('schema') != 1 or not isinstance(data.get('sections'),dict): raise ValueError('Invalid snapshot')
    for key in FIELDS:
        section=data['sections'].get(key,{})
        if not isinstance(section,dict) or not isinstance(section.get('rows',[]),list) or any(not isinstance(r,dict) for r in section.get('rows',[])):
            raise ValueError('Invalid snapshot rows')
    return data


def export_html(report, path):
    esc=lambda x:html.escape(str(x),quote=True)
    parts=['<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WinTrace report</title><style>body{background:#10141c;color:#e6edf7;font:15px system-ui;margin:30px}h1,h2{color:#ff666e}table{border-collapse:collapse;width:100%;overflow-wrap:anywhere}th,td{border:1px solid #34404e;padding:7px;text-align:left}th{background:#253142}section{margin:24px 0;overflow:auto}</style><body><h1>WinTrace — локальный отчёт</h1>',f'<p>UTC: {esc(report.get("created_at"))}</p><p>{esc(report.get("risk",{}))}</p><p>Не является заключением антивируса. Отчёт может содержать личные сведения.</p>']
    for key, section in report.get('sections',{}).items():
        rows=section.get('rows',[]); cols=list(dict.fromkeys(k for r in rows for k in r))
        parts.append(f'<section><h2>{esc(key)} ({len(rows)})</h2><p>{esc(section.get("status"))} — {esc(section.get("error",""))}</p><table><thead><tr>'+''.join(f'<th>{esc(c)}</th>' for c in cols)+'</tr></thead><tbody>')
        parts.extend('<tr>'+''.join(f'<td>{esc(r.get(c,""))}</td>' for c in cols)+'</tr>' for r in rows)
        parts.append('</tbody></table></section>')
    parts.append('</body></html>')
    Path(path).write_text(''.join(parts),encoding='utf-8')
