"""Explicit hash-only VirusTotal v3 report retrieval. No file uploads."""
import json
import re
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPRedirectHandler


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def lookup_hash(sha256, api_key):
    if not isinstance(sha256, str) or not re.fullmatch(r'[a-fA-F0-9]{64}', sha256):
        raise ValueError('Некорректный SHA-256.')
    key = api_key.strip()
    if not key or any(c.isspace() or ord(c) > 126 or ord(c) < 33 for c in key):
        raise ValueError('Введите корректный API-ключ VirusTotal.')
    sha256 = sha256.lower()
    link = 'https://www.virustotal.com/gui/file/' + sha256
    req = Request('https://www.virustotal.com/api/v3/files/' + sha256,
                  headers={'x-apikey': key, 'Accept': 'application/json'}, method='GET')
    try:
        with build_opener(NoRedirect()).open(req, timeout=20) as response:
            raw = response.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024:
                raise ValueError("Response too large")
            payload = json.loads(raw)
    except HTTPError as exc:
        code = exc.code
        exc.close()
        if code == 404:
            return {'status': 'not_found', 'sha256': sha256, 'url': link}
        messages = {401: 'Неверный API-ключ VirusTotal.', 403: 'Доступ к API запрещён.',
                    429: 'Лимит запросов VirusTotal исчерпан. Попробуйте позже.'}
        raise RuntimeError(messages.get(code, f'VirusTotal: HTTP {code}.')) from None
    except (URLError, OSError):
        raise RuntimeError('Не удалось подключиться к VirusTotal.') from None
    except (ValueError, UnicodeError):
        raise RuntimeError('Некорректный ответ VirusTotal.') from None
    try:
        attrs = payload['data']['attributes']
        stats = attrs['last_analysis_stats']
        if not isinstance(stats, dict) or not stats or any(type(v) is not int or v < 0 for v in stats.values()):
            raise ValueError
        date = attrs.get('last_analysis_date')
        analyzed = datetime.fromtimestamp(date, timezone.utc).isoformat() if date else None
        return {'status': 'found', 'sha256': sha256, 'url': link,
                'last_analysis_utc': analyzed, 'stats': stats,
                'malicious': stats.get('malicious', 0), 'suspicious': stats.get('suspicious', 0)}
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError, OSError):
        raise RuntimeError('VirusTotal не вернул корректную статистику анализа.') from None
