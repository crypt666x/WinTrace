import json
from unittest.mock import patch, MagicMock
from urllib.error import HTTPError, URLError
import pytest
from wintrace.virustotal import lookup_hash, NoRedirect

HASH = 'a'*64
KEY = 'example-private-key'


def test_lookup():
    with patch('wintrace.virustotal.build_opener') as build:
        opener = build.return_value
        opener.open.return_value.__enter__.return_value.read.return_value = json.dumps({'data':{'attributes':{'last_analysis_stats':{'malicious':2,'suspicious':1,'undetected':57},'last_analysis_date':1}}}).encode()
        result = lookup_hash(HASH, KEY)
        req = opener.open.call_args.args[0]
        assert req.full_url == 'https://www.virustotal.com/api/v3/files/' + HASH
        assert req.get_method() == 'GET' and req.data is None
        assert req.get_header('X-apikey') == KEY
        assert result['malicious'] == 2 and result['suspicious'] == 1
        assert KEY not in str(result)
        assert isinstance(build.call_args.args[0], NoRedirect)


@pytest.mark.parametrize('code',[401,403,429,500,302])
def test_http_error(code):
    with patch('wintrace.virustotal.build_opener') as build:
        build.return_value.open.side_effect = HTTPError('https://www.virustotal.com',code,KEY,{},None)
        with pytest.raises(RuntimeError) as exc:
            lookup_hash(HASH,KEY)
        assert KEY not in str(exc.value)


def test_not_found():
    with patch('wintrace.virustotal.build_opener') as build:
        build.return_value.open.side_effect = HTTPError('https://www.virustotal.com',404,'missing',{},None)
        assert lookup_hash(HASH,KEY)['status'] == 'not_found'


def test_bad_hash_or_key():
    with patch('wintrace.virustotal.build_opener') as build:
        for h,k in [('invalid',KEY),(HASH,''),(HASH,'a\nb')]:
            with pytest.raises(ValueError): lookup_hash(h,k)
        build.assert_not_called()


def test_network_error():
    with patch('wintrace.virustotal.build_opener') as build:
        build.return_value.open.side_effect = URLError(KEY)
        with pytest.raises(RuntimeError) as exc: lookup_hash(HASH,KEY)
        assert KEY not in str(exc.value)


def test_invalid_response():
    with patch('wintrace.virustotal.build_opener') as build:
        build.return_value.open.return_value.__enter__.return_value.read.return_value = b'{}'
        with pytest.raises(RuntimeError): lookup_hash(HASH,KEY)
