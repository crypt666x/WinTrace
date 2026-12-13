import pytest

@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch,tmp_path):
    monkeypatch.setenv('WINTRACE_CONFIG_DIR',str(tmp_path/'config'))
