import pytest


@pytest.fixture(autouse=True)
def isolated_data_dir(tmp_path, monkeypatch):
    """Send the key, mapping store and audit log to a temp folder, never ~/.pii_anonymizer."""
    from pii_anonymizer import core

    monkeypatch.setattr(core, "DATA_DIR", tmp_path)
    monkeypatch.setattr(core, "MAP_PATH", tmp_path / "mapping_store.json")
    monkeypatch.setattr(core, "KEY_PATH", tmp_path / "secret.key")
    monkeypatch.setattr(core, "LOG_PATH", tmp_path / "audit_log.jsonl")
