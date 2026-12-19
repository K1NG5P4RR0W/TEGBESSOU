import pytest

from app.core import filevault
from app.core.config import settings


def test_store_encrypts_at_rest_and_load_roundtrip(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "file_vault_dir", str(tmp_path))
    content = b"autorisation-scope-sensible"
    ref = filevault.store(content)
    stored = tmp_path / f"{ref}.enc"
    assert stored.is_file()
    assert stored.read_bytes() != content
    assert content not in stored.read_bytes()
    assert filevault.load(ref) == content


def test_load_rejects_invalid_ref_and_missing_file(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "file_vault_dir", str(tmp_path))
    with pytest.raises(filevault.FileRefError):
        filevault.load("../../etc/passwd")
    with pytest.raises(filevault.FileRefError):
        filevault.load("0" * 32)
