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


def test_delete_removes_file_and_is_idempotent(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "file_vault_dir", str(tmp_path))
    ref = filevault.store(b"contenu-a-purger")
    assert filevault.delete(ref) is True
    assert not (tmp_path / f"{ref}.enc").exists()
    assert filevault.delete(ref) is False


def test_delete_rejects_invalid_ref(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "file_vault_dir", str(tmp_path))
    with pytest.raises(filevault.FileRefError):
        filevault.delete("../../etc/passwd")
    with pytest.raises(filevault.FileRefError):
        filevault.delete("pas-une-ref")
    # Référence bien formée mais fichier absent : pas une erreur.
    assert filevault.delete("0" * 32) is False


def test_delete_leaves_other_files_intact(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "file_vault_dir", str(tmp_path))
    keep = filevault.store(b"a-conserver")
    gone = filevault.store(b"a-supprimer")
    assert filevault.delete(gone) is True
    assert filevault.load(keep) == b"a-conserver"
