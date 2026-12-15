"""Bug hunt §1 M6: restore inspect/apply and /migrate/legacy took a
filesystem path straight from the request body with only an is_file()
check — a non-sudo admin with settings/advanced edit could point the
restore at ANY local file (a Zagros restore replaces the admins
table and JWT secret: full takeover) or import arbitrary local
SQLite databases. Staged paths must resolve INSIDE the restore
staging root.
"""
from pathlib import Path

import pytest

from app.platform import restore_service


def test_staged_file_inside_root_resolves(tmp_path):
    root = restore_service.staging_root(tmp_path)
    inner = root / ".staging-x" / "upload.tar.gz"
    inner.parent.mkdir()
    inner.write_bytes(b"fake")
    assert restore_service.resolve_staged_file(str(inner), tmp_path) == inner.resolve()


def test_absolute_path_outside_root_rejected(tmp_path):
    restore_service.staging_root(tmp_path)
    outside = tmp_path / "elsewhere.db"
    outside.write_bytes(b"fake")
    with pytest.raises(restore_service.RestoreError):
        restore_service.resolve_staged_file(str(outside), tmp_path)


def test_dotdot_escape_rejected(tmp_path):
    root = restore_service.staging_root(tmp_path)
    with pytest.raises(restore_service.RestoreError):
        restore_service.resolve_staged_file(
            str(root / ".." / "secret.db"), tmp_path)


def test_symlink_escape_rejected(tmp_path):
    root = restore_service.staging_root(tmp_path)
    outside = tmp_path / "target.db"
    outside.write_bytes(b"fake")
    link = root / "link.db"
    link.symlink_to(outside)
    with pytest.raises(restore_service.RestoreError):
        restore_service.resolve_staged_file(str(link), tmp_path)


def test_endpoints_route_through_confinement():
    admin_api = Path(restore_service.__file__).with_name("admin_api.py").read_text()
    assert admin_api.count("resolve_staged_file") >= 2  # inspect + apply
    routers = Path(restore_service.__file__).with_name("routers.py").read_text()
    start = routers.index("async def migrate_legacy")
    assert "resolve_staged_file" in routers[start:start + 1200]
