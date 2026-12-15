"""Bug hunt §3 H1: SoftEther's single-account path (user_create,
user_password_set, user_delete, user_expires_set, session_disconnect)
interpolated username/note/password into vpncmd commands WITHOUT the
validation the batch reconcile path applies — a quote or space breaks
out into extra vpncmd arguments/parameters.
"""
import pytest

from app.cores.drivers.softether.backend import LocalSoftEtherBackend
from app.cores.exceptions import CoreError


@pytest.fixture()
def backend(monkeypatch):
    b = LocalSoftEtherBackend({"hub": "DEFAULT"})
    b.commands = []
    monkeypatch.setattr(b, "_cmd", lambda cmd, **kw: b.commands.append(cmd) or "")
    return b


def test_user_create_rejects_injecting_username(backend):
    with pytest.raises(CoreError):
        backend.user_create('evil" /GROUP:admin', note="x")


def test_user_create_rejects_injecting_note(backend):
    with pytest.raises(CoreError):
        backend.user_create("alice", note='x" /NOTE:pwned')


def test_user_create_accepts_normal_input(backend):
    backend.user_create("alice", note="alice")
    assert backend.commands == ['UserCreate alice /GROUP: /REALNAME:"alice" /NOTE:panel']


def test_password_set_rejects_quote_and_newline(backend):
    with pytest.raises(CoreError):
        backend.user_password_set("alice", 'pa"ss')
    with pytest.raises(CoreError):
        backend.user_password_set("alice", "pa\nss")


def test_password_set_quotes_a_space_password(backend):
    backend.user_password_set("alice", "my pass")
    assert backend.commands == ['UserPasswordSet alice /PASSWORD:"my pass"']


def test_user_delete_validates_username(backend):
    with pytest.raises(CoreError):
        backend.user_delete("a b")
    backend.user_delete("alice")
    assert backend.commands == ["UserDelete alice"]


def test_user_expires_set_rejects_injecting_expires(backend):
    with pytest.raises(CoreError):
        backend.user_expires_set("alice", '2027-01-01" /EXPIRES:none')
    backend.user_expires_set("alice", None)
    assert backend.commands == ["UserExpiresSet alice /EXPIRES:none"]


def test_session_disconnect_validates_name(backend):
    with pytest.raises(CoreError):
        backend.session_disconnect("SID x")
    backend.session_disconnect("SID-ALICE-1")
    assert backend.commands == ["SessionDisconnect SID-ALICE-1"]


def test_user_get_validates_username(backend):
    with pytest.raises(CoreError):
        backend.user_get("a b")
