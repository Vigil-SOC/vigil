"""A password change or reset takes away tokens minted under the old password (#0000).

Ending sign-ins does not revoke a bearer API/MCP credential: authenticate() reads
only its own hash and revocation state. These tests hold the shared helper used
by both self-service paths.
"""

from types import SimpleNamespace

from services.api.routers import auth


def test_every_live_token_is_revoked_and_trailed(monkeypatch):
    session = object()
    user = SimpleNamespace(user_id="u-1", principal_id="p-1")
    credentials = [
        SimpleNamespace(credential_id="c-1"),
        SimpleNamespace(credential_id="c-2"),
    ]
    revoked, recorded = [], []

    monkeypatch.setattr(
        auth, "list_credentials_for_user", lambda uid, session=None: credentials
    )
    monkeypatch.setattr(
        auth,
        "revoke_credential",
        lambda cid, session=None: revoked.append(cid) or True,
    )
    monkeypatch.setattr(
        auth.trail_events, "record", lambda session, action, **kw: recorded.append((action, kw))
    )

    assert auth._revoke_tokens_on_password_change(session, user) == 2
    assert revoked == ["c-1", "c-2"]
    assert [action for action, _ in recorded] == ["credential.revoked"] * 2
    assert all(kw["password_changed"] is True for _, kw in recorded)
    assert all(kw["principal"] == "p-1" for _, kw in recorded)


def test_a_credential_already_revoked_is_counted_only_when_withdrawn(monkeypatch):
    user = SimpleNamespace(user_id="u-1", principal_id="p-1")
    monkeypatch.setattr(
        auth,
        "list_credentials_for_user",
        lambda uid, session=None: [SimpleNamespace(credential_id="c-1")],
    )
    monkeypatch.setattr(auth, "revoke_credential", lambda cid, session=None: False)
    monkeypatch.setattr(auth.trail_events, "record", lambda *a, **kw: None)
    assert auth._revoke_tokens_on_password_change(object(), user) == 0
