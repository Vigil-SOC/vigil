"""The console tour flag lives on the account, next to the other preferences."""

from types import SimpleNamespace

import pytest
from findings_synthetic import needs_pg

from services.api.routers import auth


class _Session:
    def __init__(self, row):
        self._row = row

    def get(self, model, key, **kwargs):
        return self._row


@pytest.mark.parametrize(
    "row, seen",
    [
        (None, False),
        (SimpleNamespace(preferences={}), False),
        (SimpleNamespace(preferences=None), False),
        (SimpleNamespace(preferences={"console_tour_seen": "yes"}), False),
        (
            SimpleNamespace(preferences={"theme": "dark", "console_tour_seen": True}),
            True,
        ),
    ],
)
def test_reads_the_flag(row, seen):
    assert auth.console_tour_seen(_Session(row), "user-1") is seen


def test_route_is_a_204_post():
    [route] = [
        r
        for r in auth.router.routes
        if getattr(r, "path", "") == "/me/console-tour-seen"
    ]
    assert route.methods == {"POST"}
    assert route.status_code == 204


def test_me_payload_carries_the_flag():
    import inspect

    assert "CONSOLE_TOUR_SEEN" in inspect.getsource(auth._user_payload)


@needs_pg
def test_marking_is_idempotent_and_keeps_other_keys(pg):
    from core.storage.models import UserPreference

    with pg() as session:
        session.add(UserPreference(user_id="user-1", preferences={"theme": "dark"}))
        session.commit()

    for _ in range(2):
        with pg() as session:
            auth.mark_console_tour_seen_for(session, "user-1")
            session.commit()

    with pg() as session:
        row = session.get(UserPreference, "user-1")
        assert row.preferences == {"theme": "dark", "console_tour_seen": True}
        assert auth.console_tour_seen(session, "user-1") is True


@needs_pg
def test_marking_creates_the_row(pg):
    from core.storage.models import UserPreference

    with pg() as session:
        assert auth.console_tour_seen(session, "user-2") is False
        auth.mark_console_tour_seen_for(session, "user-2")
        session.commit()
    with pg() as session:
        assert session.get(UserPreference, "user-2").preferences == {
            "console_tour_seen": True
        }
