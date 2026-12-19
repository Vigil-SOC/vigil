"""Only an explicit, authorized release check may contact GitHub."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.auth import permissions
from services.api import main
from services.api.routers import config

CHECK = "/api/config/release-check"
STABLE = {"tag_name": "v1.1.10", "draft": False, "prerelease": False}


@pytest.fixture
def github(monkeypatch):
    send = AsyncMock(return_value=httpx.Response(200, json=STABLE))
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)
    return send


@pytest.fixture
def app(monkeypatch):
    app = FastAPI()
    app.include_router(config.router, prefix="/api/config")
    app.get("/api/health")(main.health_check)
    app.state.health_storage = None
    storage = {"backend": "test", "database_available": True}
    state = {"exists": True, "writable": True}
    monkeypatch.setattr(main, "_check_storage", lambda _: (storage, state))
    return app


@pytest.fixture
def operator(app, monkeypatch):
    user = SimpleNamespace(user_id="operator")
    app.dependency_overrides[permissions.get_current_user] = lambda: user
    monkeypatch.setattr(
        permissions,
        "missing_permission",
        lambda user, name, session: None if name == "platform.write" else name,
    )
    return TestClient(app)


def test_health_and_unauthorized_checks_stay_local(app, github, monkeypatch):
    client = TestClient(app)
    for _ in range(2):
        assert client.get("/api/health").json()["version"] == main.__version__
    assert client.post(CHECK).status_code == 401
    user = SimpleNamespace(user_id="reader")
    app.dependency_overrides[permissions.get_current_user] = lambda: user
    monkeypatch.setattr(
        permissions, "missing_permission", lambda user, name, session: name
    )
    assert client.post(CHECK).status_code == 403
    github.assert_not_awaited()


@pytest.mark.parametrize(
    "installed,available",
    [
        ("1.1.9", True),
        ("v1.1.10", False),
        ("1.2.0", False),
        ("2.0.0", False),
        ("1.1.0-dev", None),
        ("0.0.0+unknown", None),
        ("unknown", None),
    ],
)
def test_explicit_check(operator, github, monkeypatch, installed, available):
    monkeypatch.setattr(config, "__version__", installed)
    response = operator.post(CHECK, json={"url": "https://example.org/"})
    assert response.status_code == 200
    assert response.json() == {
        "latest_version": "v1.1.10",
        "upgrade_available": available,
    }
    github.assert_awaited_once()
    request = github.await_args.args[0]
    assert request.method == "GET"
    assert str(request.url) == "https://api.github.com/repos/Vigil-SOC/vigil/releases/latest"
    assert not request.content
    assert "authorization" not in request.headers and "cookie" not in request.headers
    assert 0 < request.extensions["timeout"]["read"] <= 8


@pytest.mark.parametrize(
    "invalid",
    [
        {},
        [],
        {"tag_name": "v1.2.3"},
        {**STABLE, "draft": True},
        {**STABLE, "prerelease": True},
        *(
            {**STABLE, "tag_name": tag}
            for tag in (None, 5, "1.2.3", "v2.0", "v2.0.0-rc1", "v2.0.0\n", "v1.2.3;id")
        ),
    ],
)
def test_invalid_release(operator, github, invalid):
    github.return_value = httpx.Response(200, json=invalid)
    response = operator.post(CHECK)
    assert response.status_code == 503
    assert response.json() == {"detail": "Release check unavailable"}


@pytest.mark.parametrize("status", [None, 200, 302, 403, 429, 500])
def test_unavailable(operator, github, status):
    if status is None:
        github.side_effect = httpx.ReadTimeout("private upstream details")
    else:
        github.return_value = httpx.Response(
            status,
            text="private upstream details",
            headers={"Location": "https://example.org/"},
        )
    response = operator.post(CHECK)
    assert response.status_code == 503
    assert "private upstream details" not in response.text
    github.assert_awaited_once()
