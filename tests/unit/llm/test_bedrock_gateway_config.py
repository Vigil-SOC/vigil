"""Bedrock keys can use the gateway's IAM identity without a stored secret."""

from unittest.mock import Mock

import httpx
import pytest
from fastapi import HTTPException

from core.llm.bifrost.mirror import _bedrock_alias_ids
from services.api.routers import bifrost_config as config


@pytest.mark.parametrize("key_id", [None, "key-1"])
def test_workload_key_does_not_load_stored_credentials(monkeypatch, key_id):
    lookup = Mock(return_value="old-bearer")
    monkeypatch.setattr(config, "get_secret", lookup)
    body = {"bedrock_key_config": {"region": "us-west-2"}, "models": ["*"]}

    config._resolve_key_value(body, key_id, "bedrock")

    assert "value" not in body
    assert not body["bedrock_key_config"].get("access_key")
    assert not body["bedrock_key_config"].get("secret_key")
    lookup.assert_not_called()


@pytest.mark.parametrize(
    "fields",
    [
        {"access_key": "typed-id"},
        {"access_key": "typed-id", "secret_key": "ab***cd"},
        {"access_key": {"value": "***"}, "secret_key": "typed-secret"},
        {"session_token": "typed-token"},
        {"region": "***"},
    ],
)
def test_rejects_partial_or_masked_bedrock_credentials(fields):
    body = {"bedrock_key_config": {"region": "us-east-1", **fields}}
    with pytest.raises(HTTPException) as caught:
        config._resolve_key_value(body, "key-1", "bedrock")
    assert caught.value.status_code == 400


def test_static_access_keys_are_forwarded_and_redacted():
    body = {
        "bedrock_key_config": {
            "region": "us-east-1",
            "access_key": "typed-id",
            "secret_key": "typed-secret",
            "session_token": "typed-token",
        }
    }
    config._resolve_key_value(body, None, "bedrock")
    assert body["bedrock_key_config"]["secret_key"] == "typed-secret"
    assert config._types_secret(body)
    assert config._without_secrets(body) == {
        "bedrock_key_config": {"region": "us-east-1"}
    }


def test_workload_edit_removes_old_secret_copy(monkeypatch):
    store = Mock()
    delete = Mock()
    monkeypatch.setattr(config, "set_secret", store)
    monkeypatch.setattr(config, "delete_secret", delete)
    config._persist_key_secret(
        "PUT",
        "key-1",
        {"bedrock_key_config": {"region": "us-east-1"}},
        httpx.Response(200),
        "bedrock",
    )
    store.assert_not_called()
    delete.assert_called_once_with("llm_key_key-1")


def test_only_workload_bedrock_key_has_no_stored_credential():
    block = {"region": {"value": "us-east-1"}, "access_key": {"value": ""}}
    assert not config._carries_secret({"bedrock_key_config": block})
    assert config._carries_secret(
        {"value": {"value": "***"}, "bedrock_key_config": block}
    )
    assert config._carries_secret(
        {"bedrock_key_config": {**block, "access_key": {"ref": "env.AWS_ID"}}}
    )


def test_assignment_aliases_respect_key_state_and_literal_model_fences():
    key = {
        "status": "success",
        "models": ["claude", "blocked"],
        "aliases": {
            "claude": {"model_id": "us.anthropic.claude-sonnet"},
            "blocked": "us.anthropic.claude-sonnet",
            "not-allowed": "us.anthropic.claude-sonnet",
        },
        "blacklisted_models": ["blocked"],
    }
    assert _bedrock_alias_ids([key, key]) == ["claude"]
    assert _bedrock_alias_ids([{**key, "enabled": False}]) == []
    assert _bedrock_alias_ids([{**key, "status": "list_models_failed"}]) == []
