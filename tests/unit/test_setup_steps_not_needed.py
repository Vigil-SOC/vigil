"""Setup steps an admin marks Not needed stay silenced for the install: every
browser, every admin and every sign-in, unlike the per-browser Not now."""

from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from services.api.routers import config


def _steps(**kwargs):
    base = dict(
        loaded={},
        secrets_set={},
        sources=[],
        model_ids=set(),
        descriptor_count=3,
        alerts_exist=5,
        demo_enabled=False,
    )
    base.update(kwargs)
    return {s["id"]: s for s in config.build_setup_steps(**base)["steps"]}


def test_steps_are_needed_by_default():
    assert not any(s["not_needed"] for s in _steps().values())


def test_marked_steps_are_served_not_needed_and_stay_served():
    steps = _steps(not_needed=["notify", "history"])
    assert steps["notify"]["not_needed"] and steps["history"]["not_needed"]
    assert not steps["connect_tools"]["not_needed"]
    # still served, so an admin can bring them back
    assert {"notify", "history"} <= steps.keys()


def test_every_served_step_id_can_be_marked():
    served = set(_steps(skills_root_set=True, survey_shape="compose"))
    assert served <= config.SETUP_STEP_IDS


def test_read_drops_unknown_and_non_string_ids():
    svc = MagicMock()
    svc.get_system_config.return_value = {"steps": ["notify", "bogus", 3]}
    with patch.object(config, "get_config_service", return_value=svc):
        assert config._read_not_needed() == ["notify"]


@pytest.mark.parametrize("raw", [None, {}, {"steps": "notify"}, ["notify"]])
def test_read_tolerates_a_missing_or_hand_edited_row(raw):
    svc = MagicMock()
    svc.get_system_config.return_value = raw
    with patch.object(config, "get_config_service", return_value=svc):
        assert config._read_not_needed() == []


def _put(steps, saved=True):
    svc = MagicMock()
    svc.set_system_config.return_value = saved
    with patch.object(config, "_for_user", return_value=svc):
        out = config.put_setup_not_needed(
            config.SetupNotNeeded(steps=steps), current_user=MagicMock()
        )
    return out, svc


def test_put_stores_a_sorted_unique_list_as_setup_config():
    out, svc = _put(["notify", "history", "notify"])
    assert out.steps == ["history", "notify"]
    key, value = svc.set_system_config.call_args.args[:2]
    assert key == config.SETUP_NOT_NEEDED_KEY
    assert value == {"steps": ["history", "notify"]}
    assert svc.set_system_config.call_args.kwargs["config_type"] == "setup"


def test_put_empty_list_brings_every_step_back():
    out, svc = _put([])
    assert out.steps == []
    assert svc.set_system_config.call_args.args[1] == {"steps": []}


def test_put_refuses_an_unknown_step():
    with pytest.raises(HTTPException) as err:
        _put(["notify", "nope"])
    assert err.value.status_code == 422


def test_put_reports_a_failed_save():
    with pytest.raises(HTTPException) as err:
        _put(["notify"], saved=False)
    assert err.value.status_code == 500
