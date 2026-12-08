"""Unattended direct outside-tool calls pass the proposal path's gates (#0000).

A tool granted straight to an unattended run has no approval row, so it used to
execute without four-eyes, the workflow's step bar, or the hourly release cap,
even though a proposed act of the same class waits on all three. These tests
hold that gate; they patch only the reads, not the decision.
"""

from unittest.mock import patch

import pytest

from core.response import ceiling as c

ACT = "mde_isolate"
RUN = "wfr-20261208-test"


def _stored(**overrides):
    base = dict(
        act_reversible=True,
        act_irreversible=True,
        four_eyes=False,
        workflows={},
        released_per_hour=10,
    )
    base.update(overrides)
    return c.Ceiling(**base)


def test_four_eyes_holds_a_direct_act():
    with (
        patch.object(c, "read_ceiling", return_value=_stored(four_eyes=True)),
        patch.object(c, "tool_classes", return_value={ACT: c.REVERSIBLE}),
        patch.object(c, "_workflow_held", return_value=(None, True)),
        patch("core.response.containment.released_last_hour", return_value=0),
    ):
        assert c.direct_act_refusal(ACT, {}, RUN) == "four-eyes is on"


def test_bar_holds_a_direct_act_with_no_known_score():
    stored = _stored(workflows={"wf": {"tier": "act", "bar": 0.8}})
    with (
        patch.object(c, "read_ceiling", return_value=stored),
        patch.object(c, "tool_classes", return_value={ACT: c.REVERSIBLE}),
        patch.object(c, "_workflow_held", return_value=("wf", True)),
        patch("core.workflows.workflow_run_service.WorkflowRunService.get_run", return_value=None),
        patch("core.response.containment.released_last_hour", return_value=0),
    ):
        why = c.direct_act_refusal(ACT, {}, RUN)
    assert why is not None and "under the bar" in why


def test_hourly_cap_holds_a_direct_act():
    with (
        patch.object(c, "read_ceiling", return_value=_stored(released_per_hour=3)),
        patch.object(c, "tool_classes", return_value={ACT: c.REVERSIBLE}),
        patch.object(c, "_workflow_held", return_value=(None, True)),
        patch("core.response.containment.released_last_hour", return_value=3),
    ):
        assert "hourly cap" in c.direct_act_refusal(ACT, {}, RUN)


def test_an_allowed_direct_act_passes():
    with (
        patch.object(c, "read_ceiling", return_value=_stored()),
        patch.object(c, "tool_classes", return_value={ACT: c.REVERSIBLE}),
        patch.object(c, "_workflow_held", return_value=(None, True)),
        patch("core.response.containment.released_last_hour", return_value=0),
    ):
        assert c.direct_act_refusal(ACT, {}, RUN) is None


def test_an_unreadable_ceiling_holds_the_act():
    with patch.object(c, "read_ceiling", side_effect=RuntimeError("db down")):
        assert "could not be read" in c.direct_act_refusal(ACT, {}, RUN)


def test_a_disallowed_act_is_left_to_unattended_refusal():
    with patch.object(c, "read_ceiling", return_value=_stored(act_reversible=False)):
        assert c.direct_act_refusal(ACT, {}, RUN) is None
