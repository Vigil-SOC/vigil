"""Unattended direct outside-tool calls pass the proposal path's gates.

A tool granted straight to an unattended run has no approval row, so it used to
execute without four-eyes or the workflow's step bar, even though a proposed
act of the same class waits on both. An approved row's carry-out arrives at the
same door and must NOT be re-gated: it was already gated at release time.
"""

from types import SimpleNamespace
from unittest.mock import patch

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
    ):
        assert c.direct_act_refusal(ACT, RUN) == "four-eyes is on"


def test_bar_holds_a_direct_act_with_no_known_score():
    stored = _stored(workflows={"wf": {"tier": "act", "bar": 0.8}})
    with (
        patch.object(c, "read_ceiling", return_value=stored),
        patch.object(c, "tool_classes", return_value={ACT: c.REVERSIBLE}),
        patch.object(c, "_workflow_held", return_value=("wf", True)),
        patch("core.workflows.workflow_run_service.WorkflowRunService.get_run", return_value=None),
    ):
        why = c.direct_act_refusal(ACT, RUN)
    assert why is not None and "under the bar" in why


def test_a_bar_workflow_needs_the_score_from_the_run():
    stored = _stored(workflows={"wf": {"tier": "act", "bar": 0.8}})
    with (
        patch.object(c, "read_ceiling", return_value=stored),
        patch.object(c, "tool_classes", return_value={ACT: c.REVERSIBLE}),
        patch.object(c, "_workflow_held", return_value=("wf", True)),
        patch(
            "core.workflows.workflow_run_service.WorkflowRunService.get_run",
            return_value={"step_score": {"value": 0.9}},
        ),
    ):
        assert c.direct_act_refusal(ACT, RUN) is None


def test_an_allowed_direct_act_passes():
    with (
        patch.object(c, "read_ceiling", return_value=_stored()),
        patch.object(c, "tool_classes", return_value={ACT: c.REVERSIBLE}),
        patch.object(c, "_workflow_held", return_value=(None, True)),
    ):
        assert c.direct_act_refusal(ACT, RUN) is None


def test_an_unreadable_ceiling_holds_the_act():
    with patch.object(c, "read_ceiling", side_effect=RuntimeError("db down")):
        assert "could not be read" in c.direct_act_refusal(ACT, RUN)


def test_a_disallowed_act_is_refused_here_not_deferred():
    with (
        patch.object(c, "read_ceiling", return_value=_stored(act_reversible=False)),
        patch.object(c, "tool_classes", return_value={ACT: c.REVERSIBLE}),
        patch.object(c, "_workflow_held", return_value=(None, True)),
    ):
        why = c.direct_act_refusal(ACT, RUN)
    assert why is not None and "does not let a run" in why
