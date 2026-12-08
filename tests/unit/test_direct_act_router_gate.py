"""The unattended gate must not re-gate an approved row's carry-out.

Four independent review lanes found the first version of the gate broke every
ceiling release in a bar workflow and the last release of each hour: the
carry-out arrives at the invoke door with unattended claims and an action_id.
"""

from types import SimpleNamespace

from core.agents import tools_router as tr


def _body(action_id=None):
    return SimpleNamespace(action_id=action_id)


def _claims(username=None, run_id="wfr-1"):
    return SimpleNamespace(username=username, run_id=run_id)


def test_an_unattended_direct_call_is_gated():
    assert tr._unattended_direct_gate(_body(), _claims()) is True


def test_an_approved_rows_carry_out_is_not_gated_again():
    assert tr._unattended_direct_gate(_body(action_id="a-1"), _claims()) is False


def test_a_person_call_takes_the_approval_path_not_the_ceiling_gate():
    assert tr._unattended_direct_gate(_body(), _claims(username="analyst")) is False


def test_no_claims_is_never_a_gated_direct_call():
    assert tr._unattended_direct_gate(_body(), None) is False
