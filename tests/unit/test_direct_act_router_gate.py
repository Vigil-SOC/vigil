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


def test_a_non_gated_tool_has_no_direct_gate(monkeypatch):
    monkeypatch.setattr(tr, "gated_tools", lambda names: frozenset())
    assert tr._gated_direct_refusal("get_finding", "wfr-1") is None


def test_an_unclassified_tool_is_held_when_the_class_store_fails(monkeypatch):
    monkeypatch.setattr(tr, "gated_tools", lambda names: frozenset({"mde_isolate"}))
    monkeypatch.setattr(tr, "direct_act_refusal", lambda tool, run_id: "held")
    assert tr._gated_direct_refusal("mde_isolate", "wfr-1") == "held"
