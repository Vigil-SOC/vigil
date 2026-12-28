"""VirusTotal IP lookups run only for successful logins (auth_outcome)."""

import pytest

from services.daemon.auth_outcome import (
    FAILURE,
    SUCCESS,
    auth_outcome,
    ip_lookup_allowed,
)


def wazuh(title, rule_id="", groups=(), in_context=False):
    meta = {"rule_id": rule_id, "rule_groups": list(groups)}
    f = {"title": title, "data_source": "elastic", "entity_context": {}}
    if in_context:
        f["entity_context"].update(meta)
    else:
        f["metadata"] = meta
    return f


@pytest.mark.parametrize(
    "finding,expected",
    [
        (
            wazuh(
                "sshd: authentication success.",
                "5715",
                ["sshd", "authentication_success"],
            ),
            SUCCESS,
        ),
        (wazuh("PAM: Login session opened.", "5501"), SUCCESS),
        (
            wazuh(
                "Multiple authentication failures followed by a success.",
                "40112",
                ["authentication_success", "authentication_failures"],
            ),
            SUCCESS,
        ),
        (
            wazuh(
                "sshd: brute force trying to get access to the system. Non existent user.",
                "5712",
                ["sshd", "authentication_failures"],
            ),
            FAILURE,
        ),
        (wazuh("sshd: Attempt to login using a non-existent user", "5710"), FAILURE),
        (
            wazuh(
                "sshd: authentication failed.",
                "",
                ["authentication_failed"],
                in_context=True,
            ),
            FAILURE,
        ),
        (
            wazuh(
                "Multiple pfSense firewall blocks events from same source.",
                "87702",
                ["pfsense", "multiple_blocks"],
                in_context=True,
            ),
            None,
        ),
        (
            {
                "title": "LogLM sequence 203.0.113.7 \u2192 198.51.100.10",
                "description": "24 flows between 203.0.113.7 and 198.51.100.10",
                "data_source": "http-feed",
                "entity_context": {"src_ip": "203.0.113.7", "dst_ip": "198.51.100.10"},
            },
            None,
        ),
        (
            {
                "title": "User sign-in",
                "metadata": {
                    "event.category": ["authentication"],
                    "event.outcome": "success",
                },
            },
            SUCCESS,
        ),
        (
            {
                "title": "User sign-in",
                "metadata": {
                    "event.category": ["authentication"],
                    "event.outcome": "failure",
                },
            },
            FAILURE,
        ),
        ({"title": "Accepted publickey for admin from 203.0.113.9"}, SUCCESS),
    ],
)
def test_auth_outcome(finding, expected):
    assert auth_outcome(finding) == expected


def test_only_successful_logins_are_looked_up_by_default():
    ok = wazuh("sshd: authentication success.", "5715")
    failed = wazuh("sshd: brute force", "5712")
    blocked = wazuh(
        "Multiple pfSense firewall blocks events from same source.", "87702"
    )
    assert ip_lookup_allowed(ok, "successful_auth")
    assert not ip_lookup_allowed(failed, "successful_auth")
    assert not ip_lookup_allowed(blocked, "successful_auth")
    # an unknown scope falls back to the cheap choice
    assert not ip_lookup_allowed(failed, "typo")


def test_scope_all_keeps_the_old_behaviour():
    assert ip_lookup_allowed(wazuh("sshd: brute force", "5712"), "all")
    assert ip_lookup_allowed({"title": "LogLM sequence"}, "ALL")
