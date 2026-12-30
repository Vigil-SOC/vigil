"""One newest-first read of a case's record.

Each run's ledger comes from the agent. ``case_audit_logs`` is read here, by
``entity_type`` and ``entity_id``: the table has no ``case_id`` column. Since
#3281 a case action lands on the audit trail instead; its entries come from
``core.audit.trail.read`` with the case as the object filter. The
case's own history is ``cases.activities``, appended to by runs, analysts and
merges; it is read off the case, not written here. This view does not query
``agent_events``.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional, Sequence

from core.audit.words import CHALLENGE_FOLLOWUP_EVENTS
from core.auth import principals
from core.auth.hidden_author import AUTHOR_HIDDEN_WORD
from core.call_view_frozen import rows_in
from core.cases.closure import (
    AGENT_KINDS,
    CHANNEL_AGENT,
    CHANNEL_JIRA,
    KIND_JIRA,
    KIND_PERSON,
    KIND_RUN,
    KIND_UNRECORDED,
    closer_kind,
)
from core.cases.run_reports import withhold_reports
from core.shared_facts import GAP_PROVENANCES, HYPOTHESIS_STATUSES
from core.storage.models import CaseAuditLog
from core.workflows.handoff_cases import filed_case


def _at(value: Optional[datetime]) -> str:
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _parse(value: Any) -> Optional[datetime]:
    """A timestamp as an aware datetime; None when it is not one.

    Writers disagree: runs send ``...123Z``, activities naive UTC plus ``Z``,
    ``_at`` ``+00:00``. As strings they do not sort together.
    """
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


_NEVER = datetime.min.replace(tzinfo=timezone.utc)


def _short(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        text = value
    else:
        text = str(value)
    text = " ".join(text.split())
    return text if len(text) <= 280 else text[:277] + "..."


# Line-leading heading and list markers, bold and code ticks. Anchored to a line
# start so a number or dash inside a sentence ("port 443. Then") stays.
_MARKUP = re.compile(r"(?m)^[ \t]*(?:#{1,6}|[-*+]|\d+[.)])[ \t]+|\*\*|__|`")


def _flat(value: Any) -> str:
    return " ".join(_MARKUP.sub("", str(value or "")).split())


def _plain(value: Any) -> str:
    """A description written as markdown (a run's report) as one plain line."""
    return _short(_flat(value))


# A line that is only a heading or only bold, such as "### What happened" or "**Summary**".
_LABEL = re.compile(r"\s*(#{1,6}\s.*|\*\*[^*]+\*\*:?)\s*$")
_ITEM = re.compile(r"\s*([-*+]|\d+[.)])\s")
# A sentence ends at . ! or ? before a space, unless the word is an abbreviation:
# single letters with dots (U.S., e.g.) or a common short form. A domain or IP ends one.
_SENTENCE_END = re.compile(r"(\S+)[.!?](?=\s|$)")
_INITIALS = re.compile(r"(?:\w\.){0,2}\w")
_ABBREVIATIONS = frozenset({"mr", "mrs", "ms", "dr", "vs", "etc", "inc", "approx"})


def headline(value: Any, limit: int = 200) -> str:
    """A markdown report's first sentence as one plain line, cut at a word past ``limit``."""
    lines = str(value or "").strip().splitlines()
    start = next(
        (i for i, line in enumerate(lines) if line.strip() and not _LABEL.match(line)),
        None,
    )
    if start is None:  # nothing but labels: the first one is all there is
        return _flat(next((line for line in lines if line.strip()), ""))[:limit]
    # The first block only: up to a blank line, a label, or the next list item.
    block = [lines[start]]
    for line in lines[start + 1 :]:
        if not line.strip() or _LABEL.match(line) or _ITEM.match(line):
            break
        block.append(line)
    text = _flat("\n".join(block))
    for match in _SENTENCE_END.finditer(text):
        word = match.group(1).lower()
        if _INITIALS.fullmatch(word) or word in _ABBREVIATIONS:
            continue
        text = text[: match.end()]
        break
    if len(text) <= limit:
        return text
    cut = text[: limit - 1].rsplit(" ", 1)[0] or text[: limit - 1]
    return cut.rstrip(" ,;:—-") + "…"


def _join(*parts: Any) -> str:
    kept = [
        str(part).strip() for part in parts if part is not None and str(part).strip()
    ]
    return " — ".join(kept)


# Kernel kinds (#2266) a person need not read: a model call's input and its bytes,
# its price, and the counters a turn moves. The ledger keeps them; the record does not
# print them.
_QUIET_KINDS = frozenset({"frame", "content", "spend", "finalize"})

# The hunt's own calls whose effect is a row of its own (the evidence, the
# explanation, the link, the lead, the question put to you), so the call itself says
# nothing new. Shown anyway when it was refused.
_SHOWN_ELSEWHERE = frozenset(
    {
        "record_evidence",
        "propose_hypothesis",
        "link_evidence",
        "join_evidence",
        "open_question",
        "close_question",
        "ask_operator",
        "abandon_hypothesis",
        "handoff_ir",
        "hunt_status",
        "load_skill",
    }
)

# What a call to each tool asked, in the record's words. Any other tool reads as its
# own name, with the values it was asked about.
_ASKED = {
    "search_findings": "Searched alerts",
    "get_finding": "Read alert",
    "telemetry_search": "Searched telemetry",
    "splunk_search": "Searched Splunk",
    "lookup_indicators": "Looked up in threat intel",
    "list_rss_entries": "Read RSS feed entries",
    "read_vulnerability_record": "Read the vulnerability record",
    "read_ticket": "Read the Jira ticket",
    "list_weaknesses": "Read the proven weaknesses",
    "recall_entity": "Recalled from memory",
    "validate_hypothesis": "Put up for a verdict",
    "conclude_hunt": "Asked to conclude the hunt",
    "expand": "Opened evidence in full",
    "record": "Asked to record a causal step",
    "finish": "Asked to finish the trace",
}

_SUBJECT_KEYS = (
    "spl_query",
    "query",
    "values",
    "entity_keys",
    "cve",
    "finding_id",
    "indicator",
    "value",
    "entity",
    "hostname",
    "ip_address",
    "sql",
    "q",
    "name",
    "reason",
)

_STATUS_WORD = {
    "proven": "proven",
    "disproven": "ruled out",
    "inconclusive": "left inconclusive",
    "parked": "set aside",
    "handed_off": "handed to incident response",
    "active": "back in play",
}

# A status added to facts.json needs its word here: caught at import, not in a case page.
if set(_STATUS_WORD) != set(HYPOTHESIS_STATUSES):
    raise RuntimeError(
        "every hypothesis status in facts.json needs a word in _STATUS_WORD"
    )

_STANCE_WORD = {"supports": "Supports", "weakens": "Goes against"}


# Ids the hunt mints (newId in services/agent/plugins/hunt/ids.ts) and may quote in
# its own prose: a hand-off key, an explanation, a question, a piece of evidence.
_HUNT_ID = re.compile(r"\b(?:case-[0-9a-f]{8}|[hq]-[0-9a-f]{8}|ev-[0-9a-f]{12})\b")
# The citations abandon() appends: "[ev-…, ev-…]".
_CITED = re.compile(r"\s*\[\s*((?:ev-[0-9a-f]{12}\s*,?\s*)*)\]")
# The IR plan conclude_hunt appends; the closing bracket may be lost to a cut.
_PROPOSED = re.compile(r"\s*\[proposed_workflow:\s*(.*?)\]?\s*$", re.S)


class RecordContext:
    """What a kernel row names by id, read once off the run's own events.

    A link names an evidence id and an explanation id, a patch an id, a resolution a
    checkpoint id: the words for each are earlier on the same ledger. A hand-off key
    maps to the case the bridge filed it on (``filed_case``): ``case_id`` is the case
    the run is listed on, which is the hunt's origin.
    """

    def __init__(
        self,
        events: Sequence[Mapping[str, Any]] = (),
        run_id: str = "",
        case_id: Optional[str] = None,
    ) -> None:
        self.hypotheses: dict[str, str] = {}
        self.evidence: dict[str, str] = {}
        self.checkpoints: dict[str, str] = {}
        self.questions: dict[str, str] = {}
        self.cases: dict[str, str] = {}
        self.case_id = case_id
        for event in events:
            body = event.get("payload")
            if not isinstance(body, Mapping):
                continue
            kind = event.get("kind")
            if kind == "handoff" and body.get("case_id"):
                key = str(body["case_id"])
                self.cases[key] = filed_case(run_id, key, case_id)
            elif kind == "hypothesis" and body.get("hypothesis_id"):
                self.hypotheses[str(body["hypothesis_id"])] = str(
                    body.get("statement") or ""
                )
            elif kind == "evidence" and body.get("evidence_id"):
                self.evidence[str(body["evidence_id"])] = str(body.get("summary") or "")
            elif kind == "checkpoint" and body.get("checkpoint_id"):
                self.checkpoints[str(body["checkpoint_id"])] = str(
                    body.get("question") or ""
                )
            elif kind == "question" and body.get("question_id"):
                self.questions[str(body["question_id"])] = str(
                    body.get("question") or ""
                )

    def statement(self, hypothesis_id: Any) -> str:
        return self.hypotheses.get(str(hypothesis_id), "") or str(hypothesis_id or "")

    def absorb(self, other: "RecordContext") -> None:
        for name in ("hypotheses", "evidence", "checkpoints", "questions", "cases"):
            getattr(self, name).update(getattr(other, name))

    def _word(self, found: re.Match) -> str:
        ident = found.group(0)
        if ident.startswith("case-"):
            # Any hand-off of a run listed on this case was filed on this case.
            return self.cases.get(ident) or self.case_id or "a case it opened"
        if ident.startswith("h-"):
            said = self.hypotheses.get(ident)
            return _quoted(said) if said else "an explanation"
        if ident.startswith("q-"):
            said = self.questions.get(ident)
            return _quoted(said) if said else "a question"
        said = self.evidence.get(ident)
        return _quoted(said) if said else "a record"

    def words(self, text: str) -> str:
        """Free text the hunt wrote, with its own ids and fields read as words."""
        plan = _PROPOSED.search(text)
        if plan:
            head = text[: plan.start()].rstrip()
            step = plan.group(1).strip()
            ending = "" if not head or head[-1] in ".!?" else "."
            stop = "" if not step or step[-1] in ".!?”" else "."
            text = f"{head}{ending} Proposed workflow: {step}{stop}".strip()

        def cited(found: re.Match) -> str:
            count = len(_HUNT_ID.findall(found.group(1)))
            if not count:
                return ""
            return f", citing {count} record{'' if count == 1 else 's'}"

        return _HUNT_ID.sub(self._word, _CITED.sub(cited, text))


def _args(text: Any) -> Mapping[str, Any]:
    if isinstance(text, Mapping):
        return text
    if not isinstance(text, str):
        return {}
    try:
        value = json.loads(text)
    except ValueError:
        return {}
    return value if isinstance(value, Mapping) else {}


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (list, tuple)):
        return [one.strip() for one in value if isinstance(one, str) and one.strip()]
    return []


def _listed(values: Sequence[str], shown: int = 3) -> str:
    head = list(values[:shown])
    rest = len(values) - len(head)
    return ", ".join(head) + (f" and {rest} more" if rest > 0 else "")


def _quoted(text: str, limit: int = 120) -> str:
    flat = " ".join(text.split())
    return f"“{flat if len(flat) <= limit else flat[: limit - 3] + '...'}”"


def _verb(tool: str) -> str:
    if tool in _ASKED:
        return _ASKED[tool]
    # An MCP tool is "<server>_<tool>": a Splunk search reads as one by any server name.
    if "splunk" in tool and ("execute" in tool or "search" in tool):
        return "Searched Splunk"
    return tool.replace("_", " ").replace("-", " ").capitalize()


def _failure(value: Any) -> str:
    """A refused or failed call's reason: ``{kind, detail}`` or the text as written."""
    if isinstance(value, Mapping):
        return _short(_join(value.get("kind"), value.get("detail")))
    return _short(value or "")


def _call_text(body: Mapping[str, Any], context: RecordContext) -> Optional[str]:
    tool = str(body.get("tool") or "")
    ok = body.get("ok") is not False
    if ok and tool in _SHOWN_ELSEWHERE:
        return None
    args = _args(body.get("arguments"))
    if tool == "validate_hypothesis":
        subject = [context.statement(args.get("hypothesis_id"))]
    elif tool == "expand":
        subject = [
            context.evidence.get(one, one) for one in _strings(args.get("evidence_ids"))
        ]
    else:
        subject = next(
            (found for key in _SUBJECT_KEYS if (found := _strings(args.get(key)))),
            [],
        )
    verb = _verb(tool)
    text = f"{verb}: {_listed(subject)}" if subject else verb
    if not ok:
        return _join(f"Refused — {text}", _failure(body.get("failure")))
    # The call's own count; only a run recorded before it was journaled is read back out of the text.
    count = body["count"] if "count" in body else rows_in(str(body.get("result") or ""))
    if count is not None and subject:
        return f"{text} → {count:,} {'row' if count == 1 else 'rows'}"
    return text


def _patch_text(body: Mapping[str, Any], context: RecordContext) -> Optional[str]:
    fields = body.get("fields")
    if not isinstance(fields, Mapping):
        return None
    target, ident = body.get("target"), body.get("id")
    if target == "hypothesis":
        status = fields.get("status")
        reason = fields.get("resolution_reason")
        if isinstance(status, str):
            word = _STATUS_WORD.get(status, status.replace("_", " "))
            return _join(
                f"Explanation {word}: {_quoted(context.statement(ident))}", reason
            )
        if reason:
            return _join(f"Explanation {_quoted(context.statement(ident))}", reason)
        return None
    if target == "question":
        status = fields.get("status")
        if status in ("closed", "parked"):
            word = "closed" if status == "closed" else "set aside"
            asked = context.questions.get(str(ident), str(ident or ""))
            return _join(f"Lead {word}: {asked}", fields.get("closed_reason"))
        return None
    if target == "hunt":
        status = fields.get("status")
        if status == "parked":
            return _join("Hunt paused", fields.get("parked_reason"))
        if status == "active" and "parked_reason" in fields:
            return "Hunt went on"
        if isinstance(fields.get("budgets"), Mapping):
            budgets = fields["budgets"]
            return _join(
                "Limits raised",
                f"{budgets.get('max_iterations')} turns, ${budgets.get('max_cost_usd')}",
            )
        if isinstance(fields.get("scope"), Mapping):
            return _join(
                "Scope widened", _listed(_strings(fields["scope"].get("entities")))
            )
    return None


def event_text(
    kind: str, payload: Any, context: Optional[RecordContext] = None
) -> Optional[str]:
    """One run row in words; None for a row the record does not print."""
    known = context or RecordContext()
    text = _event_text(kind, payload, known)
    return known.words(text) if text else text


def _event_text(kind: str, payload: Any, known: RecordContext) -> Optional[str]:
    body = payload if isinstance(payload, Mapping) else {}
    if kind in _QUIET_KINDS:
        return None
    if kind == "decision":
        return _join(body.get("action"), body.get("rationale")) or kind
    if kind == "finding":
        return _join(body.get("agent_id"), _short(body.get("answer"))) or kind
    if kind == "dispatch":
        # A dispatch naming only who ran it repeats the call row beside it.
        if not body.get("query_intent") and not body.get("failure_reason"):
            return None
        return (
            _join(
                body.get("query_intent") or body.get("agent_id"),
                body.get("failure_reason"),
            )
            or kind
        )
    if kind == "terminal":
        return _join("Ended", body.get("outcome"), body.get("reason"))
    if kind == "resolution":
        asked = known.checkpoints.get(str(body.get("checkpoint_id")))
        if asked:
            answer = {"approve": "Approved", "reject": "Rejected"}.get(
                str(body.get("answer")), str(body.get("answer") or "Answered")
            )
            actor = f" by {body['actor']}" if body.get("actor") else ""
            return _join(f"{answer}{actor}: {asked}", body.get("text"))
        return _join(body.get("answer"), body.get("text")) or kind
    if kind == "directive":
        return _join(body.get("kind"), body.get("text")) or kind
    if kind == "recall":
        return "Opening recall"
    if kind == "guarded_reader":
        return "Guarded reader " + ("on" if body.get("on") is True else "off")
    if kind == "facts":
        if isinstance(body.get("unavailable"), str):
            return _join("Entity facts unavailable", body["unavailable"])
        return "Opening entity facts"
    if kind == "run":
        return "Run started"
    if kind == "resumed":
        return _join("Picked back up", body.get("enqueued_by"))
    if kind == "call":
        return _call_text(body, known)
    if kind == "patch":
        return _patch_text(body, known)
    if kind == "evidence":
        summary = body.get("summary") or body.get("evidence_id")
        if body.get("provenance") in GAP_PROVENANCES:
            return _join("Blind spot", summary)
        return str(summary or kind)
    if kind == "hypothesis":
        lead = (
            "Benign explanation to beat"
            if body.get("provenance") == "base_rate"
            else "Explanation put up"
        )
        return _join(lead, body.get("statement")) or kind
    if kind == "link":
        word = _STANCE_WORD.get(str(body.get("relation")))
        if word is None:
            # A "neither" ruling moves no standing; the evidence row already shows.
            return None
        evidence = known.evidence.get(str(body.get("evidence_id"))) or body.get(
            "evidence_id"
        )
        return _join(
            f"{word} {_quoted(known.statement(body.get('hypothesis_id')))}", evidence
        )
    if kind == "join":
        # Two results the run joined on a key both hold (#5563).
        key = str(body.get("key") or "").replace("_", " ")
        return _join(
            f"Joined {body.get('left_ref')} to {body.get('right_ref')} on {key}",
            body.get("value"),
        )
    if kind == "question":
        if body.get("status") in ("closed", "parked"):
            return _join("Lead closed", body.get("question"), body.get("closed_reason"))
        return _join("Lead opened", body.get("question")) or kind
    if kind == "checkpoint":
        return _join("Asked you", body.get("question")) or kind
    if kind == "handoff":
        return _join("Handed to incident response", body.get("title")) or kind
    if kind == "conclusion":
        value = body.get("value") if isinstance(body.get("value"), Mapping) else {}
        return _join("Concluded", _short(value.get("summary") or value.get("text")))
    if kind == "step":
        status = body.get("link_status") if body.get("cause_id") else None
        origin = (
            "origin, " + str(body.get("origin_status")) if body.get("origin") else None
        )
        via = f" via {body.get('link')}" if body.get("link") else ""
        tie = (
            f"caused by {body.get('cause_id')}{via} ({status})"
            if body.get("cause_id")
            else None
        )
        return _join(
            f"Step {body.get('step_id') or ''}".strip(),
            _short(body.get("event")),
            body.get("who"),
            tie,
            origin,
        )
    if kind == "notice":
        return _join("Notice", _short(body.get("text"))) or kind
    if kind == "phase":
        answer = body.get("answer") if isinstance(body.get("answer"), Mapping) else {}
        return _join(
            f"Phase {body.get('name') or body.get('phase_id') or ''} by {body.get('agent') or 'an agent'}",
            _short(answer.get("summary")),
        )
    if kind == "review":
        return (
            _join("Reviewed", body.get("stance"), _short(body.get("reasons"))) or kind
        )
    if kind == "narrative":
        return _join("Account written", _short(body.get("summary"))) or kind
    if kind == "child":
        return _join(body.get("role"), body.get("outcome"), body.get("reason")) or kind
    if kind == "unbound":
        return _join("No tool here answers", body.get("capability")) or kind
    return kind


def audit_text(row: CaseAuditLog) -> str:
    summary = (row.change_summary or "").strip()
    if summary:
        return summary
    change = f"{row.action} {row.field_name or ''}".strip()
    if row.old_value or row.new_value:
        return f"{change}: {row.old_value or '—'} → {row.new_value or '—'}"
    return change or row.action


# The record's kind chip for a trail row, from its actor's principal kind.
_TRAIL_KIND = {
    principals.PERSON: "human",
    principals.SERVICE_ACCOUNT: "human",
    principals.SYSTEM: "system",
}


def trail_who(principal: Optional[Mapping[str, Any]], actor_text: Any = None) -> str:
    """The actor as a reader names them: the label, else the id, marked erased."""
    if not principal:
        return str(actor_text or "").strip()
    if principal.get("label"):
        return str(principal["label"])
    return f"{principal['id']} (erased)" if principal.get("erased") else principal["id"]


def _trail_text(entry: Mapping[str, Any]) -> str:
    """The actor as the subject of the sentence, as the board's rows read."""
    who = trail_who(entry.get("actor"), entry.get("actor_text"))
    said = str(entry.get("sentence") or "")
    action = (entry.get("payload") or {}).get("action")
    # An unknown action reads as its key, which is no sentence to join into.
    if not who or said == action or len(said) < 2 or not said[1].islower():
        return _join(who, said)
    return f"{who} {said[0].lower()}{said[1:]}"


def _journaled(entry: Mapping[str, Any], activities: Sequence[Any]) -> Optional[int]:
    """The activity a journal entry appended, when it is still on the case."""
    payload = entry.get("payload") or {}
    index = payload.get("activity")
    if payload.get("action") != "case.journal" or isinstance(index, bool):
        return None
    if isinstance(index, int) and 0 <= index < len(activities):
        return index if isinstance(activities[index], Mapping) else None
    return None


# A late run's note that contradicts a person's conclusion carries it onto its row.
def _disagrees(activity: Mapping[str, Any]) -> Dict[str, Any]:
    details = activity.get("details")
    found = details.get("disagrees") if isinstance(details, Mapping) else None
    return {"disagrees": dict(found)} if isinstance(found, Mapping) else {}


_CLOSING = ("case.close", "case.reopen", "case.conclusion.chosen")
# Marks and confirmations: determinations too, whose payload may say its author was hidden.
_DETERMINATIONS = (
    "case.ioc.false_positive",
    "case.ioc.false_positive.clear",
    "case.indicator.confirm",
    "case.indicator.withdraw",
)


def _authority(payload: Mapping[str, Any]) -> Optional[str]:
    """What let a model close (#7003); a person's or an API close has no line."""
    if payload.get("action") != "case.close" or payload.get("closed_as") != "model":
        return None
    # A correction from another case names its authority in its sentence (#7170).
    if payload.get("from_case"):
        return None
    said = payload.get("authority")
    return (
        authority_text(said) if isinstance(said, Mapping) else "Authority not recorded"
    )


def authority_text(said: Mapping[str, Any]) -> str:
    """The stored authority of a model close, in a sentence."""
    run = f", run {said['run_id']}" if said.get("run_id") else ""
    if said.get("setting") == "workflow":
        tier = str(said.get("tier") or "").capitalize()
        return f"Allowed by workflow {said.get('workflow_id')} on {tier}{run}"
    return f"Allowed by the fleet's setting to act on reversible steps{run}"


# How a replaced close was made, by its closer kind (#7154).
_MADE = {
    KIND_PERSON: "by a person",
    KIND_RUN: "by a run",
    "chat": "from chat",
    "api_token": "with an API token",
    "mcp": "by an outside MCP client",
    KIND_JIRA: "from Jira",
    "local": "by the local account",
}


def _replaced(was: Mapping[str, Any], name: Optional[str]) -> str:
    """ "Replaced …" naming the replaced close's closer kind.

    An entry from before the run id was stored has none to read, so an
    agent-channel close there keeps the generic "an agent": many were runs.
    """
    category = str(was.get("category") or "close").replace("_", " ")
    channel = was.get("channel")
    legacy = channel == CHANNEL_AGENT and "closed_by_run_id" not in was
    kind = None if legacy else closer_kind(channel, was.get("closed_by_run_id"))
    if name:
        if kind is None:
            return f"Replaced {name}'s {category} (agent)"
        if kind == KIND_UNRECORDED:
            return f"Replaced {name}'s {category}, closer not recorded"
        return f"Replaced {name}'s {category}, made {_MADE[kind]}"
    whose = {
        None: "an agent's",
        KIND_UNRECORDED: "an agent's",
        KIND_PERSON: "a person's",
        KIND_JIRA: "Jira's",
        KIND_RUN: "a run's",
    }
    if kind in whose:
        tail = ", closer not recorded" if kind == KIND_UNRECORDED else ""
        return f"Replaced {whose[kind]} {category}{tail}"
    return f"Replaced the {category} made {_MADE[kind]}"


_REPLACED_WORDS = {
    "root_cause": "root cause",
    "lessons_learned": "lessons learned",
    "recommendations": "recommendations",
    "executive_summary": "executive summary",
    "false_positive_reason": "false-positive reason",
    "false_positive_cause": "false-positive cause",
}


def _replaced_text(entry: Mapping[str, Any]) -> Optional[list[dict]]:
    """The text a close or reopen replaced, from beside the hash: ``{field, text}``
    per field the payload names, text None where erasure blanked it. None when
    the entry names no fields (an older entry makes no claim)."""
    payload = entry.get("payload") or {}
    named = payload.get("replaced_fields")
    if (
        payload.get("action") not in _CLOSING
        or not isinstance(named, list)
        or not named
    ):
        return None
    personal = entry.get("personal")
    kept = personal.get("replaced") if isinstance(personal, Mapping) else None
    kept = kept if isinstance(kept, Mapping) else {}
    return [
        {
            "field": _REPLACED_WORDS.get(str(f), str(f).replace("_", " ")),
            "text": kept.get(f) if isinstance(kept.get(f), str) else None,
        }
        for f in named
    ]


def _replaced_summary(replaced: Optional[list[dict]]) -> Optional[str]:
    if not replaced:
        return None
    names = ", ".join(r["field"] for r in replaced)
    if all(r["text"] is None for r in replaced):
        return f"Replaced text erased ({names})"
    return f"Replaced {names}"


# A determination its author made with identities hidden says so, in fixed words (#7125).
def _author_note(payload: Mapping[str, Any]) -> Optional[str]:
    return (
        f"Author had {AUTHOR_HIDDEN_WORD}"
        if payload.get("author_hidden") is True
        else None
    )


def _closing_detail(entry: Mapping[str, Any], text: str) -> str:
    """A close or reopen with its reason, the authority, and what it replaced.

    An entry from before #7003 has no ``reason_given`` and claims nothing.
    """
    payload = entry.get("payload") or {}
    reason = None
    if "reason_given" in payload:
        beside = _short(entry.get("operator_text"))
        if beside:
            reason = f"Reason: {beside}"
        else:
            reason = "Reason erased" if payload["reason_given"] else "No reason given"
    elif payload.get("action") == "case.reopen":
        reason = _short(entry.get("operator_text")) or None
    replaced = None
    was = payload.get("replaces")
    if payload.get("action") == "case.conclusion.chosen":
        beside = _short(entry.get("operator_text"))
        reason = f"Reason: {beside}" if beside else "Reason erased"
    if payload.get("action") in (
        "case.close",
        "case.conclusion.chosen",
    ) and isinstance(was, Mapping):
        replaced = _replaced(was, entry.get("replaced_label"))
    # #7004: a person's conclusion kept through a close or a reopen.
    stood = payload.get("stood")
    if isinstance(stood, Mapping):
        category = str(stood.get("category") or "conclusion").replace("_", " ")
        replaced = f"Did not stand: a person's {category} stands"
        if stood.get("from_case"):
            # An outside caller's close over a merged-in conclusion (#7168).
            replaced = (
                f"Contradicts a person's {category} on {stood['from_case']}, "
                "merged here"
            )
    if payload.get("conclusion_kept") is True:
        replaced = "A person's conclusion was kept"
    elif payload.get("conclusion_kept") is False:
        replaced = "A person's conclusion no longer holds"
    return _join(
        text,
        reason,
        _authority(payload),
        replaced,
        _replaced_summary(_replaced_text(entry)),
        _author_note(payload),
    )


def _detail(entry: Mapping[str, Any], text: str) -> str:
    """An assignee, a step or a journal line beside the hash, added to the row."""
    action = (entry.get("payload") or {}).get("action")
    if action in _CLOSING:
        return _closing_detail(entry, text)
    if action in _DETERMINATIONS:
        return _join(text, _author_note(entry.get("payload") or {}))
    beside = _short(entry.get("operator_text"))
    if action == "case.challenge" and (entry.get("payload") or {}).get("event") in (
        "answered",
        "ended",
    ):
        return _join(text, f"Reason: {beside}" if beside else None)
    if (
        action == "case.challenge"
        and (entry.get("payload") or {}).get("event") in CHALLENGE_FOLLOWUP_EVENTS
    ):
        return _join(text, beside)  # who was told, or why a send failed
    if action == "case.challenge":
        # The evidence, and the alerts it cites (#7005).
        ids = (entry.get("payload") or {}).get("finding_ids")
        n = len(ids) if isinstance(ids, list) else 0
        cites = f"Cites {n} alert{'' if n == 1 else 's'}" if n else None
        return _join(text, f"Evidence: {beside}" if beside else None, cites)
    if not beside or action not in (
        "case.assign",
        "case.claim",
        "case.move",
        "case.acknowledge",
        "case.handoff.overdue",
        "case.alarm",
        "case.need",
        "case.resolution_step",
        "case.journal",
    ):
        return text
    if action not in ("case.assign", "case.claim"):
        return _join(text, beside)
    # The new holder, then "previously <old>" (case_trail.holder_text); either
    # may be old free text over several lines, so split once.
    raw = "\n" + str(entry["operator_text"])
    now, _, was = raw.partition("\npreviously ")
    said = f"{text} to {_short(now)}" if now.strip() else text
    return _short(f"{said}, previously {was}" if was.strip() else said)


def _legacy_id(entry: Mapping[str, Any]) -> Optional[str]:
    legacy = (entry.get("payload") or {}).get("legacy")
    if isinstance(legacy, Mapping) and legacy.get("table") == "case_audit_logs":
        return str(legacy.get("id"))
    return None


# A case activity that notes an action the trail also has (merge_cases, the
# MCP task and link tools), by the ids both carry. Shown once, as the entry.
_NOTED = {
    "case.merge": ("case_merged", ("source_case_id",)),
    "case.task.update": ("task_update", ("task_id",)),
    "case.link": ("case_linked", ("related_case_id", "relationship_type")),
    "case.link.remove": (
        "case_link_removed",
        ("related_case_id", "relationship_type"),
    ),
}


def _noted_key(kind: Any, fields: Any) -> Optional[tuple]:
    # A task note is only in the activity, so that activity stays.
    if not isinstance(fields, Mapping) or fields.get("notes"):
        return None
    for activity_type, ids in _NOTED.values():
        if activity_type == kind:
            return (kind, *(str(fields.get(i)) for i in ids))
    return None


# What a ``case_merged`` activity names, passed to the console: the ids of what moved.
# ``conclusions`` stay out (#7168 owns showing them).
_MERGED_KEYS = (
    "source_case_id",
    "finding_ids",
    "ioc_ids",
    "evidence_ids",
    "task_ids",
    "comment_ids",
    "notes_moved",
)


def _merged(details: Any) -> dict[str, Any]:
    """The ``merged`` field of a merge row, or nothing."""
    if not isinstance(details, Mapping):
        return {}
    return {"merged": {k: details[k] for k in _MERGED_KEYS if k in details}}


def _origin(activity: Mapping[str, Any]) -> dict[str, Any]:
    """The case a copied entry came from, when the merge labelled it."""
    source = activity.get("from_case_id")
    return {"from_case_id": source} if isinstance(source, str) and source else {}


def unread_row(run_id: str, at: Any, reason: str) -> dict:
    """One row standing in for a run whose ledger could not be read."""
    return {
        "id": f"run:{run_id}:unread",
        "at": _at(_parse(at)),
        "kind": "unread",
        "source": "run",
        "chained": False,
        "text": _join(f"Could not read the record of run {run_id}", reason),
        "run_id": run_id,
    }


def merge_record(
    runs: Sequence[tuple[str, Sequence[Mapping[str, Any]]]],
    audits: Sequence[CaseAuditLog],
    activities: Sequence[Any] = (),
    unread: Sequence[Mapping[str, Any]] = (),
    case_id: Optional[str] = None,
    trail: Sequence[Mapping[str, Any]] = (),
    run_content: bool = True,
) -> list[dict]:
    """Every run's rows, trail, case-audit and case-activity rows, newest first.

    ``runs`` is each run's id with its events. Run rows are the chained ledger,
    each read against its own run's ids. Audit and activity rows are not chained:
    the page says so. ``unread`` rows (``unread_row``) stand in for a run whose
    ledger could not be read. The kernel's bookkeeping (frames, prices, counters,
    "neither" rulings) is left out, and the chain itself is still verified whole.
    ``case_id`` is the case read, which a hunt hand-off key in any row resolves to.
    ``trail`` is this case's audit trail entries (``trail.read``). They are on the
    trail's own chain, not a run's ledger, so they are not ``chained`` here. A
    case-audit row an entry carries as ``legacy`` is shown once, as that entry,
    and so is an activity noting a merge, task update or link the trail has.
    Without ``run_content`` (``RUN_CONTENT_READ``) a run's report is withheld, and
    so is the text beside a journal entry whose activity is no longer found.
    """
    if not run_content:
        activities = withhold_reports(activities)
    rows: list[dict] = [{**row, "_seq": 0} for row in unread]
    # An activity (a run's report) names no run's ids of its own: it reads against all.
    combined = RecordContext(case_id=case_id)
    for run_id, events in runs:
        context = RecordContext(events, run_id, case_id)
        combined.absorb(context)
        for event in events:
            kind = str(event.get("kind") or "")
            seq = event.get("seq")
            text = event_text(kind, event.get("payload"), context)
            if text is None:
                continue
            payload = event.get("payload")
            actor = payload.get("actor") if isinstance(payload, Mapping) else None
            # A checkpoint answered by policy is the system's, not an analyst's.
            if (
                kind == "resolution"
                and isinstance(actor, str)
                and actor.startswith("policy:")
            ):
                kind = "policy"
            rows.append(
                {
                    "id": f"run:{run_id}:{seq}",
                    "at": str(event.get("ts") or ""),
                    "kind": kind,
                    "source": "run",
                    "chained": True,
                    "text": text,
                    "run_id": run_id,
                    # A turn lands in one transaction, so every row shares `now()`.
                    # Seq is the order inside that instant.
                    "_seq": (
                        seq
                        if isinstance(seq, (int, float)) and not isinstance(seq, bool)
                        else 0
                    ),
                }
            )
    copied: set[str] = set()
    # A journal append is its trail entry's row, with the activity's words.
    journaled: set[int] = set()
    noted: Counter = Counter()
    # A merge's trail row stands for its activity, so the activity's ids go on the row.
    merge_rows: Dict[tuple, list[dict]] = defaultdict(list)
    for entry in trail:
        payload = entry.get("payload") or {}
        if payload.get("action") in _NOTED:
            noted[_noted_key(_NOTED[payload["action"]][0], payload)] += 1
        legacy = _legacy_id(entry)
        if legacy is not None:
            copied.add(legacy)
        principal = entry.get("actor")
        # An unset caller is recorded as ``agent`` with no principal. A copied
        # case-audit row nobody could be linked to stays a person's, as it read.
        # A person outside Vigil (a Jira user) has no principal but is a person.
        outside = (
            payload.get("source") == "jira"
            or payload.get("closed_as") == "person"
            or payload.get("channel") == CHANNEL_JIRA
        )
        kind = (principal or {}).get("kind") or (
            principals.PERSON if legacy is not None or outside else "agent"
        )
        # A close or reopen reads who by its closer kind, as the case page does.
        # Only the agent channel is an agent's; Jira, chat, a token, an outside
        # client and the local account keep the principal's kind above (#7154).
        if payload.get("action") in _CLOSING and payload.get("channel"):
            closer = closer_kind(payload["channel"], payload.get("run_id"))
            if closer == KIND_PERSON:
                kind = principals.PERSON
            elif closer in AGENT_KINDS:
                kind = "agent"
        index = _journaled(entry, activities)
        mark = payload.get("after_close")
        disagrees: Dict[str, Any] = {}
        if index is None:
            if not run_content and payload.get("action") == "case.journal":
                # It may have been a report: its words are not known to be readable.
                entry = {**entry, "operator_text": None}
            text = _detail(entry, _trail_text(entry))
        else:
            journaled.add(index)
            words = combined.words(str(activities[index].get("description") or ""))
            text = _join(_trail_text(entry), _plain(words))
            mark = mark or activities[index].get("after_close")
            disagrees = _disagrees(activities[index])
        row = {
            "id": f"trail:{entry['seq']}",
            "at": str(entry.get("occurred_at") or ""),
            "kind": _TRAIL_KIND.get(kind, "agent"),
            "source": "audit_trail",
            "chained": False,
            "text": text,
            "after_close": mark,
            **disagrees,
            **(
                {"replaced_text": r} if (r := _replaced_text(entry)) is not None else {}
            ),
            "_seq": 0,
        }
        if payload.get("action") == "case.merge":
            merge_rows[_noted_key("case_merged", payload)].append(row)
        rows.append(row)
    for audit in audits:
        if str(audit.audit_id) in copied:
            continue
        rows.append(
            {
                "id": f"audit:{audit.audit_id}",
                "at": _at(audit.timestamp),
                "kind": "case_audit_logs",
                "source": "case_audit_logs",
                "chained": False,
                "text": audit_text(audit),
                "_seq": 0,
            }
        )
    # Activities have no id; the list is only appended to, so the index is stable.
    for index, activity in enumerate(activities):
        if not isinstance(activity, Mapping) or index in journaled:
            continue
        at = _parse(activity.get("timestamp"))
        if at is None:
            continue
        kind = str(activity.get("activity_type") or "")
        key = _noted_key(kind, activity.get("details"))
        if noted[key] > 0:
            noted[key] -= 1
            if merge_rows[key]:
                merge_rows[key].pop(0).update(_merged(activity.get("details")))
            continue
        rows.append(
            {
                "id": f"activity:{index}",
                "at": _at(at),
                "kind": kind,
                "source": "case_activities",
                "chained": False,
                "text": _plain(combined.words(str(activity.get("description") or "")))
                or kind,
                "after_close": activity.get("after_close"),
                **_disagrees(activity),
                **_origin(activity),
                **(_merged(activity.get("details")) if kind == "case_merged" else {}),
                "_seq": 0,
            }
        )
    rows.sort(key=lambda row: (_parse(row["at"]) or _NEVER, row["_seq"]), reverse=True)
    for row in rows:
        row.pop("_seq", None)
    return rows
