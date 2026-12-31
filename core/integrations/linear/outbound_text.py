"""Console-only disclosure checks. Never include a rejected value in an error."""

import re
from urllib.parse import urlsplit

from core.auth.hidden_identities import hide_shared
from core.cases.slack_thread import case_link
from core.llm.security import redact_credentials

from .client import LinearError

# Alphabetic suffixes include filename lookalikes. Only four numeric
# components look like IPv4, so scores and versions such as v2.1 stay intact.
HOST = re.compile(
    r"(?<![\w.])(?:(?:[\w-]+\.)+[a-zA-Z]{2,}|(?:[0-9]{1,3}\.){3}[0-9]{1,3})\b"
)
EMAIL = re.compile(r"([\w.+-]+)@(?=[\w-]+\.)")
PATIENT = re.compile(
    r"\b(?:patient[ _-]*(?:id|number)|medical record (?:number|no\.?)|mrn)\s*[:=#-]?\s*[\w-]*\d",
    re.I,
)
FIELDS = {"subject": "title", "summary": "summary"}
UNSAFE = (
    (re.compile(r"[\x00-\x08\x0b-\x1f\x7f]"), "control characters"),
    (re.compile(r"@"), "mentions"),
    (re.compile(r"!\s*\["), "images"),
    (re.compile(r"<|&#?\w+;"), "HTML or encoded entities"),
    (
        re.compile(r"\]\s*(?:\(|\[|:)|//|\b(?:javascript|data|mailto):", re.I),
        "unsafe links",
    ),
)


def fixed(case_id):
    url = case_link(case_id)
    # Match the configured origin literally, without DNS or URL normalization.
    # Only the three loopback hosts accepted for Vigil OAuth may use HTTP.
    valid = url and re.fullmatch(
        r"(?:https://[a-zA-Z0-9.-]+|http://(?:localhost|127\.0\.0\.1|\[::1\]))"
        r"(?::[0-9]{1,5})?(?:/[\w./-]*)?\?case=[a-zA-Z0-9_-]+",
        url,
    )
    if not valid or not re.fullmatch(r"[a-zA-Z0-9_-]+", case_id):
        raise LinearError("Check the Vigil URL and case ID. HTTP requires loopback.")
    try:
        parts = urlsplit(url)
        if not parts.hostname or parts.port == 0:
            raise ValueError
    except ValueError:
        raise LinearError("Check the Vigil host and port.") from None
    return {
        "prefix": f"[Vigil {case_id}] ",
        "case_url": url,
        "footer": f"Vigil case {case_id}\n{url}",
    }


def defang(text, field="summary"):
    text = re.sub(
        r"\bhttps?://",
        lambda m: m[0].lower().replace("http", "hxxp").replace("://", "[:]∕∕"),
        text,
        flags=re.I,
    )
    text = HOST.sub(lambda m: m[0].replace(".", "[.]"), EMAIL.sub(r"\1[at]", text))
    for pattern, category in UNSAFE:
        if pattern.search(text):
            raise LinearError(f"Remove {category} from the {field}.")
    return text


def prepare(case_id, subject, summary, case_url):
    parts = fixed(case_id)
    if parts["case_url"] != case_url:
        raise LinearError("Case URL changed. Refresh the case.")
    draft = {"subject": subject, "summary": summary}
    try:
        content = {**draft, **parts}
        masked = redact_credentials(content, personal=False)
        for key, value in content.items():
            if masked[key] != value:
                field = FIELDS.get(key, "generated case reference")
                raise LinearError(f"Remove credentials from the {field}.")
        for key, value in draft.items():
            if PATIENT.search(value):
                raise LinearError(f"Remove patient identifiers from the {FIELDS[key]}.")
        shared = hide_shared(draft.copy(), case_id)
        checked = {key: defang(shared[key], field) for key, field in FIELDS.items()}
    except LinearError:
        raise
    except Exception:
        raise LinearError("Cannot complete disclosure checks.") from None
    title = parts["prefix"] + checked["subject"]
    if not checked["subject"].strip() or "\n" in title or len(title) > 200:
        raise LinearError(
            "Use a nonempty, single-line title of at most 200 characters including the prefix."
        )
    if not checked["summary"].strip() or len(checked["summary"]) > 4000:
        raise LinearError(
            "Use a nonempty summary of at most 4,000 characters after formatting."
        )
    if checked != draft:
        error = LinearError("Review the updated text and confirm again.")
        error.body = {"draft": checked}
        raise error
    return {"title": title, "description": summary + "\n\n" + parts["footer"]}
