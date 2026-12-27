"""Splunk API service for data enrichment."""

import json
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

import httpx

from core.federation.error_kind import kind_of
from core.integrations._base.proxy import integration_proxy
from core.integrations._base.tls import tls_verify
from core.platform.url_safety import UrlSafetyError, guard_request

# urllib3.disable_warnings() used to live here to silence
# InsecureRequestWarning; httpx doesn't use urllib3 and emits no such
# warning.

logger = logging.getLogger(__name__)

# requests defaulted to no timeout and no call site passed one, so every
# request here could hang forever. read is generous because a results fetch
# can return max_count events.
DEFAULT_TIMEOUT = httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=5.0)

# requests followed redirects by default; httpx does not.
_FOLLOW_REDIRECTS = True

# Wall-clock ceiling for one search job, a little under the agent layer's 120 s
# telemetry_search bound (playbook_resolver.CAPABILITY_BOUNDS) so the tool answers
# with its own "timed out" before asyncio.wait_for cuts it off.
SEARCH_DEADLINE_S = 110.0
_POLL_INTERVAL_S = 1.0

# httpx.InvalidURL sits outside the httpx.HTTPError tree, but requests
# folded both into RequestException.
_HTTP_ERRORS = (httpx.HTTPError, httpx.InvalidURL)


def _guard(request: httpx.Request) -> None:
    # A refused hop surfaces as a transport error, like any other failed request.
    try:
        guard_request(request)
    except UrlSafetyError as exc:
        raise httpx.ConnectError(str(exc), request=request) from exc


# The REST API needs a leading command, but adding one to a query that has it makes
# "search" a keyword filter that silently narrows, and breaks tstats outright.
def _as_search(query: str) -> str:
    stripped = query.strip()
    leading = stripped.split(maxsplit=1)[0].lower() if stripped else ""
    if leading == "search" or stripped.startswith("|"):
        return stripped
    return f"search {stripped}"


# Every search here is a read, and model-written SPL is steered by the alerts and
# logs it reads, so only Splunk's built-in read commands may run, whatever the
# Splunk account may do. Not here, among others: rest (reads Splunk's own
# configuration and stored credentials), savedsearch and loadjob (run or load SPL
# this check never sees), map (builds searches from field values), anything that
# writes or sends data out, and commands that installed apps add.
_READ_COMMANDS = frozenset("""
    abstract accum addcoltotals addinfo addtotals analyzefields anomalies
    anomalousvalue anomalydetection append appendcols appendpipe arules associate
    autoregress bin bucket bucketdir chart cluster cofilter concurrency
    contingency convert correlate counttable ctable datamodel dbinspect dedup
    delta diff erex eval eventcount eventstats extract fieldformat fields
    fieldsummary filldown fillnull findtypes folderize foreach format from
    fromjson gauge gentimes geom geomfilter geostats head highlight iconify
    inputlookup iplocation join kmeans kv kvform lookup makecontinuous
    makejson makemv makeresults mcatalog metadata metasearch mpreview msearch
    mstats multikv multisearch mvcombine mvexpand nomv outlier pivot predict
    rangemap rare regex reltime rename replace return reverse rex rtorder search
    searchtxn selfjoin set setfields sort spath stats strcat streamstats table
    tags tail timechart timewrap tojson top transaction transpose trendline
    tstats typer union uniq untable walklex where x11 xmlkv xmlunescape xpath
    xyseries
    """.split())
# A pipe stage's command, or a word opening a subsearch: one followed by "=", ":",
# "*" or "." is a search term of the subsearch's implicit search.
_STAGE = re.compile(r"\|\s*([^\s|\[\]]*)|\[\s*([A-Za-z_]\w*)(?![\w=!<>:*.])")
_SAVED = re.compile(r"savedsearch[\"'\s]*:", re.IGNORECASE)
_MACRO = re.compile(r"`([^`]*)`")
_COMMENT = re.compile(r"```.*?```", re.S)
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
_MACRO_DEPTH = 10


def _quote_comment_overlap(spl: str) -> bool:
    """A quote inside a ``` comment, or ``` inside a quoted string.

    Either leaves the two passes disagreeing about what is code: the refusal
    pass blanks strings while blind to comments, and the expander strips
    comments while blind to strings.
    """
    for match in _COMMENT.finditer(spl):
        if '"' in match.group(0):
            return True
    if any("```" in m.group(0) for m in _QUOTED.finditer(spl)):
        return True
    rest = _COMMENT.sub(" ", spl)
    # A lone ``` with quotes left: bounds are uncertain on both sides.
    return "```" in rest and '"' in rest


def _blank_quoted(spl: str) -> str:
    """Blank double-quoted strings when their bounds are certain.

    ``\"`` and ``\\`` are escapes inside double quotes; an unclosed quote, a
    backslash just before an opening quote, or a single quote or backtick
    inside leaves bounds uncertain, so ``spl`` is returned untouched.
    """
    ranges: List[Tuple[int, int]] = []
    start: Optional[int] = None
    i = 0
    while i < len(spl):
        c = spl[i]
        if start is not None:
            if c == "\\" and i + 1 < len(spl):
                i += 2
                continue
            if c == '"':
                if "'" in spl[start:i] or "`" in spl[start:i]:
                    return spl
                ranges.append((start, i + 1))
                start = None
        elif c == '"':
            if i > 0 and spl[i - 1] == "\\":
                return spl
            start = i
        i += 1
    if start is not None or not ranges:
        return spl
    out: List[str] = []
    pos = 0
    for s, e in ranges:
        out.extend((spl[pos:s], '""'))
        pos = e
    out.append(spl[pos:])
    return "".join(out)


def _stage_refusal(spl: str, macro_calls: bool = False) -> Optional[str]:
    if _SAVED.search(spl):
        return "Refused: a saved search runs SPL this check never sees"
    spl = _as_search(spl)
    if _quote_comment_overlap(spl):
        return (
            "Refused: a ``` comment and a quoted string overlap; "
            "SPL that hides code can't be checked"
        )
    spl = _blank_quoted(spl)
    for found in _STAGE.finditer(spl):
        command = (found.group(1) or found.group(2) or "").lower()
        if command in _READ_COMMANDS or (macro_calls and command.startswith("`")):
            continue
        shown = command or "an empty pipe stage"
        return f"Refused: '{shown}' is not a read-only Splunk search command; searches here only read"
    return None


def _expand(query: str, macros: List[Dict]) -> str:
    """``query`` with its macros expanded from Splunk's definitions; raises ValueError.

    A macro defined differently in several apps is refused: which one Splunk
    picks depends on the app context, and the check must read the one that runs.
    """
    table: Dict[str, set] = {}
    for e in macros:
        c = e.get("content") or {}
        table.setdefault(str(e.get("name")), set()).add(
            (
                str(c.get("definition") or ""),
                str(c.get("args") or ""),
                str(c.get("iseval") or "0"),
            )
        )

    def one(match: re.Match) -> str:
        call = match.group(1).strip()
        name, args = call, []
        with_args = re.fullmatch(r"([^()\s]+)\s*\((.*)\)", call, re.S)
        if with_args:
            if re.search(r"[\"'()]", with_args.group(2)):
                # Splunk splits these its own way; a different count reads another macro
                raise ValueError(f"macro `{call}` has quoted or nested arguments")
            name, args = with_args.group(1), with_args.group(2).split(",")
        key = f"{name}({len(args)})" if args else name
        found = table.get(key) or set()
        if len(found) != 1:
            raise ValueError(
                f"macro `{key}` is {'not defined' if not found else 'defined more than once'}"
            )
        body, names, iseval = next(iter(found))
        if iseval.lower() in ("1", "true"):
            raise ValueError(f"macro `{key}` is an eval macro")
        for arg, value in zip(names.split(","), args):
            body = body.replace(f"${arg.strip()}$", value.strip())
        return body

    for _ in range(_MACRO_DEPTH):
        # A substituted body may bring its own quotes or comments; stripping a
        # comment that overlaps a string would hide code from the check below.
        if _quote_comment_overlap(query):
            raise ValueError("a ``` comment and a quoted string overlap")
        query = _COMMENT.sub(" ", query)
        if "`" not in query:
            return query
        query = _MACRO.sub(one, query)
    raise ValueError(f"macros nest deeper than {_MACRO_DEPTH}")


def side_effect_refusal(
    query: str, macros: Optional[List[Dict]] = None
) -> Optional[str]:
    """Why ``query`` may not run, or None for a search that only reads.

    ``macros`` are Splunk's macro entries; a query that calls a macro (or holds a
    ``` comment) is checked both as written and with every macro expanded, and is
    refused without them.
    """
    if "`" not in query:
        return _stage_refusal(query)
    if macros is None:
        return "Refused: macros are checked only against Splunk's definitions"
    try:
        expanded = _expand(query, macros)
    except ValueError as exc:
        return f"Refused: {exc}; its SPL can't be checked"
    return _stage_refusal(query, macro_calls=True) or _stage_refusal(expanded)


def _quoted(value: str) -> str:
    """``value`` escaped to sit inside an SPL double-quoted string."""
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


# SPL parsing shared by the Sees inventory and splunk_execute's scope note.
def split_spl(text: str, sep: str) -> List[str]:
    """``text`` split on ``sep`` outside quotes, brackets and parentheses."""
    parts, depth, quote, start, i = [], 0, False, 0, 0
    while i < len(text):
        c = text[i]
        if c == "\\" and quote:
            i += 2
            continue
        if c == '"':
            quote = not quote
        elif not quote and c in "[(":
            depth += 1
        elif not quote and c in "])":
            depth = max(depth - 1, 0)
        elif not quote and depth == 0 and c == sep:
            parts.append(text[start:i])
            start = i + 1
        i += 1
    parts.append(text[start:])
    return parts


_TERM = re.compile(
    r'(?<![\w.])(NOT\s+)?(index|sourcetype)\s*(!=|=)\s*("(?:[^"\\]|\\.)*"|[^\s()\[\]]+)',
    re.I,
)
_TERM_IN = re.compile(r"(?<![\w.])(NOT\s+)?(index|sourcetype)\s+IN\s*\(([^)]*)\)", re.I)
_NOT_GROUP = re.compile(r"\bNOT\s*\([^()]*\)", re.I)


def spl_terms(clause: str) -> Dict[str, List[str]]:
    """The index and sourcetype values a clause includes (exclusions dropped)."""
    clause = _NOT_GROUP.sub(" ", clause)
    out: Dict[str, List[str]] = {"index": [], "sourcetype": []}
    for neg, name, op, value in _TERM.findall(clause):
        if not neg and op == "=":
            out[name.lower()].append(value.strip('"'))
    for neg, name, values in _TERM_IN.findall(clause):
        if not neg:
            out[name.lower()].extend(
                v.strip().strip('"') for v in values.split(",") if v.strip()
            )
    return {k: sorted(set(v)) for k, v in out.items()}


class SplunkSearchError(Exception):
    """A search failed; the message is Splunk's reason where it gave one.

    A poll-deadline expiry is SplunkSearchTimeout, which the tool types as a timeout.
    ``status_code`` is the HTTP status Splunk answered with, where there was one; a
    transport failure is chained as ``__cause__``. Both type the failure.
    """

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class SplunkSearchTimeout(SplunkSearchError):
    """The search job outlived its poll deadline: no answer in time."""


@dataclass
class SearchResult:
    results: List[Dict]
    event_count: Optional[int] = None
    # The job's full result count; ``results`` holds at most ``max_count``.
    result_count: Optional[int] = None
    warnings: List[str] = field(default_factory=list)
    # A finished job's ERROR messages: a federated provider that did not answer
    # leaves the job done, with only what the others returned.
    errors: List[str] = field(default_factory=list)


def _messages(content: dict, *types: str) -> List[str]:
    """Texts of a Splunk ``messages`` list, filtered to ``types`` when given."""
    return [
        m["text"]
        for m in content.get("messages") or []
        if isinstance(m, dict)
        and m.get("text")
        and (not types or str(m.get("type", "")).upper() in types)
    ]


def _refusal(response: httpx.Response) -> str:
    """Why Splunk refused a request: its own message, else status and body."""
    try:
        texts = _messages(response.json())
    except (ValueError, AttributeError):
        texts = []
    return "; ".join(texts) or f"HTTP {response.status_code}: {response.text[:200]}"


# What a refused token says: there is no login to retry with, so a person must act.
TOKEN_REFUSED = (
    "Splunk refused the authentication token: it may have expired or been "
    "revoked. Replace it in Settings."
)


def _as_int(value: object) -> Optional[int]:
    try:
        return int(value)  # type: ignore[call-overload]
    except (TypeError, ValueError):
        return None


class SplunkService:
    """Service for interacting with Splunk API."""

    def __init__(
        self,
        server_url: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        verify_ssl: bool = True,
        ca_cert_path: Optional[str] = None,
        token: Optional[str] = None,
        integration_id: str = "splunk",
    ):
        """
        Initialize Splunk service.

        Args:
            server_url: Splunk server URL (e.g., "https://splunk.example.com:8089")
            username: Username for authentication
            password: Password for authentication
            verify_ssl: Whether to verify SSL certificates (default: True)
            ca_cert_path: PEM trusted for this client only, instead of the
                default store (ignored when verify_ssl is False)
            token: Splunk authentication token, sent as a Bearer header; when
                set, username and password are never posted
            integration_id: whose saved proxy to use (an instance's, #5353)
        """
        self.server_url = server_url.rstrip("/")
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        self.ca_cert_path = ca_cert_path or None
        self.token = token or None
        self._token_refused = False
        self.integration_id = integration_id
        self._session: Optional[httpx.Client] = None
        self.session_key: Optional[str] = None
        self.last_status: Optional[int] = None
        self._auth_exc: Optional[BaseException] = None

    @property
    def who(self) -> str:
        """Who searches, for user-facing messages."""
        return "The saved Splunk token's user" if self.token else str(self.username)

    @property
    def signed_in(self) -> bool:
        """A session key in hand, or a token Splunk has not refused."""
        return bool(self.session_key) or bool(self.token and not self._token_refused)

    def _ensure_auth(self) -> None:
        # A token needs no login; a refused one surfaces from _request's 401.
        if self.token or self.session_key or self.authenticate():
            return
        raise SplunkSearchError(
            "Splunk login failed; check the credentials",
            status_code=self.last_status,
        ) from self._auth_exc

    @property
    def session(self) -> httpx.Client:
        # Built on first use so an unusable CA path fails the call that needs
        # it, naming the file, instead of the constructor ("not configured").
        # verify/timeout are constructor-only on httpx.Client.
        if self._session is None:
            headers = {
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            }
            if self.token:
                headers["Authorization"] = f"Bearer {self.token}"
            self._session = httpx.Client(
                verify=tls_verify(self.verify_ssl, self.ca_cert_path),
                proxy=integration_proxy(self.integration_id),
                timeout=DEFAULT_TIMEOUT,
                follow_redirects=_FOLLOW_REDIRECTS,
                # Checked on every hop, so a redirect cannot reach a refused address.
                event_hooks={"request": [_guard]},
                headers=headers,
            )
        return self._session

    def authenticate(self) -> bool:
        """
        Authenticate with Splunk server and get session key.

        Returns:
            True if authentication successful, False otherwise.
        """
        session = self.session  # an unusable CA path raises here, not below
        self.last_status = None
        self._auth_exc = None
        try:
            auth_url = f"{self.server_url}/services/auth/login"
            data = {
                "username": self.username,
                "password": self.password,
                "output_mode": "json",
            }

            response = session.post(auth_url, data=data)

            if response.status_code == 200:
                result = response.json()
                self.session_key = result.get("sessionKey")
                if self.session_key:
                    session.headers.update(
                        {"Authorization": f"Splunk {self.session_key}"}
                    )
                    logger.info(
                        f"Successfully authenticated to Splunk as {self.username}"
                    )
                    return True
                else:
                    logger.error("No session key returned from Splunk")
                    return False
            logger.error(f"Authentication failed: HTTP {response.status_code}")
            self.last_status = response.status_code
            return False

        except Exception as e:
            logger.error(f"Error during authentication: {e}")
            self.last_status = None
            self._auth_exc = e
            return False

    def _drop_session_key(self) -> None:
        # Drop the header too: the login POST shares this client, and a
        # stale Authorization would ride along with the new credentials.
        self.session_key = None
        self.session.headers.pop("Authorization", None)

    def _request(self, method: str, url: str, **kwargs) -> httpx.Response:
        """One authenticated call. A 401 logs in once and retries this call.

        The retry is per request: a 401 while polling a job re-sends that
        GET, not the job POST. A second 401, or a failed login, is returned
        as-is. ``authenticate`` posts the login itself and is not retried.
        With a token there is nothing to log in with: a 401 raises
        SplunkSearchError naming the token.
        """
        response = self.session.request(method, url, **kwargs)
        if response.status_code != 401:
            return response
        if self.token:
            self._token_refused = True
            raise SplunkSearchError(TOKEN_REFUSED, status_code=401)
        # Clear first so a failed login leaves the key unset and the next
        # call tries again, instead of keeping the rejected one.
        self._drop_session_key()
        logger.info("Splunk session key expired; re-authenticating")
        if not self.authenticate():
            return response
        return self.session.request(method, url, **kwargs)

    def test_connection(self) -> tuple[bool, str]:
        """
        Test connection to Splunk server.

        Returns:
            Tuple of (success, message)
        """
        try:
            if not self.token and not self.authenticate():
                return (
                    False,
                    "Authentication failed",
                    kind_of(getattr(self, "_auth_exc", None), self.last_status),
                )

            # Try to get server info
            response = self._request(
                "GET",
                f"{self.server_url}/services/server/info",
                params={"output_mode": "json"},
            )

            if response.status_code == 200:
                return True, "Connection successful"
            return (
                False,
                f"Connection failed: HTTP {response.status_code}",
                kind_of(status=response.status_code),
            )

        except SplunkSearchError as e:  # the token was refused
            return False, str(e), kind_of(e)
        except (*_HTTP_ERRORS, OSError) as e:
            return False, f"Connection error: {str(e)}", kind_of(e)

    def search(
        self,
        query: str,
        earliest_time: str = "-24h",
        latest_time: str = "now",
        max_count: int = 1000,
        all_fields: bool = False,
        deadline_s: float = SEARCH_DEADLINE_S,
    ) -> SearchResult:
        """
        Execute a search query in Splunk.

        Blocking: this polls the search job with time.sleep and can take up
        to SEARCH_DEADLINE_S. That is fine on a worker thread, but async
        callers must go through asyncio.to_thread — never await-free on the
        event loop.

        Args:
            query: SPL (Splunk Processing Language) query
            earliest_time: Earliest time for search (default: -24h)
            latest_time: Latest time for search (default: now)
            max_count: Maximum number of results to return
            all_fields: Run in verbose mode so rows carry every field Splunk
                extracts from the event, not just those the SPL names.
            deadline_s: Wall-clock ceiling for the job, for best-effort reads
                that must give up sooner than an agent's search.

        Returns:
            SearchResult with the rows, Splunk's event count and its warnings.

        Raises:
            SplunkSearchError: with Splunk's reason when the search failed.
        """
        refusal = side_effect_refusal(
            query, self._macro_entries() if "`" in query else None
        )
        if self._token_refused:  # the macro read hit it: say so, not "refused SPL"
            raise SplunkSearchError(TOKEN_REFUSED, status_code=401)
        if refusal:
            # The model's own query: Vigil's rule, not a Splunk answer.
            raise SplunkSearchError(refusal, status_code=400)
        session = self.session
        try:
            return self._run_search(
                session,
                query,
                earliest_time,
                latest_time,
                max_count,
                all_fields,
                deadline_s,
            )
        except SplunkSearchError as e:
            logger.error("Splunk search failed: %s", e)
            raise
        except _HTTP_ERRORS as e:
            logger.error("Splunk search request failed: %s", e)
            raise SplunkSearchError(
                f"Splunk request failed: {type(e).__name__}: {e}"
            ) from e
        except json.JSONDecodeError as e:
            raise SplunkSearchError("Splunk returned a non-JSON response") from e

    def _run_search(
        self,
        session: httpx.Client,
        query: str,
        earliest_time: str,
        latest_time: str,
        max_count: int,
        all_fields: bool = False,
        deadline_s: float = SEARCH_DEADLINE_S,
    ) -> SearchResult:
        self._ensure_auth()

        search_url = f"{self.server_url}/services/search/jobs"
        job = {
            "search": _as_search(query),
            "earliest_time": earliest_time,
            "latest_time": latest_time,
            "output_mode": "json",
        }
        if all_fields:
            # Smart mode returns only the fields the SPL names; verbose also
            # returns the key=value fields auto-extracted from _raw.
            job["adhoc_search_level"] = "verbose"
        response = self._request("POST", search_url, data=job)
        if response.status_code not in [200, 201]:
            raise SplunkSearchError(
                f"Splunk refused the search: {_refusal(response)}",
                status_code=response.status_code,
            )

        sid = response.json().get("sid")
        if not sid:
            raise SplunkSearchError("Splunk accepted the search but returned no job id")
        logger.info(f"Created search job: {sid}")

        job_url = f"{search_url}/{sid}"
        deadline = time.monotonic() + deadline_s
        while time.monotonic() < deadline:
            status_response = self._request(
                "GET", job_url, params={"output_mode": "json"}
            )
            if status_response.status_code != 200:
                raise SplunkSearchError(
                    f"Splunk job status check failed: {_refusal(status_response)}",
                    status_code=status_response.status_code,
                )
            content = (status_response.json().get("entry") or [{}])[0].get(
                "content", {}
            )

            if content.get("isFailed") or content.get("dispatchState") == "FAILED":
                reason = "; ".join(_messages(content, "FATAL", "ERROR"))
                raise SplunkSearchError(
                    f"Splunk search job failed: {reason or 'no reason given'}"
                )

            if content.get("isDone"):
                results_response = self._request(
                    "GET",
                    f"{job_url}/results",
                    params={"output_mode": "json", "count": max_count},
                )
                if results_response.status_code != 200:
                    raise SplunkSearchError(
                        f"Splunk results fetch failed: {_refusal(results_response)}",
                        status_code=results_response.status_code,
                    )
                results = results_response.json().get("results", [])
                logger.info(f"Search completed with {len(results)} results")

                # Cleanup ignores status. A 401 here must not throw away
                # results already in hand; the next call re-authenticates on
                # its own 401.
                session.delete(job_url)

                return SearchResult(
                    results=results,
                    event_count=_as_int(content.get("eventCount")),
                    result_count=_as_int(content.get("resultCount")),
                    warnings=_messages(content, "WARN", "INFO"),
                    errors=_messages(content, "FATAL", "ERROR"),
                )

            time.sleep(_POLL_INTERVAL_S)

        # Try to cancel the job. Status is ignored, same as a successful
        # search's cleanup.
        session.delete(job_url)
        raise SplunkSearchTimeout(f"Splunk search timed out after {deadline_s:.0f}s")

    @staticmethod
    def _earliest_from_hours(hours: int) -> str:
        """Turn a look-back window in hours into a valid Splunk earliest_time.

        Callers pass a very large ``hours`` to mean "all time" (the tool's
        all-time sentinel is 876000h). Splunk rejects such an offset as
        ``Invalid earliest_time``, so map an absurd or non-positive window to
        Splunk's all-time epoch ``"0"`` instead.
        """
        if not hours or hours <= 0 or hours >= 87600:  # ~10 years -> all time
            return "0"
        return f"-{hours}h"

    def search_by_ip(self, ip_address: str, hours: int = 24) -> SearchResult:
        """
        Search for events related to an IP address.

        Args:
            ip_address: IP address to search for
            hours: Number of hours to look back (default: 24)

        Returns:
            SearchResult; raises SplunkSearchError on failure
        """
        query = f'search index=* "{_quoted(ip_address)}" | head 1000'
        return self.search(query, earliest_time=self._earliest_from_hours(hours))

    def search_by_hostname(self, hostname: str, hours: int = 24) -> SearchResult:
        """
        Search for events related to a hostname.

        Args:
            hostname: Hostname to search for
            hours: Number of hours to look back (default: 24)

        Returns:
            SearchResult; raises SplunkSearchError on failure
        """
        h = _quoted(hostname)
        query = (
            f'search index=* (host="{h}" OR hostname="{h}" OR dest="{h}") | head 1000'
        )
        return self.search(query, earliest_time=self._earliest_from_hours(hours))

    def _get_json(self, path: str, **params: object) -> dict:
        """One authenticated REST GET (not a search). Raises on any refusal."""
        self._ensure_auth()
        response = self._request(
            "GET", f"{self.server_url}{path}", params={"output_mode": "json", **params}
        )
        if response.status_code != 200:
            raise SplunkSearchError(
                f"GET {path} refused: {_refusal(response)}",
                status_code=response.status_code,
            )
        return response.json()

    def list_saved_searches(self, search: str, per_page: int = 500) -> List[Dict]:
        """Every saved search in every app and owner matching ``search``. Read-only.

        Raises unless the list is whole: as many entries as Splunk's paging
        total, no key twice. The key is app/name, plus @owner for a private
        search, so a private copy of a shared search's name is its own row.
        """
        entries: List[Dict] = []
        total: Optional[int] = None
        while total is None or len(entries) < total:
            body = self._get_json(
                "/servicesNS/-/-/saved/searches",
                search=search,
                count=per_page,
                offset=len(entries),
                sort_key="name",
            )
            page_total = _as_int((body.get("paging") or {}).get("total"))
            if page_total is None:
                raise RuntimeError("saved/searches gave no paging total")
            if total is None:
                total = page_total
            elif page_total != total:
                raise RuntimeError("saved search count changed while paging")
            page = body.get("entry") or []
            if not page:
                break
            entries.extend(page)
        if len(entries) != total:
            raise RuntimeError(f"saved/searches listed {len(entries)} of total {total}")
        keys = [saved_search_key(e) for e in entries]
        if len(set(keys)) != len(keys):
            raise RuntimeError("saved/searches listed a key twice")
        return entries

    def started_at(self) -> Optional[datetime]:
        """When splunkd last started, from server/info; None when not given."""
        content = self._get_json("/services/server/info")["entry"][0]["content"]
        epoch = _as_int(content.get("startup_time"))
        return datetime.fromtimestamp(epoch, timezone.utc) if epoch else None

    def allowed_index_patterns(self) -> Optional[List[str]]:
        """``srchIndexesAllowed`` over this user's roles and imported roles; None
        when Splunk won't say. REST reads only."""
        try:
            context = self._get_json("/services/authentication/current-context")
            roles = (context["entry"][0]["content"] or {}).get("roles") or []
            patterns: List[str] = []
            for role in roles:
                content = self._get_json(f"/services/authorization/roles/{role}")[
                    "entry"
                ][0]["content"]
                for field_name in ("srchIndexesAllowed", "imported_srchIndexesAllowed"):
                    patterns.extend(content.get(field_name) or [])
        except (SplunkSearchError, KeyError, IndexError, *_HTTP_ERRORS) as e:
            logger.info("Splunk index access unreadable: %s", e)
            return None
        return patterns

    def can_search_index(self, index: str) -> Optional[bool]:
        """Whether this user's roles may search ``index``; None when Splunk won't say.

        REST reads only. ``*`` covers no internal (``_``) index, as in Splunk.
        """
        import fnmatch

        patterns = self.allowed_index_patterns()
        if patterns is None:
            return None
        return any(
            fnmatch.fnmatchcase(index, p)
            and not (index.startswith("_") and not p.startswith("_"))
            for p in patterns
        )

    def _macro_entries(self) -> Optional[List[Dict]]:
        """Macro entries for the search check, re-read at most every 5 minutes."""
        cached = getattr(self, "_macros_cache", None)
        if cached and time.monotonic() - cached[0] < 300:
            return cached[1]
        try:
            entries = self.macros()
        except Exception as exc:  # noqa: BLE001 -- refused below, with no macros
            logger.warning("Splunk macros could not be read: %s", exc)
            return None
        self._macros_cache = (time.monotonic(), entries)
        return entries

    def macros(self) -> List[Dict]:
        """Every search macro in every app (a REST listing, not a search). Raises."""
        return (
            self._get_json("/servicesNS/-/-/admin/macros", count=0).get("entry") or []
        )

    def datamodels(self) -> Dict[str, bool]:
        """Each data model's name and whether it is accelerated; metadata only. Raises."""
        out: Dict[str, bool] = {}
        body = self._get_json("/servicesNS/-/-/datamodel/model", count=0)
        for entry in body.get("entry") or []:
            raw = (entry.get("content") or {}).get("acceleration") or "{}"
            try:
                accel = json.loads(raw) if isinstance(raw, str) else raw
            except ValueError:
                accel = {}
            enabled = isinstance(accel, dict) and str(accel.get("enabled")).lower() in (
                "1",
                "true",
            )
            out[str(entry.get("name"))] = out.get(str(entry.get("name"))) or enabled
        return out

    def current_user(self) -> Optional[str]:
        """Who Splunk says is signed in: the saved username, or the token's user."""
        if not self.token:
            return self.username
        try:
            context = self._get_json("/services/authentication/current-context")
            return (context["entry"][0]["content"] or {}).get("username")
        except (SplunkSearchError, KeyError, IndexError, *_HTTP_ERRORS) as e:
            logger.info("Splunk token's user unreadable: %s", e)
            return None

    def default_indexes(self, owner: Optional[str]) -> Optional[List[str]]:
        """``srchIndexesDefault`` over ``owner``'s roles and imported roles; None
        when Splunk won't say. REST reads only, as ``can_search_index``."""
        from urllib.parse import quote

        if not owner:
            return None
        try:
            user = self._get_json(f"/services/authentication/users/{quote(owner)}")
            roles = (user["entry"][0]["content"] or {}).get("roles") or []
            patterns: List[str] = []
            for role in roles:
                content = self._get_json(
                    f"/services/authorization/roles/{quote(role)}"
                )["entry"][0]["content"]
                for name in ("srchIndexesDefault", "imported_srchIndexesDefault"):
                    patterns.extend(content.get(name) or [])
        except (SplunkSearchError, KeyError, IndexError, *_HTTP_ERRORS) as e:
            logger.info("Splunk default indexes of %s unreadable: %s", owner, e)
            return None
        return sorted(set(patterns))


def saved_search_key(entry: Dict) -> str:
    acl = entry.get("acl") or {}
    key = f"{acl.get('app')}/{entry.get('name')}"
    return f"{key}@{acl.get('owner')}" if acl.get("sharing") == "user" else key


def service_from(
    config: Mapping[str, Any], integration_id: str = "splunk"
) -> SplunkService:
    """The one way to build a client from the splunk integration's resolved config.

    A saved token wins over a username and password. ``integration_id`` names
    whose saved proxy to use (an instance's, #5353).
    """
    verify = True if config.get("verify_ssl") is None else config["verify_ssl"]
    return SplunkService(
        server_url=config.get("server_url") or "",
        username=config.get("username"),
        password=config.get("password"),
        verify_ssl=verify,
        ca_cert_path=config.get("ca_cert_path"),
        token=config.get("token"),
        integration_id=integration_id,
    )
