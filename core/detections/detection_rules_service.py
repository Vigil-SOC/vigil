"""
Detection Rules Service - Manages detection rule sources (rule libraries, local directories).

Persists source metadata to ~/.vigil/detection_sources.json.
Provides CRUD operations and builds env vars for Security-Detections-MCP. A git
source is a rule library: its files are read and taken through
``core.detections.rule_libraries``, which uses the skill reader's clone.
"""

import json
import logging
import os
import re
import stat
import subprocess
import tempfile
import uuid
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.config import _safe_home, get_settings, vigil_path
from core.detections.inventory.readers import (
    FORMAT_SUFFIXES,
    OVERLAY_ID,
    rule_files,
)

logger = logging.getLogger(__name__)

# Default detection repos that match the existing setup
DEFAULT_SOURCES = [
    {
        "id": "sigma",
        "name": "Sigma Rules",
        "type": "git",
        "git_url": "https://github.com/SigmaHQ/sigma.git",
        "format": "sigma",
        "subdirectory": "rules",
        "clone_name": "sigma",
    },
    {
        "id": "splunk-escu",
        "name": "Splunk ESCU",
        "type": "git",
        "git_url": "https://github.com/splunk/security_content.git",
        "format": "splunk",
        "subdirectory": "detections",
        "clone_name": "security_content",
        "story_subdirectory": "stories",
    },
    {
        "id": "elastic-rules",
        "name": "Elastic Rules",
        "type": "git",
        "git_url": "https://github.com/elastic/detection-rules.git",
        "format": "elastic",
        "subdirectory": "rules",
        "clone_name": "detection-rules",
    },
    {
        "id": "kql-queries",
        "name": "KQL Queries",
        "type": "git",
        "git_url": "https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules.git",
        "format": "kql",
        "subdirectory": "",
        "clone_name": "Hunting-Queries-Detection-Rules",
    },
]

# A github.com ssh or scp URL, rewritten to https when a git source becomes a library.
# A github.com URL in another form (ssh, scp, git, http), rewritten to https when a
# git source becomes a library.
_GITHUB_URL_RE = re.compile(
    r"^(?:(?:ssh|git|http)://(?:[^@/\s]+@)?github\.com(?::\d+)?/"
    r"|(?:[^@/\s]+@)?github\.com:)(?P<path>[^\s:]+?)/?$",
    re.IGNORECASE,
)

LOCAL_ROOTS_ENV = "VIGIL_DETECTION_LOCAL_ROOTS"

# File extensions per format
# One map of the files each format reads, owned by the readers, so a source's
# rule count and the rules the inventory reads cannot disagree.
FORMAT_EXTENSIONS = {fmt: list(suffixes) for fmt, suffixes in FORMAT_SUFFIXES.items()}

# MCP env var name per format
FORMAT_ENV_VARS = {
    "sigma": "SIGMA_PATHS",
    "splunk": "SPLUNK_PATHS",
    "elastic": "ELASTIC_PATHS",
    "kql": "KQL_PATHS",
}

# Formats whose live overlay rules Vigil offers to a customer repo by pull request;
# a runtime copy (falco, tetragon, seclang) is offered from shadow, as its sensor or
# web edge must run it to observe.
DEPLOY_FORMATS = ("splunk", "elastic", "wazuh", "falco", "tetragon", "seclang")


_CONFIG_FILENAME = "detection_sources.json"


def _repo_key(url: str) -> str:
    """``host/owner/repo`` of a git URL, so https, ssh and scp forms compare equal."""
    u = (url or "").strip()
    m = re.match(
        r"^[A-Za-z][\w+.-]*://(?:[^/@]+@)?([^/:]+)(?::\d+)?/(.*)$", u
    ) or re.match(r"^(?:[^@/]+@)?([^:/]+):(.*)$", u)
    if not m:
        return u.lower()
    key = f"{m.group(1)}/{m.group(2).strip('/')}".lower()
    return key[:-4] if key.endswith(".git") else key


# Vendor repos Vigil ships as sources: never the customer's own, so never a deploy target.
_VENDOR_REPOS = frozenset(_repo_key(s["git_url"]) for s in DEFAULT_SOURCES)


def is_vendor_repo(url: str) -> bool:
    return bool(url) and _repo_key(url) in _VENDOR_REPOS


GITHUB_ONLY = (
    "only GitHub (github.com or GitHub Enterprise) repos can be deploy targets"
)


# Hosted services that are never GitHub, so a "GitHub Enterprise" mark on one is a
# mistake: refused even when marked.
_NEVER_GITHUB = frozenset(
    {
        "gitlab.com",
        "bitbucket.org",
        "dev.azure.com",
        "ssh.dev.azure.com",
        "codeberg.org",
        "gitea.com",
        "git.sr.ht",
    }
)


def _host(url: str) -> str:
    return _repo_key(url).partition("/")[0]


def is_github_com(url: str) -> bool:
    return bool(url) and _host(url) == "github.com"


def never_github(url: str) -> bool:
    host = _host(url or "")
    return host in _NEVER_GITHUB or host.endswith(".visualstudio.com")


def deploy_host_refused(source: Dict[str, Any]) -> str:
    """Why Vigil's GitHub credential may not go to this target's host; '' when it may.

    A deploy opens its pull request with the github integration's token, so the
    host must be github.com, or one the person marked as GitHub Enterprise
    (``github_enterprise``). Any other host never gets it, nor does a hosted
    service that is never GitHub (gitlab.com, bitbucket.org, ...) even if marked.
    """
    url = source.get("git_url") or ""
    if is_github_com(url):
        return ""
    if source.get("github_enterprise") is True and not never_github(url):
        from core.detections import github_auth

        # A GitHub App's token is for api.github.com alone.
        return github_auth.ENTERPRISE_REFUSED if github_auth.app_mode() else ""
    return GITHUB_ONLY


_DEPLOY_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")


def deploy_subdirectory_refused(source: Dict[str, Any]) -> str:
    """Why this target's subdirectory may not go into a deploy PR's file path;
    '' when it may.

    The path is sent to the Git host with the token, so a ``..`` segment would
    write outside the target's repo. One leading and one trailing slash are
    trimmed; every segment must be non-empty, not ``.`` or ``..``, and made of
    letters, digits, ``.``, ``_`` and ``-``.
    """
    sub = str(source.get("subdirectory") or "")
    if sub.startswith("/"):
        sub = sub[1:]
    if sub.endswith("/"):
        sub = sub[:-1]
    if not sub:
        return ""
    for seg in sub.split("/"):
        if seg in (".", "..") or not _DEPLOY_SEGMENT.fullmatch(seg):
            return (
                f"subdirectory {source.get('subdirectory')!r} is not allowed: use "
                "folder names of letters, digits, '.', '_' and '-' separated by '/', "
                "with no '..'"
            )
    return ""


def _deploy_target_of(sources: List[Dict[str, Any]], fmt: str) -> Optional[Dict]:
    return next(
        (
            s
            for s in sources
            if s.get("deploy_target")
            and s.get("type") == "git"
            and s.get("format") == fmt
            and not is_vendor_repo(s.get("git_url", ""))
        ),
        None,
    )


def _read_sources_file(path: Path) -> List[Dict[str, Any]]:
    """Read and validate the ``sources`` list from ``path``; raises FileNotFoundError
    when absent, OSError when unreadable, or ValueError on invalid JSON/shape."""
    with open(path, "r") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("detection sources config must be a JSON object")
    sources = data.get("sources")
    if not isinstance(sources, list) or not all(isinstance(s, dict) for s in sources):
        raise ValueError("detection sources config 'sources' must be a list of objects")
    return sources


def read_deploy_target(fmt: str) -> Optional[Dict[str, Any]]:
    """The ``fmt`` deploy target as saved, without the service's rescan; raises
    when the file is unreadable."""
    try:
        return _deploy_target_of(_read_sources_file(vigil_path(_CONFIG_FILENAME)), fmt)
    except FileNotFoundError:
        return None


def read_saved_sources() -> List[Dict[str, Any]]:
    """The repository sources as last saved, without a rescan (not the overlay,
    which is Vigil's own directory); raises when the file is unreadable."""
    try:
        sources = _read_sources_file(vigil_path(_CONFIG_FILENAME))
    except FileNotFoundError:
        return []
    return [s for s in sources if s.get("id") != OVERLAY_ID]


_MISSING_DIR = "Rules directory missing or outside the source"


def _https_github(url: str) -> str:
    """A github.com ssh, scp, git or http URL in https form; any other URL as it is."""
    m = _GITHUB_URL_RE.match((url or "").strip())
    if not m:
        return url
    path = m.group("path").removesuffix(".git")
    return f"https://github.com/{path}.git"


def _local_head(path: str) -> Optional[str]:
    """The commit a clone on disk has checked out, read locally; None without one.

    No network, and a minimal environment rather than the process's: only what
    git needs to run, with no system or user config.
    """
    if not Path(path, ".git").exists():
        return None
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),  # noqa: ENV001
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
    }
    try:
        result = subprocess.run(
            ["git", "-c", f"safe.directory={path}", "-C", path, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    sha = result.stdout.strip()
    return (
        sha
        if result.returncode == 0 and re.fullmatch(r"[0-9a-f]{40,64}", sha)
        else None
    )


def _seed_health(sources: List[Dict[str, Any]]) -> None:
    """A record for each ready or failed source that has none yet (a source
    settled before Integration Health existed); existing records stay."""
    from core.integrations import health

    health.seed(
        {
            f"{health.DETECTION_PREFIX}{s['id']}": (
                s["status"] == "ready",
                _MISSING_DIR,
                "config",
            )
            for s in sources
            if s.get("id") != OVERLAY_ID and s.get("status") in ("ready", "error")
        }
    )


def _record_health(
    source: Dict[str, Any], error: Optional[BaseException] = None
) -> None:
    """Write a source's status to its Integration Health record: ready is a
    success, error a failure, not_cloned no attempt yet."""
    if source.get("id") == OVERLAY_ID:
        return
    from core.federation.error_kind import classify_failure
    from core.integrations import health

    source_id = f"{health.DETECTION_PREFIX}{source['id']}"
    status = source.get("status")
    if status == "ready":
        health.record_collected(source_id)
    elif status == "error":
        if error is None:
            health.record_failed(source_id, _MISSING_DIR, "config")
        else:
            # The class name only: a git error can quote the URL.
            health.record_failed(
                source_id,
                f"Sync failed ({type(error).__name__})",
                classify_failure(error),
            )
    elif status == "not_cloned":
        health.reset(source_id)


class DetectionRulesService:
    """Service for managing detection rule sources."""

    def __init__(self):
        self.config_path = vigil_path(_CONFIG_FILENAME)
        self.base_dir = _safe_home() / "security-detections"
        self.sources: List[Dict[str, Any]] = []
        self.config_error: Optional[str] = None
        self._overlay_removed = False
        self._load_config()

    def _ensure_config_readable(self) -> None:
        """Refuse writes while the sources file is unreadable so we never overwrite it."""
        if self.config_error:
            raise OSError(
                f"Refusing to save detection sources config while "
                f"{self.config_path} is unreadable ({self.config_error})"
            )

    def _load_config(self):
        """Load sources from config, rescanning them against disk; seed only when missing."""
        try:
            sources = _read_sources_file(self.config_path)
        except FileNotFoundError:
            self.config_error = None
            logger.info("No detection sources config found, seeding defaults")
            self._seed_defaults()
            return
        except (OSError, ValueError) as e:
            self.config_error = f"{type(e).__name__}: {e}"
            logger.error(
                f"Error loading detection sources config {self.config_path}: {e}; "
                "keeping last good sources and refusing saves until readable"
            )
            return

        self.config_error = None
        self.sources = sources
        logger.info(f"Loaded {len(self.sources)} detection rule sources from config")
        # Both run on every construction, in the API workers and the
        # daemon alike: each writes only when something moved.
        if self._as_libraries() | self._clear_stray_targets():
            try:
                self._save_config()
            except OSError as e:
                logger.error(f"Error saving detection sources config: {e}")
        # Outside the try: a rescan failure must not fall through to
        # _seed_defaults, which would overwrite the user's sources.
        # The saved status is a snapshot from whenever the file was last
        # written; repos cloned since then (#968) only show up if we look.
        self.rescan_sources()

    def _as_libraries(self) -> bool:
        """Make each git source saved before rule libraries existed a library.

        A git entry with no ``commit`` key gets the commit its clone has checked
        out (None when never cloned), an empty ``ref``, and a github.com ssh URL
        in https form. Its id and local_path stay, so its rules keep their keys.
        True when an entry changed; a second run changes nothing.
        """
        changed = False
        for source in self.sources:
            if source.get("type") != "git" or "commit" in source:
                continue
            source["git_url"] = _https_github(source.get("git_url") or "")
            source["ref"] = ""
            source["commit"] = _local_head(source.get("local_path") or "")
            source.setdefault("imported_by", None)
            source.setdefault("imported_at", None)
            changed = True
            logger.info(
                "Detection source %r is a rule library at %s",
                source.get("name"),
                source["commit"],
            )
        return changed

    def reload(self):
        """Re-read the config file and rescan every source against disk."""
        self._load_config()

    def refresh(self) -> None:
        """Re-read the sources as saved, before a change is made and saved.

        This instance may be long-lived (the API's) while another process, a
        worker or an /mcp call, saved a library since; writing the older list
        would drop it. An unreadable file keeps what this instance holds and
        marks the config unreadable so saves are refused.
        """
        try:
            sources = _read_sources_file(self.config_path)
        except FileNotFoundError:
            return
        except (OSError, ValueError) as e:
            self.config_error = f"{type(e).__name__}: {e}"
            logger.error(
                f"Error refreshing detection sources config {self.config_path}: {e}; "
                "keeping last good sources and refusing saves until readable"
            )
            return
        self.config_error = None
        self.sources = sources

    def rescan_sources(self):
        """Re-derive status and rule_count for every source from what is on disk."""
        if self.config_error:
            return
        changed = False
        for source in self.sources:
            local_path = source.get("local_path")
            if not local_path:
                continue
            local_dir = Path(local_path)
            if local_dir.exists():
                try:
                    count = self._count_rules(
                        local_dir,
                        source.get("format", "auto"),
                        source.get("subdirectory", ""),
                    )
                    status = "ready"
                except ValueError:
                    # A stored subdirectory that leaves the source is not scanned.
                    status, count = "error", 0
            else:
                # A git source can still be cloned; a local path that vanished cannot.
                status = "not_cloned" if source.get("type") == "git" else "error"
                count = 0
            if status == source.get("status") and count == source.get("rule_count"):
                continue
            logger.info(
                f"Rescanned {source.get('name')}: {source.get('status')} -> {status}"
                f" ({count} rules)"
            )
            if status == "ready" and source.get("status") != "ready":
                source["last_updated"] = datetime.now().isoformat()
            moved = status != source.get("status")
            source["status"], source["rule_count"] = status, count
            if moved:
                _record_health(source)
            changed = True
        # Only write when something moved: this runs on every construction, and
        # the service is built in more than one process.
        if changed and not self.config_error:
            try:
                self._save_config()
            except OSError as e:
                logger.error(f"Error saving detection sources config: {e}")
        _seed_health(self.sources)

    def _seed_defaults(self):
        """Seed default sources based on existing repos on disk."""
        self.sources = []
        for default in DEFAULT_SOURCES:
            clone_dir = self.base_dir / default["clone_name"]
            source = {
                "id": default["id"],
                "name": default["name"],
                "type": default["type"],
                "git_url": default["git_url"],
                "format": default["format"],
                "subdirectory": default.get("subdirectory", ""),
                "story_subdirectory": default.get("story_subdirectory", ""),
                "clone_name": default["clone_name"],
                "local_path": str(clone_dir),
                "rule_count": 0,
                "last_updated": None,
                "status": "unknown",
            }

            # Check if repo already exists on disk
            if clone_dir.exists():
                source["status"] = "ready"
                source["rule_count"] = self._count_rules(
                    clone_dir, default["format"], default.get("subdirectory", "")
                )
                source["last_updated"] = datetime.now().isoformat()
                logger.info(
                    f"Found existing repo: {default['name']} ({source['rule_count']} rules)"
                )
            else:
                source["status"] = "not_cloned"
                logger.info(f"Default source not yet cloned: {default['name']}")

            self.sources.append(source)

        self._as_libraries()
        try:
            self._save_config()
        except OSError as e:
            logger.error(f"Error saving seeded detection sources config: {e}")

    def _save_config(self, strict: bool = False):
        """Atomically write the sources; refuses to overwrite an unreadable file."""
        # Always refuse when unreadable, even with strict=False, so callers
        # never report success or write audit entries for a refused save.
        self._ensure_config_readable()
        # Check the actual write target (vigil_path() without fallback to legacy
        # ~/.deeptempo) so a corrupt file at the write target is never overwritten.
        write_target = vigil_path() / _CONFIG_FILENAME
        existing_mode: Optional[int] = None
        try:
            saved: Optional[List[Dict[str, Any]]] = _read_sources_file(write_target)
            try:
                existing_mode = stat.S_IMODE(os.stat(write_target).st_mode)
            except OSError:
                pass
        except FileNotFoundError:
            if self.config_path != write_target:
                try:
                    saved = _read_sources_file(self.config_path)
                except FileNotFoundError:
                    saved = None
                except (OSError, ValueError) as e:
                    self.config_error = f"{type(e).__name__}: {e}"
                    logger.error(
                        f"Error reading detection sources config {self.config_path} before save: {e}"
                    )
                    self._ensure_config_readable()
                    return
            else:
                saved = None
        except (OSError, ValueError) as e:
            self.config_error = f"{type(e).__name__}: {e}"
            logger.error(
                f"Error reading detection sources config {write_target} before save: {e}"
            )
            self._ensure_config_readable()
            return
        # Resolved here, not in __init__: write=True creates the directory, and
        # this service is constructed on the API startup path (#695).
        self._keep_overlay(saved)
        self._clear_stray_targets()
        payload = json.dumps({"sources": self.sources, "version": 1}, indent=2)
        try:
            target = vigil_path(_CONFIG_FILENAME, write=True)
            fd, tmp = tempfile.mkstemp(
                dir=target.parent, prefix=f".{target.name}.", suffix=".tmp"
            )
            try:
                with os.fdopen(fd, "w") as f:
                    f.write(payload)
                    f.flush()
                    os.fsync(f.fileno())
                if existing_mode is not None:
                    os.chmod(tmp, existing_mode)
                os.replace(tmp, target)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            self.config_path = target
        except Exception as e:
            if strict:
                raise
            logger.error(f"Error saving detection sources config: {e}")

    def _clear_stray_targets(self) -> bool:
        """Keep the deploy_target flag only on the target each format honours.

        A hand-edited file can flag a second repo of one format (or a vendor
        repo, or a format that can't be deployed). Left in place, turning the
        honoured target off would silently promote the next flagged one, with no
        confirm and no audit; cleared, a source becomes a target only through
        set_deploy_target or add_source. True when a flag was cleared.
        """
        honoured = {
            target["id"]
            for fmt in DEPLOY_FORMATS
            if (target := _deploy_target_of(self.sources, fmt)) is not None
        }
        cleared = False
        for source in self.sources:
            if source.get("deploy_target") and source.get("id") not in honoured:
                source["deploy_target"] = False
                cleared = True
                logger.warning(
                    "Cleared deploy_target on %r (%s): not the %s target Vigil honours",
                    source.get("name"),
                    source.get("id"),
                    source.get("format"),
                )
        return cleared

    def _keep_overlay(self, saved: Optional[List[Dict[str, Any]]] = None):
        """Carry over the overlay source another instance saved since this one loaded.

        The agent's save creates it out of band; a long-lived instance writing
        its older list would drop it, and the next sync would turn its rules off.
        """
        if (
            self._overlay_removed
            or self.get_source(OVERLAY_ID) is not None
            or not saved
        ):
            return
        self.sources.extend(s for s in saved if s.get("id") == OVERLAY_ID)

    @staticmethod
    def _under(base: str, rel: str = "") -> str:
        """Real path of ``rel`` under ``base``; ValueError if it leaves ``base``.

        The check stays inline so every caller gets a path that is known to
        be contained, whatever the source of ``rel``.
        """
        root = os.path.realpath(base)
        full = os.path.realpath(os.path.join(root, rel))
        if full == root:
            return root
        if not full.startswith(root + os.sep):
            raise ValueError(f"Path must stay inside {base}: {rel}")
        return full

    def _local_roots(self) -> List[str]:
        extra = get_settings().vigil_detection_local_roots
        return [str(_safe_home())] + [r for r in extra.split(os.pathsep) if r]

    def _local_root(self, path: str) -> str:
        """Real path of a local source directory, which must sit under an allowed root."""
        for root in self._local_roots():
            try:
                return self._under(root, os.path.expanduser(path))
            except ValueError:
                continue
        raise ValueError(
            f"Local path must be under your home directory or a root listed in "
            f"{LOCAL_ROOTS_ENV}: {path}"
        )

    def _count_rules(self, base_path: Path, fmt: str, subdirectory: str = "") -> int:
        """Count rule files in a directory by format."""
        target = Path(self._under(str(base_path), subdirectory))
        if not target.exists():
            return 0

        # The readers' own walk: .git skipped, each file once, the same
        # suffixes the inventory reads. A count is a status read: an
        # unreadable directory counts nothing rather than raising.
        try:
            return len(rule_files(target, fmt))
        except OSError as exc:
            logger.warning("Could not count rules under %s: %s", target, exc)
            return 0

    def _contained(self, source: Dict, rel: str) -> Optional[str]:
        """``rel`` under the source's clone path, or None (logged) when a stored
        value leaves it: ``..``, an absolute path or a symlink out."""
        try:
            return self._under(source["local_path"], rel or "")
        except ValueError as e:
            logger.warning("Ignoring source %r: %s", source.get("name"), e)
            return None

    def _get_rules_path(self, source: Dict) -> Optional[str]:
        """The rules path for a source (base + subdirectory); None if it leaves the source."""
        return self._contained(source, source.get("subdirectory", ""))

    def _get_story_path(self, source: Dict) -> Optional[str]:
        """The story path for a source (Splunk only); None if none or it leaves the source."""
        story_sub = source.get("story_subdirectory", "")
        return self._contained(source, story_sub) if story_sub else None

    # --- Public API ---

    def list_sources(self) -> List[Dict[str, Any]]:
        """Return all registered rule sources with metadata."""
        return self.sources

    def overlay_source(self) -> Dict[str, Any]:
        """Vigil's overlay source, created under the State Directory on first use.

        Not added through add_source: VIGIL_DIR may sit outside every allowed
        local root, and the overlay is Vigil's own directory, not a user's path.
        """
        self.refresh()
        self._ensure_config_readable()
        root = vigil_path("detections", OVERLAY_ID, write=True)
        root.mkdir(exist_ok=True)
        prev_sources = [dict(s) for s in self.sources]
        source = self.get_source(OVERLAY_ID)
        if source is None:
            source = {
                "id": OVERLAY_ID,
                "name": "Vigil overlay",
                "type": "local",
                "git_url": "",
                "format": "auto",
                "subdirectory": "",
                "story_subdirectory": "",
                "clone_name": OVERLAY_ID,
                "local_path": str(root),
                "rule_count": 0,
                "last_updated": None,
                "status": "ready",
            }
            self.sources.append(source)
        source["local_path"] = str(root)
        source["rule_count"] = self._count_rules(root, "auto")
        source["last_updated"] = datetime.now().isoformat()
        source["status"] = "ready"
        try:
            self._save_config()
        except OSError:
            self.sources = prev_sources
            raise
        return source

    def get_source(self, source_id: str) -> Optional[Dict[str, Any]]:
        """Get a single source by ID."""
        for source in self.sources:
            if source["id"] == source_id:
                return source
        return None

    def _rules_dir_key(self, local_path: str, subdirectory: str) -> str:
        """Resolved rules directory: a source's identity together with its format."""
        return self._under(local_path, subdirectory)

    def _find_existing(
        self, local_path: str, subdirectory: str, format: str
    ) -> Optional[Dict[str, Any]]:
        key = self._rules_dir_key(local_path, subdirectory)
        for source in self.sources:
            if source["format"] != format:
                continue
            if (
                self._rules_dir_key(
                    source["local_path"], source.get("subdirectory", "")
                )
                == key
            ):
                return source
        return None

    def add_source(
        self,
        name: str,
        source_type: str,
        format: str,
        url: Optional[str] = None,
        path: Optional[str] = None,
        subdirectory: str = "",
        story_subdirectory: str = "",
        deploy_target: bool = False,
        github_enterprise: bool = False,
    ) -> Dict[str, Any]:
        """
        Add a new detection rule source.

        A git repo is not added here: it is imported as a rule library
        (``core.detections.rule_libraries``), at a commit someone read.

        Args:
            name: Display name for the source
            source_type: 'local'
            format: 'sigma', 'splunk', 'elastic', 'kql', 'wazuh', 'falco', 'tetragon', 'seclang' or 'auto'
            url: Unused; kept for the request shape
            path: Local directory path
            subdirectory: Subdirectory within the path containing rules
            story_subdirectory: Subdirectory for Splunk stories (optional)
            deploy_target: Refused: only a git library can be a deploy target
            github_enterprise: Recorded with deploy_target
        """
        source_id = str(uuid.uuid4())[:8]
        self.refresh()
        self._ensure_config_readable()

        if source_type == "git":
            raise ValueError(
                "A git repo is imported, not added: use Import rules to read it "
                "and pick its rules (POST /api/detection-rules/libraries/read)"
            )
        if source_type != "local":
            raise ValueError(f"Invalid source type: {source_type}")
        if not path:
            raise ValueError("Path is required for type 'local'")
        local_path = self._local_root(path)
        clone_name = Path(local_path).name

        # Reject subdirectories that climb out of the source before they are stored.
        self._under(local_path, subdirectory)
        self._under(local_path, story_subdirectory)

        # Idempotent on (resolved rules directory, format): re-registering the same
        # directory refreshes the existing entry instead of appending a duplicate.
        existing = self._find_existing(local_path, subdirectory, format)
        if deploy_target:
            self._check_deploy_target(
                {
                    **(
                        existing
                        or {"type": source_type, "format": format, "git_url": url}
                    ),
                    "subdirectory": subdirectory,
                    "github_enterprise": bool(github_enterprise),
                }
            )
        if existing is not None:
            if not Path(local_path).exists():
                raise ValueError(f"Local path does not exist: {local_path}")
            prev_sources = [dict(s) for s in self.sources]
            existing["rule_count"] = self._count_rules(
                Path(local_path), format, subdirectory
            )
            existing["last_updated"] = datetime.now().isoformat()
            existing["status"] = "ready"
            if deploy_target:
                existing["deploy_target"] = True
                existing["github_enterprise"] = bool(github_enterprise)
            try:
                self._save_config()
            except OSError:
                self.sources = prev_sources
                raise
            logger.info(
                f"Source already registered as {existing['name']!r} "
                f"({existing['id']}); not adding {name!r} again"
            )
            return existing

        source = {
            "id": source_id,
            "name": name,
            "type": source_type,
            "git_url": url or "",
            "format": format,
            "subdirectory": subdirectory,
            "story_subdirectory": story_subdirectory,
            "clone_name": clone_name,
            "local_path": local_path,
            "rule_count": 0,
            "last_updated": None,
            "status": "unknown",
            "deploy_target": bool(deploy_target),
            "github_enterprise": bool(github_enterprise),
        }

        local_dir = Path(local_path)
        if not local_dir.exists():
            raise ValueError(f"Local path does not exist: {local_path}")
        source["status"] = "ready"
        source["rule_count"] = self._count_rules(local_dir, format, subdirectory)
        source["last_updated"] = datetime.now().isoformat()

        prev_sources = [dict(s) for s in self.sources]
        self.sources.append(source)
        try:
            self._save_config()
        except OSError:
            self.sources = prev_sources
            raise
        _record_health(source)
        logger.info(f"Added source: {name} ({source['rule_count']} rules)")
        return source

    def remove_source(self, source_id: str, delete_files: bool = False) -> bool:
        """Remove a rule source by ID."""
        self.refresh()
        self._ensure_config_readable()
        source = self.get_source(source_id)
        if not source:
            return False

        prev_sources = [dict(s) for s in self.sources]
        prev_overlay_removed = self._overlay_removed
        self.sources = [s for s in self.sources if s["id"] != source_id]
        self._overlay_removed = self._overlay_removed or source_id == OVERLAY_ID
        try:
            self._save_config()
        except OSError:
            self.sources = prev_sources
            self._overlay_removed = prev_overlay_removed
            raise

        if delete_files and source["type"] == "git":
            import shutil

            try:
                clone_dir = Path(self._under(str(self.base_dir), source["local_path"]))
            except ValueError:
                logger.error(
                    f"Refusing to delete {source['local_path']}: outside {self.base_dir}"
                )
                clone_dir = None
            if clone_dir and clone_dir.exists():
                try:
                    shutil.rmtree(clone_dir)
                    logger.info(f"Deleted cloned directory: {clone_dir}")
                except Exception as e:
                    logger.error(f"Failed to delete {clone_dir}: {e}")

        logger.info(f"Removed source: {source['name']}")
        return True

    def _check_deploy_target(self, source: Dict[str, Any]) -> None:
        """Raise unless ``source`` may be its format's deploy target."""
        fmt = source.get("format")
        if source.get("type") != "git" or fmt not in DEPLOY_FORMATS:
            raise ValueError(
                "Only a git source whose format is "
                + ", ".join(DEPLOY_FORMATS[:-1])
                + f" or {DEPLOY_FORMATS[-1]} can be a deploy target"
            )
        if is_vendor_repo(source.get("git_url", "")):
            raise ValueError(
                f"{source.get('git_url')} is a vendor's public repo; a deploy target "
                "must be your own repo, since Vigil opens pull requests into it"
            )
        refused = deploy_host_refused(source) or deploy_subdirectory_refused(source)
        if refused:
            raise ValueError(refused)
        other = self.deploy_target(fmt)
        if other is not None and other.get("id") != source.get("id"):
            raise ValueError(
                f"{other['name']!r} is already the {fmt} deploy target; clear it first"
            )

    def set_deploy_target(
        self, source_id: str, on: bool, github_enterprise: Optional[bool] = None
    ) -> Dict[str, Any]:
        """Set or clear the source's deploy_target flag (at most one per format).

        ``github_enterprise``, when given with ``on``, records whether the person
        says the repo's non-github.com host is GitHub Enterprise.
        """
        self.refresh()
        self._ensure_config_readable()
        source = self.get_source(source_id)
        if not source:
            raise LookupError(f"Source not found: {source_id}")
        marked = (
            {}
            if github_enterprise is None
            else {"github_enterprise": bool(github_enterprise)}
        )
        prev_sources = [dict(s) for s in self.sources]
        if on:
            self._check_deploy_target({**source, **marked})
            source.update(marked)
        source["deploy_target"] = bool(on)
        try:
            self._save_config()
        except OSError:
            self.sources = prev_sources
            raise
        logger.info(f"Deploy target {'set' if on else 'cleared'}: {source['name']}")
        return source

    def deploy_target(self, fmt: str) -> Optional[Dict[str, Any]]:
        """The git source marked to receive Vigil's live ``fmt`` rules, if any."""
        return _deploy_target_of(self.sources, fmt)

    def update_source(
        self, source_id: str, who: Optional[tuple] = None
    ) -> Dict[str, Any]:
        """Update a single source: a library takes its repo whole at the commit
        read now; a local source is rescanned."""
        self.refresh()
        self._ensure_config_readable()
        source = self.get_source(source_id)
        if not source:
            raise LookupError(f"Source not found: {source_id}")

        if source["type"] == "git":
            from core.detections import rule_libraries

            try:
                return rule_libraries.take_whole(self, source, who)
            except Exception as e:
                # The saved status is left alone; the failed sync is health.
                _record_health({**source, "status": "error"}, e)
                raise

        # Rescan rule count
        prev_sources = [dict(s) for s in self.sources]
        source["rule_count"] = self._count_rules(
            Path(source["local_path"]), source["format"], source.get("subdirectory", "")
        )
        source["last_updated"] = datetime.now().isoformat()
        source["status"] = "ready"
        try:
            self._save_config()
        except OSError:
            self.sources = prev_sources
            raise
        _record_health(source)
        logger.info(f"Updated source: {source['name']} ({source['rule_count']} rules)")
        return source

    def update_all(self, who: Optional[tuple] = None) -> List[Dict[str, Any]]:
        """Update all sources, one after another: the reader clones at most two
        repos at once, so libraries are not taken in parallel. One that fails
        is a row with its error; the rest still update."""
        results = []
        for source in list(self.sources):
            try:
                updated = self.update_source(source["id"], who)
                results.append(
                    {
                        "id": source["id"],
                        "name": source["name"],
                        "success": True,
                        "rule_count": updated["rule_count"],
                    }
                )
            except Exception as e:
                results.append(
                    {
                        "id": source["id"],
                        "name": source["name"],
                        "success": False,
                        "error": str(e),
                    }
                )
                logger.error(f"Failed to update {source['name']}: {e}")
        return results

    def get_stats(self) -> Dict[str, Any]:
        """Get aggregate detection rule statistics."""
        total = 0
        by_format = defaultdict(int)
        by_source = []

        for source in self.sources:
            count = source.get("rule_count", 0)
            total += count
            by_format[source["format"]] += count
            by_source.append(
                {
                    "name": source["name"],
                    "format": source["format"],
                    "count": count,
                    "status": source.get("status", "unknown"),
                }
            )

        return {
            "total_rules": total,
            "sources_count": len(self.sources),
            "by_format": dict(by_format),
            "sources": by_source,
        }

    def get_mcp_env_vars(self) -> Dict[str, str]:
        """
        Build environment variable dict for Security-Detections-MCP.

        Combines multiple paths per format with commas, matching the MCP server's
        expected SIGMA_PATHS, SPLUNK_PATHS, ELASTIC_PATHS, KQL_PATHS, STORY_PATHS format.
        """
        return self._mcp_env_vars(self.sources)

    def saved_mcp_env_vars(self) -> Dict[str, str]:
        """``get_mcp_env_vars`` over the sources as last saved, not as loaded.

        Another process may have fetched the rules since this one loaded them:
        the API runs more than one worker, and each holds its own copy. Reads
        the file without rescanning, so it is cheap enough for a status poll.
        Empty when no source has rules on disk.
        """
        try:
            sources = _read_sources_file(self.config_path)
        except (OSError, ValueError):
            sources = self.sources
        return self._mcp_env_vars(sources)

    def _mcp_env_vars(self, sources: List[Dict[str, Any]]) -> Dict[str, str]:
        paths_by_format: Dict[str, List[str]] = defaultdict(list)
        story_paths: List[str] = []

        for source in sources:
            if source.get("status") != "ready":
                continue

            rules_path = self._get_rules_path(source)
            if rules_path and Path(rules_path).exists():
                fmt = source["format"]
                if fmt in FORMAT_ENV_VARS:
                    paths_by_format[fmt].append(rules_path)

            # Collect story paths (Splunk)
            story_path = self._get_story_path(source)
            if story_path and Path(story_path).exists():
                story_paths.append(story_path)

        env_vars = {}
        for fmt, env_var in FORMAT_ENV_VARS.items():
            if paths_by_format[fmt]:
                env_vars[env_var] = ",".join(paths_by_format[fmt])

        if story_paths:
            env_vars["STORY_PATHS"] = ",".join(story_paths)

        return env_vars


# Global singleton
