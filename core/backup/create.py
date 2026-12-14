"""Create one encrypted restic snapshot and verify it before returning.

The database dump is ``pg_dump -Fc`` under a ``pg_export_snapshot()`` id, so
the manifest's row counts describe that dump. A second run exits without
queueing when the session advisory lock is already held.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping

import psycopg2
from psycopg2 import sql

from core.audit.retention import UNSET_MESSAGE, list_text, outside_path, read_ids
from core.backup.connection import backup_database_config
from core.config import REPO_ROOT, get_settings, vigil_path
from core.intent import intent_file
from core.secrets import get_secret
from core.storage.connection import DatabaseConfig
from core.version import __version__

logger = logging.getLogger(__name__)

# Session lock, distinct from services/api/routers/auth.py _BOOTSTRAP_LOCK.
LOCK_CLASSID = 1287
LOCK_OBJID = 1
SKIPPED_MESSAGE = "skipped: a backup is already running"

# The wrapping key (JWT_SECRET_KEY) is kept out of the snapshot's copy of .env and
# written as a second snapshot in the same repository (#4181): tagged
# ``wrapping-key`` and ``main-<id>`` of the snapshot it pairs with.
WRAPPING_TAG = "wrapping-key"
PAIR_PREFIX = "main-"
WRAPPING_FILE = "vigil-wrapping-key"
_JWT_ENV_LINE = re.compile(r"^(\s*(?:export\s+)?JWT_SECRET_KEY\s*=)(.*)$")

PRE_RESTORE_PREFIX = ".vigil-pre-restore-"
STAGE_PREFIX = ".vigil-restore-stage-"
_RESTORE_ARTIFACT_PREFIXES = (PRE_RESTORE_PREFIX, STAGE_PREFIX)
_RESTORE_ARTIFACTS = tuple(f"{prefix}*" for prefix in _RESTORE_ARTIFACT_PREFIXES)

_ORDINARY_TABLES = """
SELECT n.nspname, c.relname
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind = 'r'
  AND n.nspname <> 'pg_catalog'
  AND n.nspname <> 'information_schema'
  AND n.nspname NOT LIKE 'pg_toast%%'
ORDER BY 1, 2
"""


class BackupError(Exception):
    """The run did not produce a verified snapshot."""


class BackupSkipped(BackupError):
    def __init__(self) -> None:
        super().__init__(SKIPPED_MESSAGE)


@dataclass(frozen=True)
class Location:
    name: str
    status: str
    reason: str | None = None
    path: str | None = None

    def as_dict(self) -> dict[str, str]:
        item = {"name": self.name, "status": self.status}
        if self.reason:
            item["reason"] = self.reason
        if self.path:
            item["path"] = self.path
        return item


def create_snapshot(
    *,
    repo: str,
    passphrase_file: str,
    bifrost_data: str | None,
    kind: str = "manual",
    tags: tuple[str, ...] = (),
    extra_env: Mapping[str, str] | None = None,
    version: str | None = None,
    taken_by: str | None = None,
) -> str:
    """``version`` is what the manifest records; default is the running code's.

    ``taken_by`` is this image, set only for a pre-upgrade point.
    """
    passphrase = Path(passphrase_file)
    if not passphrase.is_file():
        raise BackupError(f"passphrase file not found: {passphrase_file}")
    _require_tool("restic")
    _require_tool("pg_dump")
    _require_tool("pg_restore")
    _require_erasure_list()

    cfg = backup_database_config()
    priority = _priority_prefix()
    lock = _connect(cfg, autocommit=True)
    try:
        if not _try_lock(lock):
            raise BackupSkipped()
        _require_pg_dump_version(lock, priority)
        _ensure_repo(repo, passphrase, priority, extra_env)
        with tempfile.TemporaryDirectory(prefix="vigil-backup-") as raw:
            staging = Path(raw)
            dump_path = staging / "db.dump"
            snap_conn = _connect(cfg, autocommit=False)
            try:
                # The exported snapshot is valid only until this transaction ends.
                snapshot_id, counts = _export_and_count(snap_conn)
                _pg_dump(cfg, snapshot_id, dump_path, priority)
            finally:
                snap_conn.close()
            locations = _locations(staging, bifrost_data)
            manifest_path = staging / "manifest.json"
            _write_manifest(manifest_path, locations, counts, kind, version, taken_by)
            erasure_path = staging / "erased-principals.txt"
            erasure_path.write_text(list_text(), encoding="utf-8")
            paths = [str(manifest_path), str(erasure_path)]
            paths.extend(loc.path for loc in locations if loc.path)
            snap = _restic_backup(repo, passphrase, paths, priority, tags, extra_env)
            try:
                _verify(
                    repo,
                    passphrase,
                    snap,
                    dump_path,
                    manifest_path,
                    locations,
                    priority,
                    extra_env,
                )
            except BackupError as exc:
                # restic tag rewrites the snapshot id, so the tag is set on
                # backup and a failed verify removes that snapshot instead.
                detail = _forget_snapshot(repo, passphrase, snap, priority, extra_env)
                if detail:
                    raise BackupError(
                        f"{exc}; failed to remove snapshot {snap}: {detail}"
                    ) from exc
                raise
            _write_wrapping_key(repo, passphrase, snap, priority, extra_env)
            return snap
    finally:
        lock.close()


def _require_erasure_list() -> None:
    """A snapshot never carries a silently empty list: restoring it would bring
    erased people back. A missing file in a readable location is an empty list."""
    path = outside_path()
    if path is None:
        raise BackupError(UNSET_MESSAGE)
    try:
        if not path.parent.is_dir():
            raise OSError("no such directory")
        read_ids(path)
    except (OSError, UnicodeError) as exc:
        raise BackupError(f"the erasure list cannot be read: {path}: {exc}") from exc


_PG_ROOT = Path("/usr/lib/postgresql")
_PG_MIN_MAJOR = 16
# The client chosen for the server by _use_pg_client. Child processes see it
# via _child_env; resolving it must not execute the binary.
_pg_bindir: str | None = None


def _require_tool(name: str) -> None:
    # Which pg client runs is chosen once the server is known (_use_pg_client).
    if name in ("pg_dump", "pg_restore") and _pg_clients():
        return
    if shutil.which(name) is None:
        raise BackupError(f"{name} is not installed")


def _pg_clients() -> list[tuple[int, str]]:
    """(major, bindir) of each client >= 16 under /usr/lib/postgresql, oldest first.

    The image installs postgresql-client-16 and -19 there, off PATH. The
    directory name is the major, so nothing is executed to find it.
    """
    found: list[tuple[int, str]] = []
    if not _PG_ROOT.is_dir():
        return found
    for bindir in _PG_ROOT.glob("*/bin"):
        major_text = bindir.parent.name
        if not major_text.isdigit() or int(major_text) < _PG_MIN_MAJOR:
            continue
        if all(os.access(bindir / tool, os.X_OK) for tool in ("pg_dump", "pg_restore")):
            found.append((int(major_text), str(bindir)))
    return sorted(found)


def _use_pg_client(conn: psycopg2.extensions.connection) -> int:
    """Point pg_dump/pg_restore at the lowest installed client >= the server.

    A newer pg_restore can emit settings an older server rejects (19 into 16
    fails on transaction_timeout), and an older one cannot read a newer dump,
    so the client follows the server rather than being the newest. Without
    /usr/lib/postgresql, whatever ``which`` finds is used and
    ``_require_pg_dump_version`` still checks it on create. Returns the
    server major.
    """
    global _pg_bindir
    cur = conn.cursor()
    cur.execute("SELECT current_setting('server_version_num')")
    server_major = int(cur.fetchone()[0]) // 10000
    clients = _pg_clients()
    _pg_bindir = None
    if not clients:
        return server_major
    fitting = [item for item in clients if item[0] >= server_major]
    if not fitting:
        raise BackupError(
            f"no Postgres client fits the server ({server_major}): "
            f"the newest installed is {clients[-1][0]}"
        )
    _pg_bindir = fitting[0][1]
    logger.info("postgres client for server %s: %s", server_major, _pg_bindir)
    return server_major


def _pg_major(text: str) -> int | None:
    marker = "(PostgreSQL)"
    if marker not in text:
        return None
    head = text.split(marker, 1)[1].strip().split(".", 1)[0]
    if not head.isdigit():
        return None
    return int(head)


def _priority_prefix() -> list[str]:
    prefix: list[str] = []
    if shutil.which("nice"):
        prefix.extend(["nice", "-n", "19"])
    ionice = shutil.which("ionice")
    if ionice is None:
        return prefix
    probe = subprocess.run([ionice, "-c", "3", "true"], capture_output=True)
    if probe.returncode == 0:
        prefix.extend([ionice, "-c", "3"])
    return prefix


def _connect(
    cfg: DatabaseConfig, *, autocommit: bool
) -> psycopg2.extensions.connection:
    try:
        conn = psycopg2.connect(_conninfo(cfg), password=cfg.password)
    except psycopg2.Error as exc:
        raise BackupError(f"database connection failed: {exc}") from exc
    conn.autocommit = autocommit
    return conn


def _conninfo(cfg: DatabaseConfig) -> str:
    parts = {
        "host": cfg.host,
        "port": str(cfg.port),
        "user": cfg.user,
        "dbname": cfg.database,
        "sslmode": cfg.ssl_mode,
    }
    parts.update(dict(cfg.extra_query))
    parts.setdefault("connect_timeout", "10")
    return " ".join(f"{key}={_conninfo_value(str(val))}" for key, val in parts.items())


def _conninfo_value(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _try_lock(conn: psycopg2.extensions.connection) -> bool:
    cur = conn.cursor()
    cur.execute("SELECT pg_try_advisory_lock(%s, %s)", (LOCK_CLASSID, LOCK_OBJID))
    row = cur.fetchone()
    return bool(row and row[0])


def _require_pg_dump_version(
    conn: psycopg2.extensions.connection, priority: list[str]
) -> None:
    server_major = _use_pg_client(conn)
    proc = _run(priority + ["pg_dump", "--version"], env=_child_env())
    text = proc.stdout
    major = _pg_major(text)
    if major is None:
        raise BackupError(f"could not read pg_dump version: {text.strip()}")
    if major < server_major:
        raise BackupError(f"pg_dump {major} is older than the server ({server_major})")


def _ensure_repo(
    repo: str,
    passphrase: Path,
    priority: list[str],
    extra_env: Mapping[str, str] | None = None,
) -> None:
    """Open the repository, or init it, before any dump is taken."""
    env = _restic_env(passphrase, extra_env)
    local = _local_repo(repo)
    if local is not None and (local / "config").is_file():
        _run(priority + ["restic", "-r", repo, "cat", "config"], env=env)
        return
    probe = _run(
        priority + ["restic", "-r", repo, "cat", "config"],
        env=env,
        check=False,
    )
    if probe.returncode == 0:
        return
    detail = _output(probe)
    if "wrong password" in detail.lower() or "no key found" in detail.lower():
        raise BackupError(detail)
    init = _run(priority + ["restic", "-r", repo, "init"], env=env, check=False)
    if init.returncode != 0:
        raise BackupError(_output(init) or detail)


def _local_repo(repo: str) -> Path | None:
    # Scheme-qualified targets (s3:, rest:) are passed through unchanged.
    if "://" in repo or (":" in repo and not repo.startswith("/")):
        return None
    return Path(repo)


def _export_and_count(
    conn: psycopg2.extensions.connection,
) -> tuple[str, dict[str, int]]:
    cur = conn.cursor()
    cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
    cur.execute("SHOW transaction_isolation")
    isolation = cur.fetchone()[0]
    if isolation != "repeatable read":
        raise BackupError(f"database snapshot isolation is {isolation}")
    cur.execute("SELECT pg_export_snapshot()")
    snapshot_id = cur.fetchone()[0]
    cur.execute(_ORDINARY_TABLES)
    tables = cur.fetchall()
    counts: dict[str, int] = {}
    for schema, table in tables:
        cur.execute(
            sql.SQL("SELECT count(*) FROM {}.{}").format(
                sql.Identifier(schema), sql.Identifier(table)
            )
        )
        counts[f"{schema}.{table}"] = int(cur.fetchone()[0])
    return snapshot_id, counts


def _pg_dump(
    cfg: DatabaseConfig, snapshot_id: str, dump_path: Path, priority: list[str]
) -> None:
    env = _child_env()
    env["PGPASSWORD"] = cfg.password
    proc = _run(
        priority
        + [
            "pg_dump",
            "--format=custom",
            f"--snapshot={snapshot_id}",
            "--no-password",
            "--file",
            str(dump_path),
            _conninfo(cfg),
        ],
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        raise BackupError(f"pg_dump failed: {_output(proc)}")
    if not dump_path.is_file():
        raise BackupError("pg_dump wrote no dump file")


def _locations(staging: Path, bifrost_data: str | None) -> list[Location]:
    settings = get_settings()
    locations = [
        Location("database", "included", path=str(staging / "db.dump")),
        _existing("state_directory", vigil_path(), staging, directory=True),
        _existing(
            "orchestrator_workdir",
            Path(settings.orchestrator_workdir),
            staging,
            directory=True,
        ),
        # Unset, skills sit in the State Directory and are copied with it.
        _skills(settings.vigil_skills_path or "", staging),
        _file_or_absent("intent", intent_file(), staging),
        _env(staging),
        _bifrost(staging, bifrost_data),
    ]
    return locations


def _existing(name: str, path: Path, staging: Path, *, directory: bool) -> Location:
    present = path.is_dir() if directory else path.exists()
    if present:
        return Location(name, "included", path=_stage(name, path, staging))
    return Location(name, "skipped", reason="absent")


def _skills(raw: str, staging: Path) -> Location:
    if not raw.strip():
        return Location("skills", "skipped", reason="unset")
    return _existing("skills", Path(raw), staging, directory=False)


def _file_or_absent(name: str, path: Path, staging: Path) -> Location:
    if path.is_file():
        return Location(name, "included", path=_stage(name, path, staging))
    return Location(name, "skipped", reason="absent")


def _stage(name: str, src: Path, staging: Path) -> str:
    """Copy a host input into staging; the manifest records the copy.

    restic's reads fail with EIO on host-created files over Docker Desktop's
    VirtioFS bind mounts while plain read() works (#4919), so restic only ever
    reads container-local copies. Restore places each location by its name.
    """
    dest = staging / name / src.name
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        if src.is_dir():
            _copy_tree(src, dest)
        else:
            _copy_file(src, dest)
    except OSError as exc:
        where = exc.filename or src
        raise BackupError(
            f"could not copy {name} for backup: {where}: {exc.strerror or exc}"
        ) from exc
    return str(dest)


def _copy_tree(src: Path, dest: Path) -> None:
    dest.mkdir(exist_ok=True)
    with os.scandir(src) as entries:
        for entry in sorted(entries, key=lambda e: e.name):
            if entry.name.startswith(_RESTORE_ARTIFACT_PREFIXES):
                continue
            target = dest / entry.name
            try:
                if entry.is_symlink():
                    os.symlink(os.readlink(entry.path), target)
                elif entry.is_dir(follow_symlinks=False):
                    _copy_tree(Path(entry.path), target)
                elif entry.is_file(follow_symlinks=False):
                    _copy_file(Path(entry.path), target)
                # Sockets and FIFOs are not data; restic would store them empty.
            except FileNotFoundError as exc:
                # Gone between listing and copying (a rotated log); a read
                # error on a file that is there still fails the backup.
                if os.fspath(exc.filename or "") != entry.path:
                    raise
    _keep_meta(src, dest)


def _copy_file(src: Path, dest: Path) -> None:
    # Plain read/write: shutil's copies use sendfile, untested over VirtioFS.
    with open(src, "rb") as fin, open(dest, "wb") as fout:
        while chunk := fin.read(1 << 20):
            fout.write(chunk)
    _keep_meta(src, dest)


def _keep_meta(src: Path, dest: Path) -> None:
    # Mode and times only: never ownership, which a non-root uid cannot set.
    st = os.stat(src)
    os.chmod(dest, st.st_mode & 0o7777)
    os.utime(dest, ns=(st.st_atime_ns, st.st_mtime_ns))


def _env(staging: Path) -> Location:
    """The repo-root .env without its JWT_SECRET_KEY line, staged as a copy."""
    src = REPO_ROOT / ".env"
    if not src.is_file():
        return Location("env", "skipped", reason="absent")
    dest = staging / "env" / ".env"
    dest.parent.mkdir(parents=True, exist_ok=True)
    kept = [
        line
        for line in src.read_text(
            encoding="utf-8", errors="surrogateescape"
        ).splitlines(keepends=True)
        if not _JWT_ENV_LINE.match(line.rstrip("\r\n"))
    ]
    dest.write_text("".join(kept), encoding="utf-8", errors="surrogateescape")
    os.chmod(dest, 0o600)
    return Location("env", "included", path=str(dest))


def _write_wrapping_key(
    repo: str,
    passphrase: Path,
    main_id: str,
    priority: list[str],
    extra_env: Mapping[str, str] | None,
) -> None:
    """The second snapshot, after the main one passed verification. The main
    snapshot restores without it, so a failure here is logged, not raised."""
    secret = get_secret("JWT_SECRET_KEY")
    if not secret:
        logger.warning("JWT_SECRET_KEY is not set here; no wrapping-key snapshot")
        return
    proc = subprocess.run(
        priority
        + ["restic", "-r", repo, "backup", "--stdin", "--stdin-filename", WRAPPING_FILE]
        + ["--tag", WRAPPING_TAG, "--tag", PAIR_PREFIX + main_id],
        env=_restic_env(passphrase, extra_env),
        input=secret,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        # restic stderr can echo credentials.
        logger.warning(
            "wrapping-key snapshot failed: %s",
            _scrub(_output(proc), (extra_env or {}).values()),
        )


def _bifrost(staging: Path, bifrost_data: str | None) -> Location:
    if bifrost_data is None:
        return Location("bifrost", "skipped", reason="unset")
    src = Path(bifrost_data)
    if not src.is_dir():
        return Location("bifrost", "skipped", reason="absent")
    dest = staging / "bifrost"
    _stage_bifrost(src, dest)
    return Location("bifrost", "included", path=str(dest))


def _stage_bifrost(src: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for path in sorted(src.rglob("*")):
        rel = path.relative_to(src)
        if _skip_bifrost(rel.name) or any(
            part.startswith(_RESTORE_ARTIFACT_PREFIXES) for part in rel.parts
        ):
            continue
        target = dest / rel
        if path.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif path.name.endswith(".db"):
            _sqlite_backup(path, target)
        elif path.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)


def _skip_bifrost(name: str) -> bool:
    return (
        name == "logs.db"
        or name.startswith("logs.db-")
        or name.endswith(".db-wal")
        or name.endswith(".db-shm")
    )


def _sqlite_backup(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    source = sqlite3.connect(src)
    try:
        target = sqlite3.connect(dest)
        try:
            source.backup(target)
        finally:
            target.close()
    except sqlite3.Error as exc:
        raise BackupError(f"sqlite backup of {src} failed: {exc}") from exc
    finally:
        source.close()


def _write_manifest(
    path: Path,
    locations: list[Location],
    counts: dict[str, int],
    kind: str,
    version: str | None = None,
    taken_by: str | None = None,
) -> None:
    payload = {
        # None means "the running code". An explicit string is the database
        # release, including when that string is not this image's version.
        "version": __version__ if version is None else version,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "kind": kind,
        "locations": [loc.as_dict() for loc in locations],
        "tables": counts,
    }
    if taken_by is not None:
        payload["taken_by"] = taken_by
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _verify(
    repo: str,
    passphrase: Path,
    snapshot_id: str,
    dump_path: Path,
    manifest_path: Path,
    locations: list[Location],
    priority: list[str],
    extra_env: Mapping[str, str] | None = None,
) -> None:
    env = _restic_env(passphrase, extra_env)
    _checked(priority + ["restic", "-r", repo, "check"], env=env, what="restic check")
    _checked(
        priority + ["restic", "-r", repo, "dump", "--archive", "tar", snapshot_id, "/"],
        env=env,
        what="restic dump",
        stdout=subprocess.DEVNULL,
    )
    _restore_list(repo, env, snapshot_id, dump_path, priority)
    raw = _checked(
        priority + ["restic", "-r", repo, "dump", snapshot_id, str(manifest_path)],
        env=env,
        what="manifest",
    )
    try:
        manifest = json.loads(raw.stdout)
    except json.JSONDecodeError as exc:
        raise BackupError(
            f"verification failed: manifest does not parse: {exc}"
        ) from exc
    named = {
        item["name"]
        for item in manifest.get("locations", [])
        if item.get("status") == "included"
    }
    expected = {loc.name for loc in locations if loc.status == "included"}
    if named != expected:
        raise BackupError(
            "verification failed: manifest locations "
            f"{sorted(named)} != {sorted(expected)}"
        )


def _restore_list(
    repo: str,
    env: dict[str, str],
    snapshot_id: str,
    dump_path: Path,
    priority: list[str],
) -> None:
    # Custom-format TOC sits at the end of the archive. A pipe makes pg_restore
    # stop early and SIGPIPE restic, which leaves the repository lock behind.
    with tempfile.TemporaryDirectory(prefix="vigil-backup-dump-") as raw:
        copy = Path(raw) / "db.dump"
        with copy.open("wb") as fh:
            dumped = subprocess.run(
                priority + ["restic", "-r", repo, "dump", snapshot_id, str(dump_path)],
                env=env,
                stdout=fh,
                stderr=subprocess.PIPE,
            )
        if dumped.returncode != 0:
            detail = dumped.stderr.decode(errors="replace").strip()
            raise BackupError(f"verification failed: restic dump: {detail}")
        restore = subprocess.run(
            priority + ["pg_restore", "--list", str(copy)],
            env=_child_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    if restore.returncode != 0 or not restore.stdout.strip():
        raise BackupError(
            f"verification failed: pg_restore --list: {restore.stderr.strip()}"
        )


def _restic_backup(
    repo: str,
    passphrase: Path,
    paths: list[str],
    priority: list[str],
    tags: tuple[str, ...],
    extra_env: Mapping[str, str] | None = None,
) -> str:
    tagged: list[str] = []
    for tag in tags:
        tagged.extend(["--tag", tag])
    # A restore leaves its previous copies inside each location, old master.key
    # included. Patterns without a slash match at any depth.
    excluded = [arg for pattern in _RESTORE_ARTIFACTS for arg in ("--exclude", pattern)]
    proc = _run(
        priority
        + ["restic", "-r", repo, "backup", "--json", *excluded, *tagged, *paths],
        env=_restic_env(passphrase, extra_env),
        check=False,
    )
    if proc.returncode != 0:
        raise BackupError(f"restic backup failed: {_output(proc)}")
    snapshot_id = None
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if payload.get("message_type") == "summary" and payload.get("snapshot_id"):
            snapshot_id = payload["snapshot_id"]
    if not snapshot_id:
        raise BackupError("restic backup did not report a snapshot id")
    return snapshot_id


def _forget_snapshot(
    repo: str,
    passphrase: Path,
    snapshot_id: str,
    priority: list[str],
    extra_env: Mapping[str, str] | None = None,
) -> str | None:
    """Remove one snapshot. The detail is None when restic succeeded."""
    proc = _run(
        priority + ["restic", "-r", repo, "forget", snapshot_id],
        env=_restic_env(passphrase, extra_env),
        check=False,
    )
    if proc.returncode != 0:
        return _output(proc) or "restic forget failed"
    return None


def _child_env() -> dict[str, str]:
    # pg_dump and restic need PATH and locale. Config is not read from here.
    env = os.environ.copy()  # noqa: ENV001 - child process env
    if _pg_bindir:
        env["PATH"] = _pg_bindir + os.pathsep + env.get("PATH", "")
    return env


def _restic_env(
    passphrase: Path, extra: Mapping[str, str] | None = None
) -> dict[str, str]:
    env = _child_env()
    # Applied first so an entry can never override the passphrase file.
    env.update(extra or {})
    env["RESTIC_PASSWORD_FILE"] = str(passphrase)
    return env


def _checked(
    args: list[str],
    *,
    env: dict[str, str],
    what: str,
    stdout: int | None = None,
) -> subprocess.CompletedProcess[str]:
    proc = _run(args, env=env, check=False, stdout=stdout)
    if proc.returncode != 0:
        raise BackupError(f"verification failed: {what}: {_output(proc)}")
    return proc


def _run(
    args: list[str],
    *,
    env: dict[str, str],
    check: bool = True,
    stdout: int | None = None,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        args,
        env=env,
        stdout=subprocess.PIPE if stdout is None else stdout,
        stderr=subprocess.PIPE,
        text=True,
    )
    if check and proc.returncode != 0:
        raise BackupError(_output(proc) or f"{args[0]} failed")
    return proc


def _scrub(message: str, secrets: Iterable[str]) -> str:
    for value in sorted(secrets, key=len, reverse=True):
        message = message.replace(value, "***")
    return message


def _output(proc: subprocess.CompletedProcess[str]) -> str:
    return (proc.stderr or proc.stdout or "").strip()
