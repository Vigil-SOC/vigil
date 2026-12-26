"""
Secrets Manager for Vigil SOC

Provides pluggable secrets storage backends with priority fallback:
1. Encrypted local file at ``~/.vigil/secrets.enc`` (preferred; at-rest encrypted)
2. Environment variables
3. Repo-root .env (read-only)
4. State-dir .env file (legacy / interoperability)
5. Keyring (only when explicitly enabled)

Usage:
    from core.secrets_manager import get_secret, set_secret

    api_key = get_secret("CLAUDE_API_KEY")
    set_secret("CLAUDE_API_KEY", "sk-ant-...")
"""

import fcntl
import json
import logging
import os
import tempfile
from abc import ABC, abstractmethod
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from core.config import REPO_ROOT, dotenv_allowed, vigil_path
from core.exceptions import default_on_error

logger = logging.getLogger(__name__)

# Service name for keyring storage
SERVICE_NAME = "deeptempo-ai-soc"

# Eagerly probe `cryptography` availability at module import so the answer
# is stable for the rest of the process's lifetime. The encrypted backend
# was previously deciding this inside ``EncryptedFileBackend.__init__`` per
# instance, which made the singleton's chosen write backend depend on
# whether ``cryptography`` happened to be importable at the moment of
# first ``get_secrets_manager()`` invocation. If a router-import side
# effect kicked off the singleton before all third-party packages had
# resolved, we silently fell through to the dotenv backend for the
# entire process. Hoisting the import means the answer is the same for
# every consumer regardless of init order.
try:
    from cryptography.fernet import Fernet as _Fernet  # noqa: F401

    _CRYPTOGRAPHY_AVAILABLE = True
except Exception as _crypto_import_error:  # pragma: no cover - import-time
    logger.debug(
        "cryptography unavailable at module import (%s); "
        "EncryptedFileBackend will be disabled for this process",
        _crypto_import_error,
    )
    _CRYPTOGRAPHY_AVAILABLE = False


# Set by the Helm chart when the State Directory is a per-pod emptyDir: a secret
# written there reaches one pod and is lost on restart, so writes are refused.
# Credentials injected as env vars (secrets.existingSecret, ExternalSecrets)
# still resolve through get_secret.
STATE_DIR_EPHEMERAL_ENV = "VIGIL_DIR_EPHEMERAL"
SECRET_WRITE_REFUSED_DETAIL = (
    "Credentials cannot be saved from Settings on this deployment: its state "
    "directory is private to one pod and cleared on restart. Supply them through "
    "the Helm chart's secrets.existingSecret or ExternalSecrets instead."
)
# The detection-source list (detection_sources.json) lives in the State Directory:
# a source only this pod knows has its rules marked removed by every other pod's
# sync, the daemon's included. Overlay rule files are under VIGIL_DIR too.
RULE_SOURCE_WRITE_REFUSED_DETAIL = (
    "Rule sources cannot be added, updated or imported on this deployment: its "
    "state directory is private to one pod, so other pods and the daemon don't see "
    "the source and mark its rules removed. Set the Helm chart's "
    "stateDirectory.volume to a ReadWriteMany volume for the source list, and "
    "detectionRules.volume for the rule files in ~/security-detections."
)
OVERLAY_WRITE_REFUSED_DETAIL = (
    "Rules cannot be saved to Vigil's overlay on this deployment: its state "
    "directory is private to one pod, so other pods and the daemon don't see the "
    "rule and mark it removed. Set the Helm chart's stateDirectory.volume to a "
    "ReadWriteMany volume."
)


def state_dir_ephemeral() -> bool:
    # os.environ, not Settings: exported by the chart beside VIGIL_DIR.
    flag = os.environ.get(STATE_DIR_EPHEMERAL_ENV, "")  # noqa: ENV001
    return flag.strip().lower() in ("1", "true", "yes", "on")


def secret_write_failure_detail(fallback: str) -> str:
    """HTTP detail for a failed set_secret: the refusal if that was the cause."""
    return SECRET_WRITE_REFUSED_DETAIL if state_dir_ephemeral() else fallback


class SecretsBackend(ABC):
    """Abstract base class for secrets storage backends."""

    @abstractmethod
    def get(self, key: str) -> Optional[str]:
        """Get a secret value."""

    @abstractmethod
    def set(self, key: str, value: str) -> bool:
        """Set a secret value."""

    @abstractmethod
    def delete(self, key: str) -> bool:
        """Delete a secret value."""

    @abstractmethod
    def is_available(self) -> bool:
        """Check if this backend is available."""


class EnvironmentBackend(SecretsBackend):
    """Store secrets in environment variables."""

    def get(self, key: str) -> Optional[str]:
        """Get secret from environment variable."""
        value = os.environ.get(key)
        if value:
            logger.debug(f"Found secret '{key}' in environment variables")
        return value

    @default_on_error(False)
    def set(self, key: str, value: str) -> bool:
        """Set environment variable (only for current process)."""
        os.environ[key] = value
        logger.info(f"Set secret '{key}' in environment (process only)")
        return True

    @default_on_error(False)
    def delete(self, key: str) -> bool:
        """Delete environment variable."""
        if key in os.environ:
            del os.environ[key]
            logger.info(f"Deleted secret '{key}' from environment")
        return True

    def is_available(self) -> bool:
        """Environment variables are always available."""
        return True


class DotEnvBackend(SecretsBackend):
    """Store secrets in a .env file."""

    def __init__(self, env_file: Optional[Path] = None):
        """Initialize with path to .env file.

        A caller that names the file has said which one it means. Defaulting to
        the state directory's is what a test run must not do: nothing asked for
        that file, and answering `get_secret()` from it hands a test the
        operator's real credential.
        """
        self._file_was_named = env_file is not None
        self.env_file = env_file or vigil_path(".env")
        self._cache: Dict[str, str] = {}
        self._load_env_file()

    def _load_env_file(self):
        """Load .env file into cache.

        The state directory's own file is skipped when the process has said it
        is not reading a ``.env``. It never reaches ``os.environ``, so it does
        not change what ``get_settings()`` answers -- but a test asking for a
        credential would be handed the operator's real one, which is the same
        leak wearing a different coat. A file the caller named is read either
        way: naming it is the asking.
        """
        if not self._file_was_named and not dotenv_allowed():
            return
        if self.env_file.exists():
            try:
                with open(self.env_file, "r") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            key, value = line.split("=", 1)
                            # Remove quotes if present
                            value = value.strip('"').strip("'")
                            self._cache[key.strip()] = value
                logger.debug(f"Loaded {len(self._cache)} secrets from {self.env_file}")
            except Exception as e:
                logger.error(f"Error loading .env file: {e}")

    def get(self, key: str) -> Optional[str]:
        """Get secret from .env file."""
        value = self._cache.get(key)
        if value:
            logger.debug(f"Found secret '{key}' in .env file")
        return value

    @default_on_error(False)
    def set(self, key: str, value: str) -> bool:
        """Set secret in .env file."""
        # Update cache
        self._cache[key] = value

        # Create directory if needed
        self.env_file.parent.mkdir(parents=True, exist_ok=True)

        # Write all secrets to file
        with open(self.env_file, "w") as f:
            f.write("# Vigil SOC Secrets\n")
            f.write("# This file contains sensitive credentials - keep it secure!\n\n")
            for k, v in self._cache.items():
                # Escape quotes in value
                escaped_value = v.replace('"', '\\"')
                f.write(f'{k}="{escaped_value}"\n')

        # Set restrictive permissions (owner read/write only)
        os.chmod(self.env_file, 0o600)

        logger.info(f"Set secret '{key}' in .env file")
        return True

    @default_on_error(False)
    def delete(self, key: str) -> bool:
        """Delete secret from .env file."""
        if key in self._cache:
            del self._cache[key]

            # Rewrite file without this secret
            with open(self.env_file, "w") as f:
                f.write("# Vigil SOC Secrets\n\n")
                for k, v in self._cache.items():
                    escaped_value = v.replace('"', '\\"')
                    f.write(f'{k}="{escaped_value}"\n')

            logger.info(f"Deleted secret '{key}' from .env file")
        return True

    def is_available(self) -> bool:
        """Check if .env file backend is available."""
        return True


class KeyringBackend(SecretsBackend):
    """Store secrets in system keyring (macOS Keychain, Windows Credential Manager, etc)."""

    def __init__(self, lazy_init: bool = True):
        """
        Initialize keyring backend.

        Args:
            lazy_init: If True, don't check availability until first use (prevents keychain prompts).
                      If False, check availability immediately.
        """
        self._lazy_init = lazy_init
        self._available = None if lazy_init else self._check_available()
        self._keyring_module = None

    def _check_available(self) -> bool:
        """Check if keyring is available."""
        if self._available is not None:
            return self._available

        try:
            import keyring

            self._keyring_module = keyring
            # Don't actually test keyring access - that triggers macOS prompts
            # Just check if the module imported successfully
            self._available = True
            logger.debug("Keyring module available")
            return True
        except ImportError as e:
            logger.debug(f"Keyring module not installed: {e}")
            self._available = False
            return False
        except Exception as e:
            logger.debug(f"Keyring not available: {e}")
            self._available = False
            return False

    def get(self, key: str) -> Optional[str]:
        """Get secret from keyring."""
        # Lazy initialization - check availability on first use
        if self._available is None:
            self._check_available()

        if not self._available:
            return None

        try:
            if self._keyring_module is None:
                import keyring

                self._keyring_module = keyring

            value = self._keyring_module.get_password(SERVICE_NAME, key)
            if value:
                logger.debug(f"Found secret '{key}' in keyring")
            return value
        except Exception as e:
            logger.debug(f"Error getting secret from keyring: {e}")
            return None

    def set(self, key: str, value: str) -> bool:
        """Set secret in keyring."""
        # Lazy initialization - check availability on first use
        if self._available is None:
            self._check_available()

        if not self._available:
            logger.warning("Keyring not available, cannot store secret")
            return False

        try:
            if self._keyring_module is None:
                import keyring

                self._keyring_module = keyring

            self._keyring_module.set_password(SERVICE_NAME, key, value)
            logger.info(f"Set secret '{key}' in keyring")
            return True
        except Exception as e:
            logger.error(f"Error setting secret in keyring: {e}")
            return False

    def delete(self, key: str) -> bool:
        """Delete secret from keyring."""
        # Lazy initialization - check availability on first use
        if self._available is None:
            self._check_available()

        if not self._available:
            return True

        try:
            if self._keyring_module is None:
                import keyring

                self._keyring_module = keyring

            self._keyring_module.delete_password(SERVICE_NAME, key)
            logger.info(f"Deleted secret '{key}' from keyring")
            return True
        except Exception as e:
            logger.debug(f"Error deleting secret from keyring: {e}")
            return False

    def is_available(self) -> bool:
        """Check if keyring is available."""
        # For lazy init, return False until explicitly checked
        if self._available is None:
            return False
        return self._available


class EncryptedFileBackend(SecretsBackend):
    """Project-local, at-rest encrypted secret store.

    Secrets live in a Fernet-encrypted JSON blob at ``~/.vigil/secrets.enc``.
    The symmetric key lives alongside it in ``~/.vigil/master.key`` (chmod
    600, auto-generated on first write). Both files sit outside the repo
    so ``.env`` rewrites, ``setup_dev.sh``, or resetting the project dir
    never nuke stored credentials.

    This is the preferred backend when running locally. Keys stored here
    are never written to ``.env`` and are not exposed to other processes.
    """

    SECRETS_FILENAME = "secrets.enc"
    MASTER_KEY_FILENAME = "master.key"
    LOCK_FILENAME = "secrets.lock"

    def __init__(self, data_dir: Optional[Path] = None):
        self.data_dir = data_dir or vigil_path()
        self.secrets_path = self.data_dir / self.SECRETS_FILENAME
        self.master_key_path = self.data_dir / self.MASTER_KEY_FILENAME
        self.lock_path = self.data_dir / self.LOCK_FILENAME
        self._fernet = None  # lazy
        self._fernet_key: Optional[bytes] = None
        self._cache: Optional[Dict[str, str]] = None
        # Set when an existing ``secrets.enc`` could not be decrypted. Writes
        # are refused while set, or the next save would replace the file with
        # a near-empty store and lose every other credential.
        self._load_failed = False
        self._load_failed_sig: Optional[tuple] = None
        # mtime of the last ``secrets.enc`` load. Used by ``_load_cache``
        # to detect cross-process writes so the backend picks up secrets
        # saved by sibling processes without a restart.
        self._cache_mtime: float = 0.0
        # `cryptography` availability is decided ONCE at module import
        # (see `_CRYPTOGRAPHY_AVAILABLE` above) so it can't depend on
        # singleton init order.
        self._crypto_ok = _CRYPTOGRAPHY_AVAILABLE

    def _ensure_dir(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.data_dir, 0o700)
        except OSError:
            pass

    @contextmanager
    def _locked(self):
        """Hold an exclusive cross-process lock on the store (load through rename)."""
        self._ensure_dir()
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)  # closing releases the flock

    def _atomic_write(self, path: Path, data: bytes) -> None:
        """Write via a per-process temp file in the same dir, then rename."""
        fd, tmp = tempfile.mkstemp(
            dir=self.data_dir, prefix=f"{path.stem}.", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _load_or_create_master_key(self) -> bytes:
        """Return the Fernet key bytes, creating ``master.key`` on first use.

        Creation only happens from ``_write_cache``, which runs under
        ``_locked``, so siblings on a fresh dir agree on one key.
        """
        from cryptography.fernet import Fernet

        self._ensure_dir()
        if self.master_key_path.exists():
            return self.master_key_path.read_bytes().strip()
        key = Fernet.generate_key()
        self._atomic_write(self.master_key_path, key)
        logger.info(f"Generated new Vigil master key at {self.master_key_path}")
        return key

    def _get_fernet(self):
        from cryptography.fernet import Fernet

        key = self._load_or_create_master_key()
        # Rebuild when master.key changed on disk (e.g. the original was restored).
        if self._fernet is None or key != self._fernet_key:
            self._fernet = Fernet(key)
            self._fernet_key = key
        return self._fernet

    def _read_master_key(self) -> Optional[bytes]:
        try:
            return self.master_key_path.read_bytes().strip()
        except OSError:
            return None

    def _current_mtime(self) -> float:
        """Return the secrets file's mtime, or 0 if it doesn't exist."""
        try:
            return self.secrets_path.stat().st_mtime
        except OSError:
            return 0.0

    def _load_cache(self) -> Dict[str, str]:
        # Invalidate the in-memory cache if another process (or another
        # instance in this process) has written to the file since we
        # last read it. Without this, the backend couldn't see secrets
        # saved by sibling processes (CLI tools, other workers, the MCP
        # connect path, etc.).
        current_mtime = self._current_mtime()
        if (
            self._cache is not None
            and current_mtime
            and current_mtime != getattr(self, "_cache_mtime", 0.0)
        ):
            logger.debug("Secrets file changed on disk — reloading cache")
            self._cache = None

        # After a failed load, retry only once the file or master.key changes
        # (a restored key does not touch secrets.enc's mtime).
        sig = (current_mtime, self._read_master_key())
        if self._load_failed and sig != self._load_failed_sig:
            self._cache = None

        if self._cache is not None:
            return self._cache
        if not self.secrets_path.exists():
            self._cache = {}
            self._cache_mtime = current_mtime
            self._load_failed = False
            return self._cache
        try:
            blob = self.secrets_path.read_bytes()
            # Never mint a new master key over an existing secrets.enc.
            if sig[1] is None:
                raise FileNotFoundError(f"{self.master_key_path} is missing")
            plaintext = self._get_fernet().decrypt(blob)
            self._cache = json.loads(plaintext.decode("utf-8"))
            self._cache_mtime = current_mtime
            self._load_failed = False
            logger.debug(f"Loaded {len(self._cache)} secrets from {self.secrets_path}")
        except Exception as e:
            # Don't silently wipe: serve an empty view, leave the file
            # untouched, and refuse writes (see ``_load_failed``).
            logger.error(
                "Could not decrypt %s (%r); treating as empty and refusing "
                "writes. If the master key changed, restore the original "
                "~/.vigil/master.key.",
                self.secrets_path,
                e,
            )
            self._cache = {}
            self._cache_mtime = current_mtime
            self._load_failed = True
            self._load_failed_sig = sig
        return self._cache

    @default_on_error(False)
    def _write_cache(self) -> bool:
        if self._load_failed:
            return False
        self._ensure_dir()
        plaintext = json.dumps(self._cache or {}, sort_keys=True).encode("utf-8")
        blob = self._get_fernet().encrypt(plaintext)
        self._atomic_write(self.secrets_path, blob)
        # Keep our mtime tracker in sync so we don't needlessly
        # re-read the file we just wrote.
        self._cache_mtime = self._current_mtime()
        return True

    def get(self, key: str) -> Optional[str]:
        if not self._crypto_ok:
            return None
        value = self._load_cache().get(key)
        if value:
            logger.debug(f"Found secret '{key}' in encrypted store")
        return value

    def set(self, key: str, value: str) -> bool:
        if not self._crypto_ok:
            logger.error("EncryptedFileBackend unavailable (cryptography missing)")
            return False
        # _load_cache returns the live dict, and _write_cache returns False
        # instead of raising. Roll the assignment back or get() serves a
        # value that never reached disk.
        with self._locked():
            # Reload unconditionally: mtime granularity can hide a sibling's write.
            self._cache = None
            cache = self._load_cache()
            if self._load_failed:
                logger.error(
                    "Refusing to save secret '%s': existing %s cannot be decrypted, "
                    "and saving would overwrite every stored credential. Restore "
                    "the original %s.",
                    key,
                    self.secrets_path,
                    self.master_key_path,
                )
                return False
            had_key = key in cache
            previous = cache.get(key)
            cache[key] = value
            if self._write_cache():
                logger.info(f"Set secret '{key}' in encrypted store")
                return True
            if had_key:
                cache[key] = previous
            else:
                cache.pop(key, None)
            return False

    def delete(self, key: str) -> bool:
        if not self._crypto_ok:
            return False
        with self._locked():
            self._cache = None
            cache = self._load_cache()
            if key not in cache:
                return True
            previous = cache.pop(key)
            if self._write_cache():
                logger.info(f"Deleted secret '{key}' from encrypted store")
                return True
            cache[key] = previous
            return False

    def is_available(self) -> bool:
        return self._crypto_ok


class SecretsManager:
    """
    Unified secrets manager that tries multiple backends in priority order.

    Priority for reading:
    1. Encrypted local file (``~/.vigil/secrets.enc``; preferred)
    2. Environment variables
    3. Repo-root .env (read-only; skipped under VIGIL_DISABLE_DOTENV)
    4. State-dir .env file (legacy / interoperability)
    5. Keyring (only when explicitly enabled)

    Priority for writing: configurable via ``SECRETS_BACKEND``. Default is
    ``encrypted`` when ``cryptography`` is available, otherwise ``dotenv``.
    """

    def __init__(self, write_backend: str = "encrypted", enable_keyring: bool = False):
        """Initialize secrets manager.

        Args:
            write_backend: "encrypted", "env", "dotenv", or "keyring".
            enable_keyring: Include keyring in read backends when True. Keyring
                access triggers macOS keychain prompts, so off by default.
        """
        self.encrypted_backend = EncryptedFileBackend()
        self.env_backend = EnvironmentBackend()
        self.dotenv_backend = DotEnvBackend()
        # Read-only: never a write/delete/migrate target, so the operator's
        # checked-out .env is never rewritten. A named file skips the
        # VIGIL_DISABLE_DOTENV guard, so it is only built when dotenv is allowed.
        repo_env = REPO_ROOT / ".env"
        self.repo_dotenv_backend: Optional[DotEnvBackend] = None
        if (
            dotenv_allowed()
            and repo_env.resolve() != self.dotenv_backend.env_file.resolve()
        ):
            self.repo_dotenv_backend = DotEnvBackend(repo_env)
        # Use lazy init to avoid triggering keychain prompts on startup
        self.keyring_backend = KeyringBackend(lazy_init=True)
        self.enable_keyring = enable_keyring or (write_backend == "keyring")

        # Graceful fallback if user asked for "encrypted" but cryptography
        # isn't installed — prevents hard failure on slim deploys.
        if write_backend == "encrypted" and not self.encrypted_backend.is_available():
            logger.warning(
                "EncryptedFileBackend unavailable; falling back to dotenv write backend"
            )
            write_backend = "dotenv"

        # Read priority — encrypted first (preferred), then env, then the repo
        # .env (as start.sh sourcing it would), then the state-dir .env, then
        # keyring only when explicitly enabled.
        self.read_backends: list[SecretsBackend] = []
        if self.encrypted_backend.is_available():
            self.read_backends.append(self.encrypted_backend)
        self.read_backends.append(self.env_backend)
        if self.repo_dotenv_backend is not None:
            self.read_backends.append(self.repo_dotenv_backend)
        self.read_backends.append(self.dotenv_backend)
        if self.enable_keyring:
            self.read_backends.append(self.keyring_backend)
        else:
            logger.debug(
                "Keyring backend disabled - will not check keyring for secrets"
            )

        # Write backend (configurable based on deployment)
        self.write_backend_name = write_backend
        backend_map = {
            "encrypted": self.encrypted_backend,
            "env": self.env_backend,
            "dotenv": self.dotenv_backend,
            "keyring": self.keyring_backend,
        }
        self.write_backend = backend_map.get(write_backend, self.encrypted_backend)

        logger.info(f"Secrets manager initialized (write backend: {write_backend})")

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        """
        Get a secret, trying all backends in priority order.

        Args:
            key: Secret key to retrieve
            default: Default value if not found

        Returns:
            Secret value or default
        """
        value, _ = self.lookup(key)
        if value:
            return value
        logger.debug("Secret not found in any backend")
        return default

    def lookup(
        self,
        key: str,
        after_env: Optional[Callable[[], Optional[str]]] = None,
    ) -> Tuple[Optional[str], Optional[str]]:
        """``(value, source)`` for ``key``, in ``get``'s order.

        ``after_env`` is a source that ranks just below the environment backend
        (a ``*_FILE`` pointer); it is read only when nothing above it has the
        value, and its source is named ``"file"``. Other sources are named by
        their backend: ``encrypted``, ``env``, ``repo_dotenv``, ``dotenv``,
        ``keyring``.
        """
        names = {
            self.encrypted_backend: "encrypted",
            self.env_backend: "env",
            self.repo_dotenv_backend: "repo_dotenv",
            self.dotenv_backend: "dotenv",
            self.keyring_backend: "keyring",
        }
        for backend in self.read_backends:
            if backend.is_available():
                value = backend.get(key)
                if value:
                    return value, names[backend]
            if backend is self.env_backend and after_env is not None:
                value = after_env()
                if value:
                    return value, "file"
        return None, None

    def set(self, key: str, value: str) -> bool:
        """
        Set a secret using the configured write backend.

        Also updates os.environ so the in-process environment stays in sync
        (prevents stale values from the EnvironmentBackend shadowing new ones).

        Args:
            key: Secret key
            value: Secret value

        Returns:
            True if successful
        """
        if state_dir_ephemeral():
            logger.error(
                "Refusing to write secret: state directory is per-pod (%s)",
                STATE_DIR_EPHEMERAL_ENV,
            )
            return False

        if not self.write_backend.is_available():
            logger.error(f"Write backend '{self.write_backend_name}' not available")
            return False

        result = self.write_backend.set(key, value)
        if result:
            if value:
                os.environ[key] = value
            elif key in os.environ:
                del os.environ[key]
        return result

    def delete(self, key: str) -> bool:
        """
        Delete a secret from all backends.

        Args:
            key: Secret key to delete

        Returns:
            True if successful
        """
        success = True
        for backend in [
            self.encrypted_backend,
            self.env_backend,
            self.dotenv_backend,
            self.keyring_backend,
        ]:
            if backend.is_available():
                if not backend.delete(key):
                    success = False
        return success

    def get_backend_status(self) -> Dict[str, Any]:
        """Get status of all backends."""
        master_key_path = self.encrypted_backend.master_key_path
        return {
            "encrypted": {
                "available": self.encrypted_backend.is_available(),
                "path": str(self.encrypted_backend.secrets_path),
                "secrets_file_exists": self.encrypted_backend.secrets_path.exists(),
                "master_key_present": master_key_path.exists(),
                "master_key_path": str(master_key_path),
                "description": "Project-local encrypted file (preferred)",
            },
            "environment": {
                "available": self.env_backend.is_available(),
                "description": "Environment variables (best for containers/servers)",
            },
            "dotenv": {
                "available": self.dotenv_backend.is_available(),
                "path": str(self.dotenv_backend.env_file),
                "exists": self.dotenv_backend.env_file.exists(),
                "description": "File-based secrets (legacy)",
            },
            "keyring": {
                "available": self.keyring_backend.is_available(),
                "description": "OS keyring (macOS/Windows/Linux credential managers)",
            },
            "cryptography_available": _CRYPTOGRAPHY_AVAILABLE,
            "write_backend": self.write_backend_name,
            "read_backends": [type(b).__name__ for b in self.read_backends],
            "expected_write_backend": os.environ.get("SECRETS_BACKEND", "encrypted"),
        }

    def migrate_dotenv_secrets_to_encrypted(
        self,
        keys: Optional[list[str]] = None,
        remove_from_dotenv: bool = True,
    ) -> Dict[str, Any]:
        """Move secrets from the dotenv backend to the encrypted backend.

        For each key currently stored in the dotenv backend's file (the dotenv
        backend's file):

        - If the encrypted store doesn't have the key, copy it across, then
          delete from the dotenv file (when ``remove_from_dotenv`` is True).
        - If the encrypted store already has the SAME value, just remove
          the dotenv copy.
        - If the encrypted store has a DIFFERENT value, the encrypted store
          wins. The dotenv copy is left in place and the conflict is
          reported so an operator can resolve it manually.

        Args:
            keys: Optional explicit allow-list. When None, every key in
                the dotenv file is considered.
            remove_from_dotenv: When False, still write every value to the
                encrypted store; only the dotenv copy is left in place.
                This is not a preview.

        Returns:
            Structured report::

                {
                    "migrated":  [keys copied + (optionally) removed from dotenv],
                    "already_present": [keys whose value matched encrypted],
                    "conflicts": [{"key": ..., "reason": "value_mismatch"}],
                    "errors":    [{"key": ..., "error": "..."}],
                    "encrypted_available": bool,
                    "dotenv_path": str,
                }
        """
        result: Dict[str, Any] = {
            "migrated": [],
            "already_present": [],
            "conflicts": [],
            "errors": [],
            "encrypted_available": self.encrypted_backend.is_available(),
            "dotenv_path": str(self.dotenv_backend.env_file),
        }

        if not self.encrypted_backend.is_available():
            result["errors"].append(
                {
                    "key": "<all>",
                    "error": (
                        "Encrypted backend unavailable; refusing to migrate. "
                        "Install `cryptography` and ensure ~/.vigil/master.key "
                        "exists, then retry."
                    ),
                }
            )
            return result

        # Reload the dotenv cache so the migration sees the latest file
        # (the cache is populated only at __init__ time otherwise).
        self.dotenv_backend._cache = {}
        self.dotenv_backend._load_env_file()
        dotenv_keys = list(self.dotenv_backend._cache.keys())
        if keys is not None:
            dotenv_keys = [k for k in dotenv_keys if k in set(keys)]

        for key in dotenv_keys:
            try:
                dotenv_value = self.dotenv_backend.get(key)
                if dotenv_value is None or dotenv_value == "":
                    continue
                encrypted_value = self.encrypted_backend.get(key)

                if encrypted_value is not None and encrypted_value != "":
                    if encrypted_value == dotenv_value:
                        # Already migrated; just clean up the dotenv copy.
                        if remove_from_dotenv:
                            self.dotenv_backend.delete(key)
                        result["already_present"].append(key)
                    else:
                        # Encrypted store wins. Leave both untouched.
                        result["conflicts"].append(
                            {"key": key, "reason": "value_mismatch"}
                        )
                    continue

                if not self.encrypted_backend.set(key, dotenv_value):
                    result["errors"].append(
                        {"key": key, "error": "encrypted set() returned False"}
                    )
                    continue
                if remove_from_dotenv:
                    self.dotenv_backend.delete(key)
                result["migrated"].append(key)
            except Exception as e:  # pragma: no cover - defensive
                result["errors"].append({"key": key, "error": str(e)})

        return result


# Global secrets manager instance
_secrets_manager: Optional[SecretsManager] = None


def get_secrets_manager(
    write_backend: Optional[str] = None,
    enable_keyring: Optional[bool] = None,
) -> SecretsManager:
    """
    Get or create the global secrets manager instance.

    Args:
        write_backend: Backend to use for writing secrets
                      Can be set via SECRETS_BACKEND env var
        enable_keyring: Whether to enable keyring for reading secrets
                       Can be set via ENABLE_KEYRING env var or general config
                       Default: False (prevents macOS keychain prompts)

    The write backend is chosen once per process. If it isn't the expected
    one (``cryptography`` missing, wrong ``SECRETS_BACKEND``, unusable
    master key), fix the cause and restart the API, daemon and worker.
    """
    global _secrets_manager

    if _secrets_manager is None:
        # Check environment variable for backend preference
        if write_backend is None:
            write_backend = os.environ.get("SECRETS_BACKEND", "encrypted")

        # Check if keyring should be enabled (priority order: arg > env var > config file)
        if enable_keyring is None:
            # Check environment variable first
            enable_keyring_env = os.environ.get("ENABLE_KEYRING", "").lower()
            if enable_keyring_env in ("true", "1", "yes", "on"):
                enable_keyring = True
            elif enable_keyring_env in ("false", "0", "no", "off"):
                enable_keyring = False
            else:
                # Check general config file
                try:
                    import json

                    config_file = vigil_path("general_config.json")
                    if config_file.exists():
                        with open(config_file, "r") as f:
                            config = json.load(f)
                            enable_keyring = config.get("enable_keyring", False)
                    else:
                        enable_keyring = False
                except Exception as e:
                    logger.debug(
                        f"Could not read general config for keyring setting: {e}"
                    )
                    enable_keyring = False

        _secrets_manager = SecretsManager(
            write_backend=write_backend, enable_keyring=enable_keyring
        )

        logger.info(
            f"Secrets manager initialized: backend={write_backend}, keyring={enable_keyring}"
        )

    return _secrets_manager


def get_secret(key: str, default: Optional[str] = None) -> Optional[str]:
    """Convenience function to get a secret."""
    return get_secrets_manager().get(key, default)


def set_secret(key: str, value: str) -> bool:
    """Convenience function to set a secret."""
    return get_secrets_manager().set(key, value)


def delete_secret(key: str) -> bool:
    """Convenience function to delete a secret."""
    return get_secrets_manager().delete(key)
