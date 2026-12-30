"""
Case Evidence Service - Evidence and artifact management.

Handles file storage, chain of custody, and evidence tracking.
"""

import hashlib
import logging
import os
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Set

from sqlalchemy.orm import Session

from core.cases import case_trail
from core.cases.case_records_service import case_to_read, case_to_write
from core.config import vigil_path
from core.exceptions import NotFoundError
from core.storage import case_merges as merges
from core.storage.models import CaseAuditLog, CaseEvidence
from core.storage.service import OPEN
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

# A custody entry that only records the evidence was looked at.
ACCESSED = "accessed"

logger = logging.getLogger(__name__)


def case_dirs(session: Session, case_id: str) -> Set[str]:
    """The cases whose evidence directories hold this case's files: its own,
    and every case merged into it (a merge moves the rows, not the files)."""
    return {case_id} | merges.merged_into(merges.edges(session), case_id)


class CaseEvidenceService:
    """Service for managing case evidence."""

    def __init__(self, storage_path: Optional[str] = None):
        """
        Initialize the evidence service.

        Args:
            storage_path: Path to evidence storage directory. Defaults to
                ``evidence`` in the State Directory, which every install shape
                already makes writable and keeps: the compose volume, the
                desktop app's, ``~/.vigil`` on a host. The working directory is
                none of those -- in the image it is root-owned ``/app`` (#2280).

        Touches no disk: reading a case's evidence is a database query, and a
        store that cannot be created must not fail it. The write creates the
        directories it needs.
        """
        self.storage_path = (
            Path(storage_path) if storage_path else vigil_path("evidence")
        )

    def calculate_file_hashes(self, file_path: Path) -> Dict[str, str]:
        """
        Calculate MD5 and SHA256 hashes of a file.

        Args:
            file_path: Path to file

        Returns:
            Dictionary with md5 and sha256 hashes
        """
        # md5 is a lookup key for threat-intel feeds; sha256 is the integrity hash
        md5_hash = hashlib.md5(usedforsecurity=False)
        sha256_hash = hashlib.sha256()

        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                md5_hash.update(chunk)
                sha256_hash.update(chunk)

        return {"md5": md5_hash.hexdigest(), "sha256": sha256_hash.hexdigest()}

    def resolve_stored_file(self, file_path: str) -> Path:
        """
        Resolve a caller-supplied path against the evidence store.

        Raises:
            ValueError: if the path escapes the store (absolute, ``..``, or a symlink out)
        """
        root = os.path.realpath(self.storage_path)
        full_path = os.path.realpath(os.path.join(root, file_path))
        if not full_path.startswith(root + os.sep):
            raise ValueError(
                f"file_path must be inside the evidence store: {file_path!r}"
            )
        return Path(full_path)

    def resolve_case_file(self, file_path: str, owners: Set[str]) -> Path:
        """``resolve_stored_file``, held to the directories of ``owners``.

        Raises:
            ValueError: if the path is outside the store or another case's directory
        """
        path = self.resolve_stored_file(file_path)
        owner = os.path.relpath(path, os.path.realpath(self.storage_path))
        if owner.split(os.sep, 1)[0] not in owners:
            raise ValueError(
                f"file_path is not a stored file of this case: {file_path!r}"
            )
        return path

    def add_evidence(
        self,
        case_id: str,
        evidence_type: str,
        name: str,
        collected_by: str,
        description: Optional[str] = None,
        file_path: Optional[str] = None,
        source: Optional[str] = None,
        tags: Optional[List[str]] = None,
        session: Optional[Session] = None,
        legacy: Optional[CaseAuditLog] = None,
        custody: Optional[Dict] = None,
    ) -> Optional[CaseEvidence]:
        """
        Add evidence to a case.

        Args:
            case_id: Case ID
            evidence_type: Type of evidence
            name: Evidence name
            collected_by: Who collected the evidence
            description: Evidence description
            file_path: Path to stored file (if applicable)
            source: Evidence source
            tags: Tags
            session: Database session (optional)
            legacy: The case audit row written instead when the trail is not in use
            custody: The first custody entry in place of "collected" (``action``,
                ``notes`` and any detail; time and user are filled in)

        Returns:
            Created CaseEvidence or None

        Raises:
            ValueError: if file_path points outside the evidence store, or
                at a stored file of a case other than this one

        One ``case.evidence`` trail entry in the same transaction. A failed
        append fails the write: an owned session returns None, a joined one
        raises ``TrailWriteError``; ``trail.Paused`` always propagates.
        """
        full_path = self.resolve_stored_file(file_path) if file_path else None
        joined = session is not None
        try:
            with unit_of_work(session) as session:
                case_to_write(session, case_id)
                # Calculate file hashes if file exists
                file_hash_md5 = None
                file_hash_sha256 = None
                file_size = None

                # A path naming no stored file stays a reference (a URL, a
                # share); one that does must be this case's own.
                if full_path is not None and full_path.exists():
                    full_path = self.resolve_case_file(
                        file_path, case_dirs(session, case_id)
                    )
                    if full_path.is_file():
                        hashes = self.calculate_file_hashes(full_path)
                        file_hash_md5 = hashes["md5"]
                        file_hash_sha256 = hashes["sha256"]
                        file_size = full_path.stat().st_size

                # Initialize chain of custody
                first = custody or {
                    "action": "collected",
                    "notes": "Evidence collected and added to case",
                }
                chain_of_custody = [
                    {"timestamp": utcnow().isoformat(), "user": collected_by, **first}
                ]

                evidence = CaseEvidence(
                    case_id=case_id,
                    evidence_type=evidence_type,
                    name=name,
                    description=description,
                    file_path=file_path,
                    file_size=file_size,
                    file_hash_md5=file_hash_md5,
                    file_hash_sha256=file_hash_sha256,
                    source=source,
                    collected_by=collected_by,
                    collected_at=utcnow(),
                    chain_of_custody=chain_of_custody,
                    tags=tags or [],
                )

                session.add(evidence)
                # Hashes in the hashed payload; the name beside it, erasable.
                case_trail.append_or_legacy(
                    session,
                    action=case_trail.EVIDENCE,
                    signed_in=collected_by,
                    case_id=case_id,
                    legacy=legacy,
                    operator_text=name,
                    ids=lambda: {
                        "evidence_id": evidence.evidence_id,
                        "file_hash_sha256": file_hash_sha256,
                        "file_hash_md5": file_hash_md5,
                    },
                )

                logger.info(f"Added evidence {evidence.evidence_id} to case {case_id}")
                return evidence

        except Exception as exc:
            if isinstance(exc, (NotFoundError, ValueError)) or case_trail.propagates(
                exc, joined
            ):
                raise
            logger.error("Error adding evidence: %s", exc)
            return None

    def add_chain_of_custody_entry(
        self,
        case_id: str,
        evidence_id: int,
        action: str,
        user: str,
        notes: Optional[str] = None,
        session: Optional[Session] = None,
        detail: Optional[Dict] = None,
        only_after: Optional[str] = None,
    ) -> bool:
        """
        Add an entry to evidence chain of custody.

        Args:
            case_id: Case the evidence must belong to
            evidence_id: Evidence ID
            action: Action taken (accessed, transferred, analyzed, etc.)
            user: User who performed the action
            notes: Additional notes
            session: Database session (optional)
            detail: Further fields kept on the entry, never on the trail
            only_after: Write it only while the last entry's action is this one

        Returns:
            True if successful

        One ``case.evidence.custody`` entry; a failed append fails it, as
        ``add_evidence``. The notes go beside the hash.
        """
        joined = session is not None
        try:
            with unit_of_work(session) as session:
                # The custody list is read under the case's lock, so an entry
                # added at the same moment is not written away. An access
                # entry is not sealed on a closed case; any other is (#6967).
                case_to_write(
                    session, case_id, write=OPEN if action == ACCESSED else None
                )
                evidence = (
                    session.query(CaseEvidence)
                    .filter(
                        CaseEvidence.evidence_id == evidence_id,
                        CaseEvidence.case_id == case_id,
                    )
                    .populate_existing()
                    .first()
                )

                if not evidence:
                    logger.error(f"Evidence {evidence_id} not found")
                    return False
                if only_after and (
                    (evidence.chain_of_custody or [{}])[-1].get("action") != only_after
                ):
                    return False  # another writer recorded the outcome first

                # Add new entry to chain of custody
                entry = {
                    **(detail or {}),
                    "timestamp": utcnow().isoformat(),
                    "action": action,
                    "user": user,
                    "notes": notes or "",
                }

                # A new list, so the JSONB column is seen as changed.
                evidence.chain_of_custody = [*(evidence.chain_of_custody or []), entry]
                case_trail.append_or_legacy(
                    session,
                    action=case_trail.CUSTODY,
                    signed_in=user,
                    case_id=evidence.case_id,
                    # The action is free text from the request, so it is
                    # erasable with the notes, not in the hashed payload.
                    operator_text=": ".join(filter(None, [action, notes])) or None,
                    ids=lambda: {"evidence_id": evidence_id},
                )

                logger.info(f"Added chain of custody entry for evidence {evidence_id}")
                return True

        except Exception as exc:
            if isinstance(exc, NotFoundError) or case_trail.propagates(exc, joined):
                raise
            logger.error("Error adding chain of custody entry: %s", exc)
            return False

    def record_arrival(
        self,
        case_id: str,
        evidence_id: int,
        name: str,
        data: bytes,
        user: str,
        detail: Optional[Dict] = None,
    ) -> Optional[CaseEvidence]:
        """A capture that arrived (#7656): ``data`` written under the case's own
        evidence directory, and on the same row its ``file_path``, hashes and
        size, an "arrived" custody entry and a ``case.evidence`` trail entry, in
        one transaction. None when the row is gone or no longer waits."""
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)[:120]
        relative = os.path.join(case_id, f"{evidence_id}-{safe or 'capture'}")
        path = self.resolve_case_file(relative, {case_id})
        path.parent.mkdir(parents=True, exist_ok=True)
        # Each writer its own part file: two pollers may fetch the same capture.
        tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex}.part")
        try:
            tmp.write_bytes(data)
            with unit_of_work() as session:
                case_to_write(session, case_id)
                evidence = (
                    session.query(CaseEvidence)
                    .filter(
                        CaseEvidence.evidence_id == evidence_id,
                        CaseEvidence.case_id == case_id,
                    )
                    .populate_existing()
                    .first()
                )
                custody = (evidence.chain_of_custody or []) if evidence else []
                if not custody or custody[-1].get("action") != "asked":
                    tmp.unlink(missing_ok=True)
                    return None
                tmp.replace(path)
                hashes = self.calculate_file_hashes(path)
                size = path.stat().st_size
                evidence.file_path = relative
                evidence.file_hash_md5 = hashes["md5"]
                evidence.file_hash_sha256 = hashes["sha256"]
                evidence.file_size = size
                evidence.chain_of_custody = [
                    *custody,
                    {
                        **(detail or {}),
                        "timestamp": utcnow().isoformat(),
                        "action": "arrived",
                        "user": user,
                        "notes": f"{size} bytes, sha256 {hashes['sha256']}",
                        "sha256": hashes["sha256"],
                        "size": size,
                    },
                ]
                case_trail.append_or_legacy(
                    session,
                    action=case_trail.EVIDENCE,
                    signed_in=user,
                    case_id=case_id,
                    operator_text=evidence.name,
                    ids=lambda: {
                        "evidence_id": evidence_id,
                        "file_hash_sha256": hashes["sha256"],
                        "file_hash_md5": hashes["md5"],
                    },
                )
                return evidence
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    def get_case_evidence(
        self,
        case_id: str,
        evidence_type: Optional[str] = None,
        session: Optional[Session] = None,
    ) -> List[CaseEvidence]:
        """
        Get all evidence for a case.

        Args:
            case_id: Case ID
            evidence_type: Filter by evidence type
            session: Database session (optional)

        Returns:
            List of CaseEvidence objects
        """
        with unit_of_work(session) as session:
            case_to_read(session, case_id)
            query = session.query(CaseEvidence).filter(CaseEvidence.case_id == case_id)

            if evidence_type:
                query = query.filter(CaseEvidence.evidence_type == evidence_type)

            return query.order_by(CaseEvidence.collected_at.desc()).all()
