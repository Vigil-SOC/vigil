"""Whether everyone who can read one case can read another (a reader check)."""

from __future__ import annotations

from typing import Iterable


def readable_by_all_readers(case_id: str, others: Iterable[str]) -> set[str]:
    """Of ``others``, the cases every reader of ``case_id`` can open: unrestricted
    ones, and restricted ones whose readers include all of this case's, this case
    being restricted too."""
    from core.auth.permissions import builtin_reader
    from core.response.approval_service import _restricted_cases

    others = set(others) - {case_id}
    # Under the service's own read: the caller may not read either case.
    with builtin_reader():
        _hidden, readers = _restricted_cases({case_id, *others})
    own = set(readers.get(case_id) or [])
    return {
        o
        for o in others
        if o not in readers or (case_id in readers and own <= set(readers[o]))
    }
