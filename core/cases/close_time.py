"""When a closed case was closed, and when work on a case began. One formula each.

Case metrics, the Production Start Report and the case-metrics export read
them. A second expression would drift the first time one of them is edited.
"""

from sqlalchemy import Float
from sqlalchemy import case as sql_case
from sqlalchemy import cast, func, literal_column, select
from sqlalchemy.sql.elements import ColumnElement

from core.storage.models.case import Case
from core.storage.models.case_entities import CaseClosureInfo

# A first-activity timestamp is only cast when it looks like an ISO-8601 date
# and time and Postgres accepts it as a ``timestamp`` (``pg_input_is_valid``,
# PG16+, which every shipped Postgres is), so one malformed entry -- "Feb 30",
# trailing junk -- cannot fail the whole aggregate. Writers store naive UTC,
# some with a trailing "Z"; a cast to ``timestamp`` ignores the zone suffix,
# which is what lines them up with the naive ``created_at``.
_ISO_DATETIME = (
    r"^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])[T ]([01]\d|2[0-3]):[0-5]\d"
)


def closed_at() -> ColumnElement:
    """``case_closure_info.closed_at``, else ``cases.updated_at``.

    ``close_case`` stamps ``closed_at``, and it does not move when the case
    is edited afterwards. A case closed before closure rows existed falls
    back to ``cases.updated_at``.
    """
    return func.coalesce(CaseClosureInfo.closed_at, Case.updated_at)


def first_activity_at() -> ColumnElement:
    """The earliest timestamp in ``cases.activities``, or NULL if none."""
    activities = sql_case(
        (func.jsonb_typeof(Case.activities) == "array", Case.activities),
        else_=literal_column("'[]'::jsonb"),
    )
    entry = func.jsonb_array_elements(activities).table_valued("value")
    stamp = entry.c.value.op("->>")("timestamp")
    return (
        select(func.min(cast(stamp, Case.created_at.type)))
        .select_from(entry)
        .where(
            stamp.op("~")(_ISO_DATETIME),
            func.pg_input_is_valid(stamp, "timestamp"),
        )
        .scalar_subquery()
    )


def seconds_since_created(moment: ColumnElement) -> ColumnElement:
    """Seconds from the case's ``created_at`` to ``moment``, as a float."""
    return cast(func.extract("epoch", moment - Case.created_at), Float)
