import functools
import inspect
import logging


class SOCError(Exception):
    """Base for expected domain failures.

    The API renders these directly. Subclasses set ``status_code`` to choose
    the HTTP status; anything else surfaces as a 500.

    ``message`` reaches the client only on a 4xx, so write it for whoever is
    calling. On a 5xx the handler substitutes a generic string and keeps the
    real one for the log, because those messages tend to quote the underlying
    library verbatim.
    """

    status_code: int = 500

    def __init__(self, message: str, code: str = "SOC_ERROR"):
        self.message = message
        self.code = code
        super().__init__(message)


class DatabaseError(SOCError):
    def __init__(self, message: str):
        super().__init__(message, "DATABASE_ERROR")


class NotFoundError(SOCError):
    """A named resource does not exist. ``message`` is shown to the client."""

    status_code = 404

    def __init__(self, message: str, code: str = "NOT_FOUND"):
        super().__init__(message, code)


class CaseBusy(SOCError):
    """Another write held the case past the gate's wait (#6963). Nothing was written."""

    status_code = 423

    def __init__(self, case_id: str):
        super().__init__(
            "This case is busy with another change. Nothing was saved; try again.",
            "CASE_BUSY",
        )
        self.case_id = case_id


class CaseClosed(SOCError):
    """A write the seal refuses on a closed case (#6967). Final: nothing retries
    it. Reopening the case is the way to change it; ``body`` is the 409's own
    fields beside ``detail`` and ``code`` (``CaseClosedResponse``)."""

    status_code = 409

    def __init__(
        self,
        case_id: str,
        closed_by: "str | None" = None,
        closed_by_kind: "str | None" = None,
        closed_at: "str | None" = None,
        closer_kind: "str | None" = None,
        merged_into: "str | None" = None,
    ):
        by = f" by {closed_by}" if closed_by else ""
        when = f" at {closed_at}" if closed_at else ""
        # A merged-away case (#7104) names the case its work went to.
        where = (
            f"It was merged into {merged_into}: add to that case, or reopen this one."
            if merged_into
            else "Reopen it to change it."
        )
        super().__init__(f"This case was closed{by}{when}. {where}", "CASE_CLOSED")
        self.case_id = case_id
        self.body = {
            "case_id": case_id,
            "closed_by": closed_by,
            "closed_by_kind": closed_by_kind,
            "closer_kind": closer_kind,
            "closed_at": closed_at,
            "merged_into": merged_into,
            "reopen": True,
        }


class RelationshipReserved(SOCError):
    """A link type only Vigil writes (``merged_into``, by a merge) asked for by hand."""

    status_code = 422

    def __init__(self, relationship_type: str):
        super().__init__(
            f"'{relationship_type}' links are made by merging cases, not by hand.",
            "RELATIONSHIP_RESERVED",
        )


class LinkRefused(SOCError):
    """A Case link change only a person may make (#7594): removing a link, or
    linking again a pair a person removed."""

    status_code = 403

    def __init__(self, message: str, status_code: int = 403):
        super().__init__(message, "LINK_REFUSED")
        self.status_code = status_code


class ChallengeAnswerRefused(SOCError):
    """A person's answer to an agent's challenge refused before anything is
    written (#7006). A 409 carries the answer that stands in ``body``."""

    def __init__(
        self,
        message: str,
        code: str,
        status_code: int = 422,
        answer: "dict | None" = None,
    ):
        super().__init__(message, code)
        self.status_code = status_code
        if answer is not None:
            self.body = {"answer": answer}


class ConclusionChoiceNeeded(SOCError):
    """A person's merge that must say which conclusion stands on the surviving
    case (#7168), refused before anything is written. ``body`` carries both
    conclusions and the merged-away case's open challenge, so the console can
    ask from the refusal alone."""

    status_code = 422

    def __init__(self, conclusions: dict, challenge: "dict | None", reason_only: bool):
        super().__init__(
            (
                "Say why you chose that conclusion: a choice needs a reason. Nothing "
                "was changed."
                if reason_only
                else "A person's conclusion stands on the case you are merging, and it "
                "differs from this case's or is challenged: choose which conclusion "
                "stands here, and say why. Nothing was changed."
            ),
            "conclusion_choice_required",
        )
        self.body = {"conclusions": conclusions, "open_challenge": challenge}


class TeamRefused(SOCError):
    """A team change the caller can correct.

    Lives here so the case insert, which is storage, can raise it without
    importing the teams module (that module imports auth).
    """

    def __init__(self, message: str, status_code: int = 409):
        super().__init__(message, "TEAM_REFUSED")
        self.status_code = status_code


def default_on_error(default, *, level: str = "exception", passthrough: tuple = ()):
    """Log and return ``default`` if the wrapped function raises.

    For service methods whose callers read a falsy result as "unavailable".
    Pass a factory (``list``, ``dict``) for mutable defaults so callers cannot
    mutate a shared instance. Do not use where the caller needs to tell failure
    apart from a legitimately empty result — raise a `SOCError` there instead.

    ``level`` names the logger method used for the failure. It defaults to
    ``"exception"`` (ERROR plus a traceback), which is right for a failure
    nobody expects. Lower it where the failure is routine and the caller has a
    real fallback — a missing table before the seed runs, pgvector absent — so
    an expected miss does not read as an incident in the log.

    Sync functions only: the wrapper cannot await, so decorating a coroutine
    would catch nothing. That raises at decoration time rather than silently.

    ``passthrough`` names exceptions the caller must see, raised as they are.
    """

    def decorate(fn):
        if isinstance(fn, (staticmethod, classmethod)):
            # Wrapping the descriptor yields a plain function, which then binds
            # ``self`` again — every instance-style call arrives one argument
            # over and fails, and this very decorator swallows the TypeError
            # into ``default``. Put @staticmethod on the outside instead.
            raise TypeError(
                f"default_on_error must be applied under @{type(fn).__name__}, "
                "not over it"
            )
        if inspect.iscoroutinefunction(fn):
            raise TypeError(f"{fn.__qualname__}: default_on_error is sync-only")

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except passthrough:
                raise
            except Exception:
                log = getattr(logging.getLogger(fn.__module__), level)
                log("%s failed", fn.__qualname__)
                return default() if callable(default) else default

        return wrapper

    return decorate
