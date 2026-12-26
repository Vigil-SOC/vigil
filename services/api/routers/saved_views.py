"""Saved views on Cases and Triage: a list's URL query under a name, private or
shared with one of the person's teams (#6865).

Any signed-in person manages its own views. A person sees its own views and every
view on a team it is on, archived teams included; the owner and that team's
members may rename or delete one, and only the owner changes who it is shared
with. A view grants nothing: the screen it opens keeps its own gates.

A hidden-identity reader, a wall display included (#7119), opens views: the list is
covered and its reply edge hides what a saved filter holds; a view with free-text
search is left out of it, as that search is refused them. Create, change and
delete stay refused to them: the first two echo a filter, and none is a read.
"""

import uuid
from typing import Literal, Optional
from urllib.parse import parse_qsl

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from core.auth.permissions import HIDE_SCOPE_KEY, SEARCH_PARAMS, covered, teams_of
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.models import SavedView, Team, User
from core.time import utcnow
from services.api.middleware.auth import get_current_active_user

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/saved-views", tags=["saved-views"], auth=Auth.REQUIRED
)

Screen = Literal["cases", "triage"]
NAME_MAX = 100
QUERY_MAX = 4000


class SavedViewOut(BaseModel):
    id: str
    screen: Screen
    name: str
    query: str
    team_id: Optional[str] = None
    team_name: Optional[str] = None
    team_archived: bool = False
    # the owner's alone may change who it is shared with
    mine: bool


class ShareTeam(BaseModel):
    id: str
    name: str


class SavedViewList(BaseModel):
    views: list[SavedViewOut]
    # the live teams this person may share a view with
    teams: list[ShareTeam]


class SavedViewCreate(BaseModel):
    screen: Screen
    name: str = Field(max_length=NAME_MAX * 2)
    query: str = Field(max_length=QUERY_MAX)
    team_id: Optional[str] = None


class SavedViewChange(BaseModel):
    """Only the fields sent change; ``team_id`` null makes the view private."""

    name: Optional[str] = Field(default=None, max_length=NAME_MAX * 2)
    team_id: Optional[str] = None


def _clean_name(raw: str) -> str:
    name = " ".join((raw or "").split())
    if not name:
        raise HTTPException(status_code=400, detail="A view needs a name.")
    if len(name) > NAME_MAX:
        raise HTTPException(
            status_code=400, detail=f"A view name can be at most {NAME_MAX} characters."
        )
    return name


def _live_teams(session: Session, mine: frozenset) -> list[Team]:
    """The teams of ``mine`` that are not archived: the ones a view may be shared with."""
    if not mine:
        return []
    return list(
        session.scalars(
            select(Team)
            .where(Team.team_id.in_(mine), Team.archived_at.is_(None))
            .order_by(func.lower(Team.name))
        )
    )


def _refuse_share(session: Session, team_id: Optional[str], mine: frozenset) -> None:
    if team_id and team_id not in {t.team_id for t in _live_teams(session, mine)}:
        raise HTTPException(
            status_code=400,
            detail="You can share a view only with a team you are on that is not archived.",
        )


def _free_text(query: str) -> bool:
    return any(k in SEARCH_PARAMS and v.strip() for k, v in parse_qsl(query))


def _out(view: SavedView, me: str, teams: dict[str, Team]) -> SavedViewOut:
    team = teams.get(view.team_id) if view.team_id else None
    return SavedViewOut(
        id=view.view_id,
        screen=view.screen,
        name=view.name,
        query=view.query,
        team_id=view.team_id,
        team_name=team.name if team else None,
        team_archived=bool(team and team.archived_at),
        mine=view.principal_id == me,
    )


def _teams(session: Session, team_ids: set) -> dict[str, Team]:
    if not team_ids:
        return {}
    return {
        t.team_id: t
        for t in session.scalars(select(Team).where(Team.team_id.in_(team_ids)))
    }


def _editable(session: Session, view_id: str, me: str) -> tuple[SavedView, frozenset]:
    """The view, when ``me`` owns it or is on its team; else 404, so nothing leaks."""
    mine = teams_of(me, session)
    view = session.get(SavedView, view_id, with_for_update=True)
    if view is None or not (
        view.principal_id == me or (view.team_id and view.team_id in mine)
    ):
        raise HTTPException(status_code=404, detail="No such view.")
    return view, mine


@router.get("", response_model=SavedViewList)
@covered(hides=True)
def list_views(
    screen: Screen,
    request: Request,
    session: UnitOfWorkSession,
    user: User = Depends(get_current_active_user),
):
    """This person's views on ``screen`` and its teams' views, by name."""
    me = user.principal_id
    mine = teams_of(me, session)
    views = list(
        session.scalars(
            select(SavedView)
            .where(
                SavedView.screen == screen,
                or_(SavedView.principal_id == me, SavedView.team_id.in_(mine)),
            )
            .order_by(func.lower(SavedView.name), SavedView.created_at)
        )
    )
    if request.scope.get(HIDE_SCOPE_KEY):
        # Free text names a real value no pattern can find, and a hidden reader's own
        # search is refused: a view holding one is not offered to them.
        views = [v for v in views if not _free_text(v.query)]
    teams = _teams(session, {v.team_id for v in views if v.team_id})
    return SavedViewList(
        views=[_out(v, me, teams) for v in views],
        teams=[
            ShareTeam(id=t.team_id, name=t.name) for t in _live_teams(session, mine)
        ],
    )


@router.post("", response_model=SavedViewOut, status_code=201)
def create_view(
    body: SavedViewCreate,
    session: UnitOfWorkSession,
    user: User = Depends(get_current_active_user),
):
    """Save a list's query under a name, private or on one of this person's live teams."""
    me = user.principal_id
    name = _clean_name(body.name)
    _refuse_share(session, body.team_id, teams_of(me, session))
    now = utcnow()
    view = SavedView(
        view_id=f"view-{uuid.uuid4().hex[:12]}",
        screen=body.screen,
        name=name,
        query=body.query.lstrip("?"),
        principal_id=me,
        team_id=body.team_id or None,
        created_at=now,
        updated_at=now,
    )
    session.add(view)
    session.flush()
    return _out(view, me, _teams(session, {view.team_id} - {None}))


@router.patch("/{view_id}", response_model=SavedViewOut)
def change_view(
    view_id: str,
    body: SavedViewChange,
    session: UnitOfWorkSession,
    user: User = Depends(get_current_active_user),
):
    """Rename a view (owner or a member of its team), or change its sharing (owner only)."""
    me = user.principal_id
    view, mine = _editable(session, view_id, me)
    if body.name is not None:
        view.name = _clean_name(body.name)
    if "team_id" in body.model_fields_set and (body.team_id or None) != view.team_id:
        if view.principal_id != me:
            raise HTTPException(
                status_code=403, detail="Only its owner can change who sees a view."
            )
        _refuse_share(session, body.team_id, mine)
        view.team_id = body.team_id or None
    view.updated_at = utcnow()
    session.flush()
    return _out(view, me, _teams(session, {view.team_id} - {None}))


@router.delete("/{view_id}", status_code=204)
def delete_view(
    view_id: str,
    session: UnitOfWorkSession,
    user: User = Depends(get_current_active_user),
):
    """Delete a view this person owns, or one on a team it is on."""
    view, _ = _editable(session, view_id, user.principal_id)
    session.delete(view)
    return Response(status_code=204)
