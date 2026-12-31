"""Only the saved key selects the workspace. Validate both preview and issue IDs."""

from uuid import UUID

from core.config import is_integration_enabled
from core.integrations._base.config import resolve

from .client import Client, LinearError, verify_url
from .descriptor import LINEAR


def settings():
    return resolve(LINEAR) if is_integration_enabled("linear") else {}


def destination(cfg):
    return {k: cfg.get(k) or None for k in ("workspace_id", "team_id", "project_id")}


def enabled(cfg):
    return bool(
        cfg.get("ticketing")
        and cfg.get("api_key")
        and cfg.get("workspace_id")
        and cfg.get("team_id")
    )


def discover(client, team_id=None):
    try:
        org = client.call("query Workspace { organization { id name } viewer { id } }")[
            "organization"
        ]
        teams = client.connection()
        if team_id and not any(t["id"] == team_id for t in teams):
            raise LinearError("Team unavailable for this key.")
        return {
            "workspace": org,
            "teams": teams,
            "projects": client.connection(team_id) if team_id else [],
        }
    except (TypeError, KeyError, AttributeError):
        raise LinearError() from None


def checked_client(expected, *, recovery=False, test=False):
    return _checked_destination(expected, recovery=recovery, test=test)[0]


def destination_names(expected):
    """Only return labels for the verified, configured destination."""
    _, data = _checked_destination(expected)
    team = data["team"]
    project = team["projects"]["nodes"][0] if expected["project_id"] else {}
    return {
        "workspace": data["organization"].get("name"),
        "team": team.get("name"),
        "team_key": team.get("key"),
        "project": project.get("name"),
    }


def _checked_destination(expected, *, recovery=False, test=False):
    cfg = settings()
    if not (enabled(cfg) or (test and cfg.get("api_key"))):
        raise LinearError("Linear ticketing is unavailable.")
    if (not recovery and destination(cfg) != expected) or cfg.get(
        "workspace_id"
    ) != expected["workspace_id"]:
        raise LinearError("Destination changed. Refresh the case.")
    if not expected["workspace_id"] or not expected["team_id"]:
        raise LinearError("Check the configured workspace and team.")
    client = Client(cfg["api_key"])
    # Only the admin picker needs enumeration. A project must be reachable
    # through this exact team, not merely visible to the workspace key.
    project_id = expected["project_id"]
    variables = {"team": expected["team_id"]}
    if project_id:
        variables["project"] = project_id
        query = """query ProjectDestination($team: String!, $project: ID!) {
            organization { id name }
            viewer { id }
            team(id: $team) {
                id name key archivedAt
                projects(first: 1, includeSubTeams: false, filter: {id: {eq: $project}}) {
                    nodes { id name archivedAt }
                }
            }
        }"""
    else:
        query = """query TeamDestination($team: String!) {
            organization { id name }
            viewer { id }
            team(id: $team) { id name key archivedAt }
        }"""
    data = client.call(query, variables)
    try:
        team = data["team"]
        if (
            not data["viewer"]["id"]
            or data["organization"]["id"] != expected["workspace_id"]
            or team["id"] != expected["team_id"]
            or team["archivedAt"] is not None
        ):
            raise LinearError("Check the configured workspace and team.")
        if project_id:
            nodes = team["projects"]["nodes"]
            if (
                len(nodes) != 1
                or nodes[0]["id"] != project_id
                or nodes[0]["archivedAt"] is not None
            ):
                raise LinearError("Project unavailable for this team.")
    except (TypeError, KeyError, IndexError):
        raise LinearError("Cannot verify the Linear destination.") from None
    return client, data


def verified(issue, expected, uid=None, *, created=False):
    try:
        actual = str(UUID(issue["id"]))
        team = issue["team"]
        project = issue["project"]
        if (
            (uid and uid != actual)
            or team["id"] != expected["team_id"]
            or team["archivedAt"] is not None
            or (created and not expected["project_id"] and project is not None)
            or (
                project is not None
                and (not project["id"] or project["archivedAt"] is not None)
            )
            or (
                expected["project_id"]
                and (not project or project["id"] != expected["project_id"])
            )
        ):
            raise LinearError("Issue identity or destination does not match.")
        key = issue["identifier"]
        return {"uuid": actual, "identifier": key, "url": verify_url(issue["url"], key)}
    except (TypeError, KeyError, AttributeError, ValueError):
        raise LinearError() from None
