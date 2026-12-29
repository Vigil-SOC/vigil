"""Workflows service for discovering, parsing, and executing WORKFLOW.md workflow definitions."""

import asyncio
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.agents.attribution import (
    TrailWriteError,
    note_run_start,
    note_terminal,
    phase_actors,
    plugin_actor,
    principal_id_for_username,
)
from core.agents.queue import new_run_id
from core.agents.run_limits import OverrideRefused, check_overrides, check_wall_minutes
from core.auth import sign_in_runs, sign_ins, tool_principal
from core.auth.principals import SYSTEM_PRINCIPAL_ID
from core.documents.fence import FINDING_NOTE, fenced, fenced_document
from core.findings.anomaly_score import format_anomaly_score
from core.frontmatter import FrontmatterError, split_frontmatter
from core.threat_intel.mitre_lookup import iter_techniques, rank_by_confidence
from core.workflows.custom_workflow_service import CustomWorkflowService
from core.workflows.enablement import disabled_message, is_enabled
from core.workflows.hypothesis_subjects import (
    SubjectsRefused,
    check_subjects,
    kept_subjects,
    statements_of,
)
from core.workflows.looks import LOOK, RUN_MODEL, SETTLE, SUGGESTION
from core.workflows.redecision_hold import LOOKS_OF, NOT_STARTED_HERE, WORKFLOW_ID
from core.workflows.workflow_run_service import WorkflowRunService

logger = logging.getLogger(__name__)

# What a workflow definition runs as, and how a job names one. Both belong to the
# agent layer's vocabulary, so they are stated here once rather than inline.
COMPOSE_RUN_KIND = "compose"
# One agent on its own. The definition is built from the agent when asked for and never
# stored, so it follows the agent and no workflow list has to hide it.
AGENT_RUN_PREFIX = "agent-run-"
# A try of an unsaved agent (#5674): ``agent-try-<run_id>``, defined by the
# manifest its own run row carries. Started only through execute_workflow's
# ``trial_manifest``, never by id.
AGENT_TRY_PREFIX = "agent-try-"
HUNT_RUN_KIND = "hunt"
INVESTIGATE_RUN_KIND = "investigate"
ROOT_CAUSE_RUN_KIND = "root_cause"
ADJUDICATE_RUN_KIND = "adjudicate"
# A lead that starts and steers threat hunts on parts of one objective (#7608).
WIDE_HUNT_RUN_KIND = "wide_hunt"
# hunt and adjudicate drive the hypothesis loop. root_cause does not: it traces
# backward on its own workflow, so a gate on "is this the hunt loop?" must not
# catch it. Everything that asks is_hunt_like reads this set.
HUNT_LIKE_RUN_KINDS = frozenset({HUNT_RUN_KIND, ADJUDICATE_RUN_KIND})
WORKFLOW_SCHEME = "workflow:"


def is_hunt_like(run_kind: Optional[str]) -> bool:
    """True when a run_kind drives the hunt hypothesis loop (hunt, adjudicate)."""
    return run_kind in HUNT_LIKE_RUN_KINDS


def _model_of(spec: Optional[Dict[str, Any]]) -> Optional[str]:
    """The model a run was started on by name (``<provider_type>/<model>``), from
    the start job's one ``model`` field. None when it runs on the assignment."""
    from core.llm.target import choice_route

    return choice_route((spec or {}).get("model"))


def check_run_model(
    choice: Optional[Dict[str, Any]], run_kind: Optional[str]
) -> Optional[Dict[str, str]]:
    """A caller's named model for one run, checked; None when none was named.

    Hunts only: an investigation's model is judged against its Act ceiling, which
    a per-run choice would step around. Raises ModelChoiceRefused with the reason.
    Every start route calls this before it writes a run row or a trail entry."""
    from core.llm.target import ModelChoiceRefused, check_model_choice

    if not choice:
        return None
    if not is_hunt_like(run_kind):
        raise ModelChoiceRefused(
            "Only a hunt can name its model; this "
            f"{run_kind or 'run'} run uses the site's assignment"
        )
    return check_model_choice(choice)


def _origin_value(
    origin_kind: str, person_id: Optional[str], origin_id: Optional[str]
) -> str:
    if origin_kind == "person":
        return person_id or ""
    if origin_kind == "parent":
        return origin_id or ""
    return origin_kind


def _run_token(
    principal: Optional[str],
    *,
    username: Optional[str],
    person_id: Optional[str],
    agent_id: str,
    run_id: str,
    origin: str,
    sid: Optional[str] = None,
    trial: bool = False,
) -> str:
    """The token the run carries. Always re-signed for this run.

    A token this process signed lends its person and sign-in. One that does
    not verify is not carried forward.
    """
    if principal:
        try:
            claims = tool_principal.read(principal)
        except tool_principal.InvalidPrincipal:
            claims = None
        if claims is not None:
            username = username or claims.username
            person_id = person_id or claims.person_id
            sid = sid or claims.sid
    return tool_principal.mint(
        username,
        person_id=person_id,
        agent_id=agent_id,
        run_id=run_id,
        origin=origin,
        ttl=tool_principal.RUN_TTL,
        sid=sid,
        trial=trial,
    )


def _objectives(metadata: Dict[str, Any]) -> List[str]:
    raw = metadata.get("objectives") or []
    if not isinstance(raw, list):
        return []
    return [str(item) for item in raw if str(item).strip()]


# A key carrying None is not an absent key: JSON null reaches TypeScript as a value,
# which a reader checking `=== undefined` takes as one.
def _omit_unset(request: Dict[str, Any]) -> Dict[str, Any]:
    return {key: value for key, value in request.items() if value is not None}


# One statement per line, so an operator can put up more than one belief without a
# second field. Blank lines are spacing rather than an empty hypothesis.
def _asked_hypotheses(parameters: Optional[Dict[str, Any]]) -> List[str]:
    return statements_of(str((parameters or {}).get("hypothesis") or ""))


# None rather than an empty map, because this one goes through `_omit_unset`:
# a key carrying nothing would reach the harness as a statement that the claims
# are about nothing.
def _asked_hypothesis_subjects(
    parameters: Optional[Dict[str, Any]], asked: List[str]
) -> Optional[Dict[str, List[str]]]:
    return kept_subjects((parameters or {}).get("hypothesis_subjects"), asked) or None


# A hunt argues the null against a claim, and neither "idk" nor "credential access"
# can be argued against, though both clear a not-blank check.
#
# A heuristic: it recognises a sentence, not a true one. Four words is the shortest
# real claim in a definition, and a verb is what separates a claim from a topic.
MIN_HYPOTHESIS_WORDS = 4
# Irregular past tenses are listed because "ed " catches only the regular ones.
# Widening admits more claims; a subject label still carries no verb to match.
_TOPIC_VERBS = (
    " is ",
    " are ",
    " was ",
    " were ",
    " has ",
    " have ",
    " had ",
    " been ",
    " will ",
    " can ",
    " could ",
    " does ",
    " do ",
    " did ",
    " ran ",
    " runs ",
    " left ",
    " took ",
    " sent ",
    " got ",
    " made ",
    " came ",
    " went ",
    " saw ",
    " broke ",
    " held ",
    " kept ",
    " lost ",
    " found ",
    " gave ",
    " began ",
    " wrote ",
    " read ",
    " built ",
    " brought ",
    " spoke ",
    " stole ",
    " hid ",
    "s to ",
    "ing ",
    "ed ",
)


def _not_a_claim(statement: str) -> bool:
    words = statement.split()
    if len(words) < MIN_HYPOTHESIS_WORDS:
        return True
    padded = f" {statement.lower()} "
    return not any(verb in padded for verb in _TOPIC_VERBS)


# A hunt tests what it was given, from the definition or from this caller. Neither
# must carry one alone; between them one is, or the run tests nothing.
def _has_trace_target(parameters: Optional[Dict[str, Any]]) -> bool:
    params = parameters or {}
    return any(
        str(params.get(key) or "").strip()
        for key in ("context", "finding_id", "case_id")
    )


def _nothing_to_run(
    workflow: "WorkflowDefinition", parameters: Optional[Dict[str, Any]] = None
) -> str:
    # A trace has no phases and no hypotheses. The target check is separate.
    if workflow.run_kind == ROOT_CAUSE_RUN_KIND:
        return ""
    # A wide hunt's parts are hunts, so its scope is stated the way a hunt's is.
    if is_hunt_like(workflow.run_kind) or workflow.run_kind == WIDE_HUNT_RUN_KIND:
        if workflow.metadata.get("hypotheses"):
            return ""
        asked = _asked_hypotheses(parameters)
        if not asked:
            return "hypotheses"
        return "claims" if all(_not_a_claim(one) for one in asked) else ""
    # The lead's job is the objectives and the body, so an empty phase list is
    # not an empty run. Compose still walks phases, and one with none has nothing.
    if workflow.run_kind == "investigate":
        return ""
    return "" if workflow.phases else "phases"


# Why a wide hunt's start is refused, or "": each zone the site declares, and a
# parts limit of at least one.
def _wide_hunt_refusal(parameters: Optional[Dict[str, Any]]) -> str:
    from core import site

    params = parameters or {}
    zones = params.get("zones") or []
    if not isinstance(zones, list) or not all(isinstance(z, str) for z in zones):
        return "zones must be a list of zone names"
    for zone in zones:
        try:
            site.resolve_zone(zone)
        except ValueError as exc:
            return str(exc)
    parts = params.get("max_parts")
    if parts is not None and (
        isinstance(parts, bool) or not isinstance(parts, int) or parts < 1
    ):
        return "max_parts must be a whole number of at least 1"
    return ""


# The scope and limits the lead works within, as the person set them.
def _wide_hunt_brief(parameters: Optional[Dict[str, Any]]) -> str:
    from core.workflows.wide_hunt import (
        DEFAULT_COST_USD,
        DEFAULT_WALL_MINUTES,
        scope_of,
    )

    params = parameters or {}
    scope = scope_of(params)
    subjects = params.get("hypothesis_subjects") or {}
    lines = ["**Wide hunt scope:**", "- Hypotheses:"]
    for one in scope["hypotheses"]:
        keys = subjects.get(one) or []
        lines.append(
            f"  - {one}" + (f" (Entity Keys: {', '.join(keys)})" if keys else "")
        )
    lines.append(f"- Zones: {', '.join(scope['zones']) or 'none named'}")
    lines.append(f"- Entity Keys: {', '.join(scope['entity_keys']) or 'none named'}")
    parts = params.get("max_parts")
    lines += [
        "",
        "**Limits:**",
        f"- Cost: ${float(params.get('max_cost_usd') or DEFAULT_COST_USD):g} for the lead and every part",
        f"- Time: {int(params.get('max_wall_minutes') or DEFAULT_WALL_MINUTES)} minutes",
        f"- Parts at once: {parts if parts else 'as many as the site allows'}"
        " (read_parts says which limit holds)",
    ]
    return "\n".join(lines)


# A workflow with no or unreadable front matter is one with empty metadata; the
# body is still loaded so the file shows up and the operator can see what is wrong.
def _read_workflow_file(content: str) -> Tuple[Dict[str, Any], str]:
    try:
        metadata, body_start = split_frontmatter(content)
    except FrontmatterError as exc:
        logger.warning("unreadable workflow front matter: %s", exc)
        return {}, content[exc.body_offset :].strip()
    return metadata or {}, content[body_start:].strip()


class WorkflowDefinition:
    """Represents a parsed workflow from a WORKFLOW.md file."""

    def __init__(
        self,
        workflow_id: str,
        file_path: Optional[Path],
        metadata: Dict[str, Any],
        body: str,
        source: str = "file",
        updated_at: Optional[str] = None,
        version: Optional[int] = None,
    ):
        self.id = workflow_id
        self.file_path = file_path
        self.metadata = metadata
        self.body = body
        self.source = source  # "file" or "custom"
        # Custom rows only. File workflows leave this unset so to_dict omits it.
        self.updated_at = updated_at
        # Custom rows carry their row's version. A file workflow declares it in
        # front matter; missing or not an int reads as 1.
        if version is None:
            declared = metadata.get("version")
            version = (
                declared
                if isinstance(declared, int) and not isinstance(declared, bool)
                else 1
            )
        self.version = version

    @property
    def name(self) -> str:
        return self.metadata.get("name", self.id)

    @property
    def description(self) -> str:
        return self.metadata.get("description", "")

    @property
    def phases(self) -> List[Dict[str, Any]]:
        phases = self.metadata.get("phases") or []
        return phases if isinstance(phases, list) else []

    # Derived, never restated: the phase list already says which agents run and
    # in what order, and a second copy is one edit away from disagreeing with it.
    @property
    def agents(self) -> List[str]:
        seen: List[str] = []
        for phase in self.phases:
            agent = (phase or {}).get("agent") or (phase or {}).get("agent_id")
            if agent and agent not in seen:
                seen.append(agent)
        return seen

    # What the phase agents need: a phase's agent brings its tools, so a stored
    # phase.tools list is ignored.
    @property
    def tools_used(self) -> List[str]:
        from core.workflows.playbook_resolver import phases_needs

        seen: List[str] = []
        for needs in phases_needs(self.phases):
            for tool in needs:
                if tool not in seen:
                    seen.append(tool)
        return seen

    # Which loop drives this definition. compose walks the phases in order; hunt
    # runs the hypothesis loop over what the definition states. Declared, because
    # a definition that states hypotheses is asking for a different thing.
    @property
    def run_kind(self) -> str:
        declared = self.metadata.get("run_kind")
        return str(declared) if declared else COMPOSE_RUN_KIND

    @property
    def use_case(self) -> str:
        return self.metadata.get("use_case", "")

    @property
    def trigger_examples(self) -> List[str]:
        examples = self.metadata.get("trigger_examples", [])
        if isinstance(examples, str):
            return [examples]
        return examples

    def to_dict(self, include_body: bool = False) -> Dict[str, Any]:
        """Convert to JSON-serializable dictionary."""
        result = {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "agents": self.agents,
            "tools_used": self.tools_used,
            "use_case": self.use_case,
            "trigger_examples": self.trigger_examples,
            "source": self.source,
            # What a run records as workflow_version, so a run says which edit ran.
            "version": self.version,
            # The console reads this to know a run takes a turn count rather than
            # walking phases, instead of keying off the workflow id.
            "run_kind": self.run_kind,
            # Derived, so the console asks whether a definition drives the
            # hypothesis loop rather than listing the kinds that do. A new
            # hunt-like kind joins HUNT_LIKE_RUN_KINDS and every client follows.
            "hunt_like": is_hunt_like(self.run_kind),
            # The reader shows these. None is an empty list and an empty map,
            # the same shapes the resolver already reads.
            "objectives": _objectives(self.metadata),
            "checkpoints": self._checkpoints_on_wire(),
        }
        if self.source == "custom":
            result["updated_at"] = self.updated_at
        if include_body:
            result["body"] = self.body
        # Custom workflows carry structured phases for the reader pane
        if "phases" in self.metadata:
            result["phases"] = self.metadata["phases"]
        return result

    # Class to "ask" or "auto", validated the same way a run resolves them.
    # An empty declaration is {}, not an omitted key.
    def _checkpoints_on_wire(self) -> Dict[str, Any]:
        from core.workflows.playbook_resolver import _checkpoints

        if not self.metadata.get("checkpoints"):
            return {}
        return _checkpoints(self)


def _agent_run_definition(workflow_id: str) -> Optional[WorkflowDefinition]:
    """One phase holding one agent and its own tools; None for an unknown or disabled agent."""
    from core.agents.manager import CUSTOM_AGENT_ID_PREFIX
    from core.workflows.playbook_resolver import UnknownPlaybook, _profile_for

    try:
        agent = _profile_for(workflow_id.removeprefix(AGENT_RUN_PREFIX))
    except UnknownPlaybook:
        return None
    # An operator (custom-) agent runs as investigate under its manifest: its
    # conclusion reaches the case through the same bridge the built-in's does. A
    # built-in stays the one compose phase holding its own tools.
    if agent.id.startswith(CUSTOM_AGENT_ID_PREFIX) and agent.manifest:
        return _operator_definition(
            workflow_id,
            f"{agent.name} on its own",
            agent.description or f"Runs {agent.name} on one alert or case.",
            agent.manifest,
            list(agent.recommended_tools),
            agent.version,
        )
    return WorkflowDefinition(
        workflow_id=workflow_id,
        file_path=None,
        metadata={
            "name": f"{agent.name} on its own",
            "description": f"Runs {agent.name} on one alert or case, with its own tools.",
            "run_kind": COMPOSE_RUN_KIND,
            "phases": [
                {
                    "id": "agent",
                    "agent": agent.id,
                    "name": agent.name,
                    "instructions": (
                        f"Work the alert or case you were given as {agent.name}, and "
                        "say what you conclude.\n\nExpected output: a verdict with the "
                        "evidence for it, and what a person should do next."
                    ),
                }
            ],
        },
        body="",
    )


def _operator_definition(
    workflow_id: str,
    name: str,
    description: str,
    manifest: str,
    needs: List[str],
    version: Optional[int] = None,
) -> WorkflowDefinition:
    """An operator manifest run as investigate: its conclusion reaches the case
    through the same bridge the built-in's does. ``version`` is the saved
    agent's, which its run records."""
    return WorkflowDefinition(
        workflow_id=workflow_id,
        file_path=None,
        metadata={
            "name": name,
            "description": description,
            "run_kind": INVESTIGATE_RUN_KIND,
            "operator_manifest": manifest,
            "needs": needs,
        },
        body="",
        version=version,
    )


def _trial_definition(workflow_id: str, manifest: str) -> WorkflowDefinition:
    """An unsaved agent's try: built as a stored agent's is, marked so its run
    parks on no approval."""
    from core.agents.operator_manifest import manifest_needs, read_manifest

    doc = read_manifest(manifest)
    agent = str(doc.get("id") or "an unsaved agent")
    definition = _operator_definition(
        workflow_id,
        f"Try of {agent}",
        f"Tries {agent} on one past alert or case, touching nothing.",
        manifest,
        manifest_needs(doc),
    )
    definition.metadata["try"] = True
    # An unsaved file has no version: the run records none, not the default 1.
    definition.version = None
    return definition


def _custom_workflow_to_definition(wf: Dict[str, Any]) -> WorkflowDefinition:
    """
    Adapt a database-backed custom workflow dict into a WorkflowDefinition so
    that existing execution code (build_execution_prompt, execute_workflow)
    can consume it without changes.
    """
    phases = wf.get("phases") or []

    # The same key set a file-based playbook carries, so both resolve identically
    # and agents/tools stay derived from the phases rather than stated beside them.
    metadata = {
        "name": wf.get("name", wf.get("workflow_id")),
        "description": wf.get("description", ""),
        "use_case": wf.get("use_case", ""),
        "trigger_examples": wf.get("trigger_examples") or [],
        "phases": phases,
    }

    body = _render_custom_workflow_body(wf, phases)
    updated_at = wf.get("updated_at")
    if isinstance(updated_at, datetime):
        updated_at = updated_at.isoformat()
    elif updated_at is not None:
        updated_at = str(updated_at)
    return WorkflowDefinition(
        workflow_id=wf["workflow_id"],
        file_path=None,
        metadata=metadata,
        body=body,
        source="custom",
        updated_at=updated_at,
        version=wf.get("version") or 1,
    )


def _render_custom_workflow_body(
    wf: Dict[str, Any], phases: List[Dict[str, Any]]
) -> str:
    """Render a markdown body from structured phases, compatible with
    build_execution_prompt()'s template."""
    from core.workflows.playbook_resolver import phases_needs

    lines: List[str] = []
    lines.append(f"# {wf.get('name', wf.get('workflow_id'))}")
    if wf.get("description"):
        lines.append("")
        lines.append(wf["description"])
    lines.append("")
    lines.append("## Agent Sequence")
    lines.append("")
    for phase, tools in zip(phases, phases_needs(phases)):
        order = phase.get("order", "?")
        name = phase.get("name", f"Phase {order}")
        agent = phase.get("agent_id", "")
        lines.append(f"### Phase {order}: {name} ({agent})")
        if phase.get("purpose"):
            lines.append("")
            lines.append(f"**Purpose:** {phase['purpose']}")
        if tools:
            lines.append("")
            lines.append("**Tools:** " + ", ".join(f"`{t}`" for t in tools))
        steps = phase.get("steps") or []
        if steps:
            lines.append("")
            lines.append("**Steps:**")
            for i, step in enumerate(steps, start=1):
                lines.append(f"{i}. {step}")
        if phase.get("expected_output"):
            lines.append("")
            lines.append(f"**Output:** {phase['expected_output']}")
        if phase.get("approval_required"):
            lines.append("")
            lines.append("**Approval required before executing this phase.**")
        lines.append("")
    return "\n".join(lines).strip()


class WorkflowsService:
    """Service for discovering, parsing, and executing workflow definitions."""

    _BUNDLED_CACHE: Dict[
        Path, Tuple[Tuple[Tuple[str, int], ...], Dict[str, WorkflowDefinition]]
    ] = {}

    def __init__(
        self,
        workflows_dir: Optional[Path] = None,
        custom_workflows: Optional[CustomWorkflowService] = None,
        workflow_runs: Optional[WorkflowRunService] = None,
    ):
        """
        Initialize workflows service.

        Args:
            workflows_dir: Directory containing workflow definitions
                (default: the bundled ``core/workflows/definitions/``)
        """
        if workflows_dir is None:
            workflows_dir = Path(__file__).resolve().parent / "definitions"

        self.workflows_dir = Path(workflows_dir)
        self._custom_workflows = custom_workflows or CustomWorkflowService()
        self._workflow_runs = workflow_runs or WorkflowRunService()
        self._cache: Dict[str, WorkflowDefinition] = {}
        self._cache_loaded_at: Optional[datetime] = None

        # Load workflows on init
        self._load_workflows()

    def _load_workflows(self):
        """Discover and parse all WORKFLOW.md files from the workflows directory."""
        self._cache.clear()

        if not self.workflows_dir.exists():
            logger.warning(f"Workflows directory not found: {self.workflows_dir}")
            return

        resolved_dir = self.workflows_dir.resolve()
        workflow_files = [
            workflow_dir / "WORKFLOW.md"
            for workflow_dir in sorted(self.workflows_dir.iterdir())
            if workflow_dir.is_dir() and (workflow_dir / "WORKFLOW.md").exists()
        ]
        sig = tuple((wf.parent.name, wf.stat().st_mtime_ns) for wf in workflow_files)
        cached = self._BUNDLED_CACHE.get(resolved_dir)
        if cached is not None and cached[0] == sig:
            self._cache = dict(cached[1])
            self._cache_loaded_at = datetime.now()
            return

        for workflow_file in workflow_files:
            workflow_dir = workflow_file.parent
            try:
                content = workflow_file.read_text(encoding="utf-8")
                metadata, body = _read_workflow_file(content)

                workflow_id = workflow_dir.name
                workflow = WorkflowDefinition(
                    workflow_id=workflow_id,
                    file_path=workflow_file,
                    metadata=metadata,
                    body=body,
                )

                self._cache[workflow_id] = workflow
                logger.info(f"Loaded workflow: {workflow_id} ({workflow.name})")

            except Exception as e:
                logger.error(f"Error loading workflow from {workflow_file}: {e}")

        self._BUNDLED_CACHE[resolved_dir] = (sig, dict(self._cache))
        self._cache_loaded_at = datetime.now()
        logger.info(f"Loaded {len(self._cache)} workflows from {self.workflows_dir}")

    def _get_custom_workflow(self, workflow_id: str) -> Optional[WorkflowDefinition]:
        """Fetch a single custom workflow from the database by ID."""
        try:
            raw = self._custom_workflows.get(workflow_id)
        except Exception as e:
            logger.debug(f"Custom workflow lookup failed for {workflow_id}: {e}")
            return None
        if not raw or not raw.get("is_active", True):
            return None
        return _custom_workflow_to_definition(raw)

    def _list_custom_workflows(self) -> List[WorkflowDefinition]:
        """List active custom workflows from the database."""
        try:
            rows = self._custom_workflows.list(active_only=True)
        except Exception as e:
            logger.debug(f"Custom workflow listing failed: {e}")
            return []
        return [_custom_workflow_to_definition(r) for r in rows]

    def list_workflows(self) -> List[Dict[str, Any]]:
        """
        Return metadata for all discovered workflows, merging file-based and
        database-backed custom workflows. Custom workflows are listed first.
        """
        custom = [
            wf.to_dict(include_body=False) for wf in self._list_custom_workflows()
        ]
        file_based = [wf.to_dict(include_body=False) for wf in self._cache.values()]
        return custom + file_based

    def get_workflow(self, workflow_id: str) -> Optional[WorkflowDefinition]:
        """Get a specific workflow by ID (custom workflows take precedence)."""
        if workflow_id.startswith(AGENT_RUN_PREFIX):
            return _agent_run_definition(workflow_id)
        if workflow_id.startswith(AGENT_TRY_PREFIX):
            return self._trial_of(workflow_id)
        custom = self._get_custom_workflow(workflow_id)
        if custom:
            return custom
        return self._cache.get(workflow_id)

    def _trial_of(self, workflow_id: str) -> Optional[WorkflowDefinition]:
        """A try's definition, from the manifest on its own run row."""
        run = self._workflow_runs.get_run(workflow_id.removeprefix(AGENT_TRY_PREFIX))
        context = (run or {}).get("trigger_context") or {}
        manifest = context.get("manifest")
        if (
            not run
            or run.get("workflow_id") != workflow_id
            or context.get("try") is not True
            or not isinstance(manifest, str)
        ):
            return None
        return _trial_definition(workflow_id, manifest)

    def version_of(self, workflow_id: str) -> Optional[int]:
        """Version of a defined workflow, None when the id names none.

        Tolerant: run recording is best-effort, so a failed lookup is None.
        """
        try:
            workflow = self.get_workflow(workflow_id)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"Version lookup failed for {workflow_id}: {exc}")
            return None
        return workflow.version if workflow else None

    def get_workflow_dict(
        self, workflow_id: str, include_body: bool = True
    ) -> Optional[Dict[str, Any]]:
        """Get a specific workflow as a dictionary."""
        workflow = self.get_workflow(workflow_id)
        if workflow:
            return workflow.to_dict(include_body=include_body)
        return None

    # The whole of execution. The playbook decides the order, the agent layer runs
    # it, and this enqueues the run and hands back the id the UI follows.
    async def execute_workflow(
        self,
        workflow_id: str,
        parameters: Dict[str, Any],
        triggered_by: Optional[str] = None,
        # Who started it, when that is not the same fact as what started it.
        # triggered_by doubled as both until a caller had a reason to key on it:
        # a root-cause run's is the handoff it traces back from, which is a join
        # key and reads as nonsense in the "started by" an operator is shown.
        actor: Optional[str] = None,
        # Signed name of the person, when a person started it. The worker carries
        # it opaquely; the invoke endpoint verifies it before binding the caller.
        principal: Optional[str] = None,
        person_id: Optional[str] = None,
        username: Optional[str] = None,
        # person, schedule, alert, or parent. Absent is inferred.
        origin_kind: Optional[str] = None,
        # The parent run, when origin_kind is parent.
        origin_id: Optional[str] = None,
        # A declared zone a hunt starts on (#5212); its selectors become the scope.
        zone: Optional[str] = None,
        # A try of this unsaved manifest (#5674). workflow_id is then ignored: the
        # try is agent-try-<run_id>, bound to no case, its writes refused.
        trial_manifest: Optional[str] = None,
        # A model named for this run only ({provider, model, effort?}); hunts only.
        # The site's assignment is untouched.
        model: Optional[Dict[str, Any]] = None,
        # A look of a hunt (#7611): ``{"of": first run id or None, "n": look}``.
        # None for "of" makes this run its group's first; core/workflows/looks.py.
        look: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Start a workflow as a compose run on the agent layer.

        Returns ``{success, status: "queued", run_id, job_id}``. Progress
        and the outcome are read back through the run record, which the
        agent layer mirrors as each phase completes.
        """
        from core.agents.operator_manifest import operator_request
        from core.agents.queue import build_start_job, enqueue_run

        # One id for one run: the workflow run record and the agent ledger are two
        # views of the same thing, so a mirrored phase needs no id translation.
        run_id = new_run_id()
        trial = trial_manifest is not None
        if trial:
            workflow: Optional[WorkflowDefinition] = _trial_definition(
                f"{AGENT_TRY_PREFIX}{run_id}", trial_manifest
            )
        elif workflow_id.startswith(AGENT_TRY_PREFIX):
            workflow = None
        else:
            workflow = self.get_workflow(workflow_id)
        if not workflow:
            return {"success": False, "error": f"Workflow not found: {workflow_id}"}
        # The re-decision starter calls begin_run and enqueue_run itself. The
        # console, MCP and the handoff all come through here.
        if workflow.id == WORKFLOW_ID:
            return {"success": False, "error": NOT_STARTED_HERE}
        # The one check every starter reaches, the router and the handoff alike.
        if not is_enabled(workflow_id):
            return {
                "success": False,
                "error": disabled_message(workflow_id),
                "disabled": True,
            }
        # The playbook fetch refuses a run with no model; said here too, before a
        # run record is left behind, so the starter hears why.
        from core.llm import target

        try:
            chosen = check_run_model(model, workflow.run_kind)
        except target.ModelChoiceRefused as exc:
            return {"success": False, "error": str(exc), "refused": True}
        assigned = None if chosen else target.resolve_component("investigation")
        if chosen is None and assigned is None:
            return {
                "success": False,
                "error": target.NO_PROVIDER_DETAIL["message"],
                "no_provider": True,
            }
        if look is not None and not is_hunt_like(workflow.run_kind):
            return {
                "success": False,
                "error": "Only a hunt can run as several looks",
                "refused": True,
            }
        # Caught here as well as in the resolver, so a definition with nothing to
        # run is refused before it leaves a run record behind. The two loops read
        # different sections, so they are empty in different ways.
        missing = _nothing_to_run(workflow, parameters)
        if missing == "claims":
            return {
                "success": False,
                "error": (
                    "A hypothesis has to be a claim the hunt can argue against. "
                    '"credential access" names a subject; "credentials taken '
                    'from HOST-42 were reused elsewhere" can be shown false.'
                ),
            }
        if missing == "hypotheses":
            return {
                "success": False,
                "error": (
                    "A hunt needs a hypothesis to test. State one per line in "
                    "Hypothesis -- what a hunt is out to test is a claim about "
                    f"your estate, and {workflow_id} ships none."
                ),
            }
        if missing:
            return {
                "success": False,
                "error": f"Workflow declares no {missing}: {workflow_id}",
            }
        if workflow.run_kind == ROOT_CAUSE_RUN_KIND and not _has_trace_target(
            parameters
        ):
            return {
                "success": False,
                "error": (
                    "A root-cause trace needs a finding to trace. "
                    "Pass context, finding_id, or case_id."
                ),
            }

        # Before a run record exists, so a bad subject leaves none. A subject for a
        # statement no longer asked is dropped, not read: the run never carries it.
        asked = _asked_hypotheses(parameters)
        try:
            check_subjects(_asked_hypothesis_subjects(parameters, asked))
        except SubjectsRefused as exc:
            return {"success": False, "error": str(exc), "refused": True}

        # Resolved before a run record exists, so a refused zone leaves none.
        zoned = None
        if zone:
            if workflow.run_kind != HUNT_RUN_KIND:
                return {
                    "success": False,
                    "error": "A zone scopes a hunt only",
                    "refused": True,
                }
            from core import site

            try:
                zoned = await asyncio.to_thread(site.resolve_zone, zone)
            except ValueError as exc:
                return {"success": False, "error": str(exc), "refused": True}

        # A wide hunt's own scope and limits, checked before a run record exists.
        # A run cannot start one: start_run refuses callers inside a run, and a
        # wide hunt's lead starts threat hunts only.
        wide = workflow.run_kind == WIDE_HUNT_RUN_KIND
        if wide:
            refused = (
                "A run cannot start a wide hunt"
                if origin_kind == "parent"
                else await asyncio.to_thread(_wide_hunt_refusal, parameters)
            )
            if refused:
                return {"success": False, "error": refused, "refused": True}

        workflow_dict = workflow.to_dict(include_body=False)
        run_service = self._workflow_runs
        if principal and not person_id:
            try:
                carried = tool_principal.read(principal)
            except tool_principal.InvalidPrincipal:
                carried = None
            if carried is not None:
                person_id = carried.person_id or principal_id_for_username(
                    carried.username
                )
                username = username or carried.username
        # The sign-in the run follows from: the token's, or a handoff's source run's.
        # Schedule and alert runs have none.
        sid = None
        if principal:
            try:
                sid = tool_principal.read(principal).sid
            except tool_principal.InvalidPrincipal:
                pass
        if not sid and origin_kind == "parent" and origin_id:
            sid = await asyncio.to_thread(sign_in_runs.inherited_sid, origin_id)
        if sid and await asyncio.to_thread(sign_ins.ended_for_compromise, sid):
            return {"success": False, "error": sign_ins.STOP_REASON}
        # Before a row exists: a refused limit must not leave a run queued.
        ceiling = (parameters or {}).get("max_cost_usd")
        minutes = (parameters or {}).get("max_wall_minutes")
        budgets_override: Dict[str, Any] = {}
        if ceiling:
            budgets_override["max_cost_usd"] = ceiling
        if minutes is not None:
            try:
                budgets_override["max_wall_ms"] = check_wall_minutes(minutes) * 60_000
            except OverrideRefused as exc:
                return {"success": False, "error": str(exc), "refused": True}
        overrides = {"budgets": budgets_override} if budgets_override else None
        if overrides is not None:
            try:
                check_overrides(overrides)
            except OverrideRefused as exc:
                return {"success": False, "error": str(exc), "refused": True}
        # A look's brief leaves out what a sibling look can change (#7611).
        prompt = self._build_target_context(parameters, look=look is not None)
        if wide:
            prompt = f"{prompt}\n\n{_wide_hunt_brief(parameters)}"
        # A try's case or finding reaches it through the prompt alone: with no
        # case_id the bridge files no report, proposal, retitle, close or link.
        # The source_* keys are read, never written: the run's read rule follows
        # them, so a source later restricted or deleted hides the try too.
        context = (
            {
                "run_kind": workflow.run_kind,
                "try": True,
                "manifest": trial_manifest,
                "prompt": prompt,
                **_omit_unset(
                    {
                        "source_case_id": (parameters or {}).get("case_id"),
                        "source_finding_id": (parameters or {}).get("finding_id"),
                    }
                ),
            }
            if trial
            else {**dict(parameters or {}), "run_kind": workflow.run_kind}
        )
        if not trial and is_hunt_like(workflow.run_kind):
            # What a later look reads back (core/workflows/looks.py): the model this
            # hunt starts on and its zone. Neither is a run parameter.
            context[RUN_MODEL] = target.choice_route(chosen) or "/".join(assigned)
            if zone:
                context["zone"] = zone
            if look is not None:
                # The first look names itself, so its own reads freeze at its start too.
                context[LOOKS_OF] = look.get("of") or run_id
                context[LOOK] = look["n"]
            # How many looks were suggested and started (#7613), on a hunt's first
            # run only: never a later look, nor the hunt that settles a group, nor
            # a wide hunt's part, which its lead's stamp counts (#7635).
            if (
                (look is None or not look.get("of"))
                and not (triggered_by or "").startswith(SETTLE)
                and "wide_hunt_part" not in (parameters or {})
            ):
                from core.workflows import looks as hunt_looks

                context[SUGGESTION] = await asyncio.to_thread(
                    hunt_looks.stamp,
                    parameters,
                    zone,
                    (look or {}).get("count") or 1,
                )
        if not trial and wide:
            # The shape suggested for this scope, and its parts as what started (#7635).
            from core.workflows import looks as hunt_looks

            context[SUGGESTION] = await asyncio.to_thread(
                hunt_looks.stamp_wide_hunt, parameters
            )
        agents = phase_actors(workflow.phases)
        if agents:
            context["phase_agents"] = agents
        actor_principal = plugin_actor(workflow.run_kind)
        resolved_origin = origin_kind or (
            "person"
            if person_id or principal or username
            else ("alert" if (parameters or {}).get("finding_id") else "schedule")
        )
        who = (
            person_id
            if person_id
            else (None if resolved_origin == "person" else SYSTEM_PRINCIPAL_ID)
        )
        persisted = run_service.begin_run(
            workflow_id=workflow.id,
            workflow_name=workflow.name,
            workflow_source=workflow_dict.get("source", "file"),
            workflow_version=workflow_dict.get("version"),
            # run_kind rides along so finalize_run can label the outcome without a
            # column: the same value the start job below carries.
            trigger_context=context,
            triggered_by=triggered_by,
            triggered_by_principal_id=who,
            run_id=run_id,
            sign_in_id=sid,
        )
        if not persisted:
            return {"success": False, "error": "Could not persist run (DB unavailable)"}
        run_id = persisted

        principal = _run_token(
            principal,
            username=username,
            person_id=person_id,
            agent_id=actor_principal,
            run_id=run_id,
            origin=resolved_origin,
            sid=sid,
            trial=trial,
        )
        origin_value = _origin_value(resolved_origin, person_id, origin_id)
        spec = _omit_unset(
            {
                # A reference, not a path: the layers resolve at run start, so an
                # edited definition reaches the next run.
                "arch": "",
                "playbook": f"{WORKFLOW_SCHEME}{workflow.id}",
                "config": "",
                "prompt": prompt,
                # On the job, not in the playbook: the reference names a definition
                # every run of it shares.
                "hypotheses": asked,
                "hypothesis_subjects": _asked_hypothesis_subjects(parameters, asked),
                "iterations": (parameters or {}).get("iterations"),
                "overrides": overrides,
                # True only: _omit_unset keeps None out, so an unset flag leaves the
                # config's policy rather than pinning every run to this side's.
                "approve_hypotheses": (parameters or {}).get("approve_hypotheses")
                or None,
                "zone": zoned,
                # The worker resolves the playbook on this in place of the
                # assignment; journaled with the run event, so a resume keeps it.
                "model": chosen,
            }
        )
        try:
            await asyncio.to_thread(
                note_run_start,
                run_id=run_id,
                actor=actor_principal,
                origin_kind=resolved_origin,
                origin=origin_value,
                spec=spec,
                model=_model_of(spec),
            )
        except TrailWriteError as exc:
            run_service.finalize_run(
                run_id, status="failed", error="the action could not be recorded"
            )
            logger.error("run %s was not recorded on the trail: %s", run_id, exc)
            return {
                "success": False,
                "error": "the action could not be recorded",
                "run_id": run_id,
            }

        try:
            operator = await asyncio.to_thread(
                operator_request, workflow.metadata, workflow.run_kind
            )
        except Exception as exc:  # noqa: BLE001 - the row must not stay running
            logger.error("run %s: operator fields not resolved: %s", run_id, exc)
            run_service.finalize_run(run_id, status="failed", error=str(exc))
            await asyncio.to_thread(note_terminal, run_id, "failed", "")
            return {"success": False, "error": str(exc), "run_id": run_id}

        try:
            job = build_start_job(
                run_id=run_id,
                # The definition's run_kind, so both entry points queue the same loop.
                run_kind=workflow.run_kind,
                # A custom agent's manifest and skills ride the job, not the trail entry.
                request={**spec, **operator},
                enqueued_by=actor or triggered_by or "api",
                principal=principal,
                actor=actor_principal,
                origin=resolved_origin,
                case_id=context.get("case_id"),
            )
        except SubjectsRefused as exc:  # the row must not stay running
            run_service.finalize_run(run_id, status="failed", error=str(exc))
            await asyncio.to_thread(note_terminal, run_id, "failed", "")
            return {"success": False, "error": str(exc), "run_id": run_id}
        try:
            job_id = await enqueue_run(job)
        except Exception as exc:  # noqa: BLE001
            run_service.finalize_run(
                run_id, status="failed", error=f"Could not enqueue run: {exc}"
            )
            await asyncio.to_thread(note_terminal, run_id, "failed", "")
            logger.error("Could not enqueue workflow run %s: %s", run_id, exc)
            return {
                "success": False,
                "error": "run queue unavailable",
                "run_id": run_id,
            }

        return {
            "success": True,
            "status": "queued",
            "run_id": run_id,
            "job_id": job_id,
            "workflow": workflow_dict,
            "parameters": parameters,
            "executed_at": datetime.now().isoformat(),
        }

    def _build_target_context(
        self, parameters: Dict[str, Any], look: bool = False
    ) -> str:
        """Build a context string from execution parameters.

        ``look``: a look of a hunt (#7611) gets no Case title, status or finding
        count, which an earlier look's retitle, close or linked alerts would set."""
        parts = []

        finding_id = parameters.get("finding_id")
        case_id = parameters.get("case_id")
        context = parameters.get("context", "")
        hypothesis = parameters.get("hypothesis", "")

        if finding_id:
            try:
                from core.storage.database_data_service import DatabaseDataService

                data_service = DatabaseDataService()
                finding = data_service.get_finding(finding_id)
                if finding:
                    # Scored first, then the ones the source named without one.
                    techniques = rank_by_confidence(iter_techniques(finding))
                    technique_str = (
                        ", ".join(
                            str(t.get("technique_id") or t.get("id"))
                            for t in techniques
                        )
                        or "None"
                    )
                    # Title and description are the source's words: fenced, so
                    # nothing they say reads as the brief's.
                    text = "\n".join(
                        str(finding.get(k))
                        for k in ("title", "description")
                        if finding.get(k)
                    )
                    parts.append(f"""**Target Finding:**
- Finding ID: {finding.get('finding_id')}
- Severity: {finding.get('severity')}
- Data Source: {finding.get('data_source')}
- Timestamp: {finding.get('timestamp')}
- Anomaly Score: {format_anomaly_score(finding.get('anomaly_score'))}
- MITRE ATT&CK Techniques: {technique_str}
- Title and description: {FINDING_NOTE}

{fenced(text or 'N/A')}""")
                else:
                    parts.append(
                        f"**Target Finding ID:** {finding_id} (details will be retrieved during execution)"
                    )
            except Exception:
                parts.append(
                    f"**Target Finding ID:** {finding_id} (use get_finding to retrieve details)"
                )

        if case_id:
            try:
                from core.storage.database_data_service import DatabaseDataService

                data_service = DatabaseDataService()
                case = data_service.get_case(case_id)
                if case:
                    # A look's brief leaves out what an earlier look's retitle,
                    # close or linked alerts would set.
                    mutable = (
                        ""
                        if look
                        else f"\n- Title: {case.get('title')}"
                        f"\n- Status: {case.get('status')}"
                    )
                    count = (
                        ""
                        if look
                        else f"\n- Finding Count: {len(case.get('finding_ids', []))}"
                    )
                    parts.append(f"""**Target Case:**
- Case ID: {case.get('case_id')}{mutable}
- Priority: {case.get('priority')}
- Description: {case.get('description', 'N/A')}{count}""")
                    # Another case's run disagrees: a claim to test (#7513).
                    from core.cases.open_disagreements import brief_section

                    if section := brief_section(case_id, caller=True):
                        parts.append(section)
                else:
                    parts.append(
                        f"**Target Case ID:** {case_id} (details will be retrieved during execution)"
                    )
            except Exception:
                parts.append(
                    f"**Target Case ID:** {case_id} (use read_case_shell to retrieve details)"
                )

        if hypothesis:
            parts.append(f"**Hunt Hypothesis:** {hypothesis}")

        if context:
            parts.append(f"**Additional Context:** {context}")

        document = parameters.get("document")
        if document:
            parts.append(
                "\n".join(["**Attached document:**", "", *fenced_document(document)])
            )

        if not parts:
            parts.append(
                "No specific target provided. Use available tools to identify relevant findings and cases."
            )

        return "\n\n".join(parts)
