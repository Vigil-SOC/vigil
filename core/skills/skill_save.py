"""An operator skill saved with its audit entry: POST /api/skills and MCP save_skill."""

from typing import Dict, List, Optional

from core.skills.skill_hold import digest_of
from core.skills.skill_library import (
    Skill,
    load_skills,
    skill_roots,
    write_operator_skill,
)
from core.storage.config_service import audited_change


def skill_record(skill: Skill) -> Dict[str, str]:
    """What the trail keeps of a skill on disk: its name, description and content
    digest. The digest's first 16 characters: the trail redacts a longer hex run."""
    return {
        "name": skill.name,
        "description": skill.description,
        "digest": digest_of(skill.path)[:16],
    }


def current_records(names: List[str]) -> Dict[str, Dict[str, str]]:
    """``skill_record`` of each of ``names`` loaded now; a missing one is left out."""
    loaded = {item.name: item for item in load_skills(skill_roots())}
    return {n: skill_record(loaded[n]) for n in names if n in loaded}


def save_operator_skill(
    changed_by: str,
    name: str,
    description: str,
    body: str,
    source: Optional[str] = None,
    version: Optional[int] = None,
) -> Skill:
    """``write_operator_skill``, recorded first: a refused entry writes nothing, a
    refused write records nothing. SkillError says why a save was refused."""
    old = current_records([name]).get(name)
    with audited_change(
        changed_by,
        config_type="skill",
        config_key=name,
        action="update" if old else "create",
        old_value=old,
        new_value={
            "name": name,
            "description": description,
            "body": body,
            "source": source,
        },
    ):
        return write_operator_skill(
            name, description, body, source=source, expected_version=version
        )
