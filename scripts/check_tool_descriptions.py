#!/usr/bin/env python3
# Every agent tool's description rides on each model call of an agent granted
# it, used or not (#6036). Keep each short: what it does, when, its main
# arguments. A longer reference goes in a skill's references/ and the
# description ends with the read_skill call that reads it.

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.llm.tool_schemas import ALL_TOOLS  # noqa: E402

LIMIT = 600


def main() -> int:
    over = [
        (t["name"], len(t.get("description") or ""))
        for t in ALL_TOOLS
        if len(t.get("description") or "") > LIMIT
    ]
    if over:
        print(f"tool-description gate: {len(over)} over {LIMIT} characters\n")
        for name, size in over:
            print(f"  {name}: {size}")
        print(
            "\nShorten it to what the tool does, when to use it and its main"
            "\narguments. Move the rest, unchanged, to"
            "\ncore/skills/library/detection-evaluation/references/<tool>.md (or"
            "\nanother skill's references/) and end the description with the"
            '\nread_skill("<skill>", file="references/<tool>.md") call.'
        )
        return 1

    print(f"tool-description gate: {len(ALL_TOOLS)} tools, each at most {LIMIT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
