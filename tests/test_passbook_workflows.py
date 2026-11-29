# SPDX-License-Identifier: Apache-2.0
"""The workflows that build and sign a release run only code named by its commit."""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def test_every_action_a_workflow_runs_is_pinned_to_a_commit():
    """The release workflow holds the key that signs updates. `uses: owner/action@v4` runs whatever that tag
    points at when the job starts, and a tag can be moved: by the action's owner, or by whoever takes over the
    owner's account. A moved tag would run somebody else's code beside that key, and every installed app would
    take the update it signed. A commit cannot be moved. The tag stays in a comment so the pin can be read, and
    bumped on purpose (docs/SIGNING.md, "Updating a pinned action")."""
    loose = []
    for workflow in sorted((REPO / ".github/workflows").glob("*.yml")):
        for number, line in enumerate(workflow.read_text(encoding="utf-8").splitlines(), start=1):
            used = re.match(r"\s*-?\s*uses:\s*(\S+)", line)
            if not used:
                continue
            reference = used.group(1)
            if reference.startswith("./"):
                continue  # this repository's own code, at the commit being built
            if not re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", reference):
                loose.append(f"{workflow.name}:{number}: {reference}")
    assert not loose, "actions not pinned to a commit:\n" + "\n".join(loose)
