from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from aco.journal import Journal, digest


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def record(root, repo, number, observation, started):
    path = Path(root)
    if not path.is_absolute():
        raise ValueError("CTXVYR_HISTORY_DIR must be an absolute local path.")
    project = f"github.com/{repo.lower()}/pull/{number}"
    with Journal(path, project) as journal:
        state = journal.recover(as_of=utc_now())
        previous = next(iter(state["current"]), None)
        if previous and previous["at"] > started:
            raise RuntimeError("Another observation was recorded during this request. Retry.")
        content = {"revision": observation["revision"], "checks": observation["observed_checks"]}
        value = {"content": content, "sha256": digest(content)}
        if previous is None or previous["value"] != value:
            identifier = uuid4().hex
            event = dict(id=identifier, key="github-ci", kind="evidence", at=utc_now(),
                         version=previous["version"] + 1 if previous else 1,
                         supersedes=previous["id"] if previous else None, expires=None,
                         source=observation["pull_request"], evidence=[], value=value)
            journal.commit(identifier, [event])
        return previous["value"]["content"] if previous else None
