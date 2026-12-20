"""Read GitHub evidence for a pull request in the operator-selected repository."""
import json
import os
import re
import subprocess

from mcp.server.fastmcp import FastMCP

server = FastMCP("CTXVYR GitHub Handoff")


@server.tool()
def resume_pull_request(number: int, previous_revision: str = "") -> dict[str, object]:
    """Read the current PR revision, linked issues and observed CI evidence."""
    repo = os.environ.get("CTXVYR_REPO", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or number < 1:
        raise ValueError("Set CTXVYR_REPO to owner/repository and supply a positive PR number.")
    if previous_revision and not re.fullmatch(r"[0-9a-fA-F]{40}", previous_revision):
        raise ValueError("Use the full previous commit SHA.")
    fields = "number,title,url,state,headRefOid,closingIssuesReferences,statusCheckRollup"
    result = subprocess.run(
        ["gh", "pr", "view", str(number), "-R", "github.com/" + repo, "--json", fields],
        capture_output=True, text=True, encoding="utf-8", timeout=30,
    )
    if result.returncode:
        raise RuntimeError("GitHub read failed. Check repository access and gh authentication.")
    pr = json.loads(result.stdout)
    checks = []
    for item in pr.get("statusCheckRollup") or []:
        checks.append({
            "name": item.get("name") or item.get("context"),
            "result": item.get("conclusion") or item.get("state") or item.get("status"),
            "url": item.get("detailsUrl") or item.get("targetUrl"),
        })
    passed = bool(checks) and all(c["result"] == "SUCCESS" for c in checks)
    return {
        "pull_request": pr["url"], "title": pr["title"], "state": pr["state"],
        "revision": pr["headRefOid"], "linked_issues": pr["closingIssuesReferences"],
        "observed_checks": checks,
        "previous_revision": previous_revision or None,
        "revision_changed": previous_revision.lower() != pr["headRefOid"] if previous_revision else None,
        "assessment": "observed_checks_passed" if passed else "review_required",
        "merge_authorized": False,
    }


if __name__ == "__main__":
    server.run()


