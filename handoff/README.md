# CTXVYR GitHub Handoff · developer preview

Resume a GitHub pull request from a local MCP client. The tool returns its current commit, linked issues, and observed CI results with source links. Supply the commit from your last session to check whether the revision changed. Missing, pending or unsuccessful checks produce review_required. Passing checks alone do not establish task completion. Repository titles and CI labels are untrusted project data.

## Install

Install Python 3.12 and GitHub CLI. Authenticate with gh auth login using an account that can read the chosen repository. Download and extract this release, then run from its root:

    python -m venv .venv
    .venv/Scripts/python -m pip install -r handoff/requirements.txt

On Linux or macOS use .venv/bin/python. Configure your MCP client with the absolute interpreter and script paths. Example for a client using mcpServers:

    {"mcpServers":{"ctxvyr-handoff":{"command":"C:/tools/ctxvyr/.venv/Scripts/python.exe","args":["C:/tools/ctxvyr/handoff/server.py"],"env":{"CTXVYR_REPO":"mmxb88/CTXVYR-public","CTXVYR_HISTORY_DIR":"C:/Users/YOU/ctxvyr-history"}}}}

Set CTXVYR_HISTORY_DIR to an absolute private directory owned by your OS account. Point both clients at the same directory and repository. Ask the first client to resume PR 3, close it, then ask the second to resume PR 3. The second response includes the previous revision and observed CI results. If the head moved, revision_changed is true. The first read has no previous observation.

The journal stores commit IDs, check names, results and links locally. Identical observations are deduplicated. Restrict directory access when using private repositories. To erase local history, stop both clients and remove the dedicated history directory. Omitting CTXVYR_HISTORY_DIR keeps stateless operation. An explicit previous_revision overrides the comparison baseline.

[Report feedback](https://github.com/mmxb88/CTXVYR-MCP-Local/issues)
## Codex configuration

Add this table to the Codex MCP configuration and replace the paths and repository. Use the same private history directory for the second client.

    [mcp_servers.ctxvyr_handoff]
    command = "C:/tools/ctxvyr/.venv/Scripts/python.exe"
    args = ["C:/tools/ctxvyr/handoff/server.py"]
    env = { CTXVYR_REPO = "mmxb88/CTXVYR-MCP-Local", CTXVYR_HISTORY_DIR = "C:/Users/YOU/ctxvyr-history" }

Request resume_pull_request with the pull request number. Save the returned revision when validating a client installation.

After a new commit, check that previous_revision still matches the first observation and that revision_changed is true. Review the CI results attached to the current revision.

On Windows, two independent Codex app-server sessions observed commits c4d5e46 and bb38748 on PR 1. The second call returned the first revision and revision_changed=true. The PR had no CI checks and returned review_required.

Cline core 0.2.3 (default MCP client and manager) then read commit be1ca71, recovered bb38748 from the same journal and flagged the change. This test called the client engines directly on one machine. The graphical interfaces and model-selected tool invocation were outside its scope.
## Review changed CI evidence

Ask “Which checks need my attention since the last handoff?” after calling resume_pull_request. The ci_review field shows newly failing checks that passed in the comparison observation, other current checks without a successful result, and checks no longer visible. Each entry retains its source link when GitHub supplies one. For example, if build passed on A and fails on B while lint disappears, build appears in regressed and lint in no_longer_observed.

Comparisons use the last saved observation, including changes on the same commit. On first use or when an explicit baseline commit differs from the saved observation, baseline_available is false and current problems are still reported. Duplicate or missing names appear in ambiguous_names and require manual review. GitHub can return a partial set of checks; this summary covers the observed checks and cannot establish branch protection requirements.
