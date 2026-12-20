# CTXVYR GitHub Handoff · developer preview

Resume a GitHub pull request from a local MCP client. The tool returns its current commit, linked issues, and observed CI results with source links. Supply the commit from your last session to check whether the revision changed. Missing, pending or unsuccessful checks produce review_required. Passing checks alone do not establish task completion. Repository titles and CI labels are untrusted project data.

## Install

Install Python 3.12 and GitHub CLI. Authenticate with gh auth login using an account that can read the chosen repository. Download and extract this release, then run from its root:

    python -m venv .venv
    .venv/Scripts/python -m pip install -r handoff/requirements.txt

On Linux or macOS use .venv/bin/python. Configure your MCP client with the absolute interpreter and script paths. Example for a client using mcpServers:

    {"mcpServers":{"ctxvyr-handoff":{"command":"C:/tools/ctxvyr/.venv/Scripts/python.exe","args":["C:/tools/ctxvyr/handoff/server.py"],"env":{"CTXVYR_REPO":"mmxb88/CTXVYR-public"}}}}

Ask your assistant to call resume_pull_request for PR 3. Save the revision in your handoff notes and pass it as previous_revision next time. Change CTXVYR_REPO to your own repository. This standalone local preview reads GitHub on demand. It does not store a journal or provide a hosted subscription.

[Report feedback](https://github.com/mmxb88/CTXVYR-MCP-Local/issues)
