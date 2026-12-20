# Free CTXVYR Handoff team pilot

Can the next developer tell which CI results still apply after a pull request changes? We are looking for three teams to try a two-PR comparison. You can begin immediately. Allow time for [installation](README.md) separately.

1. Pick two PRs of similar difficulty and two colleagues. On each PR, the first colleague records the initial commit and CI results, then calls CTXVYR to save its first observation. After a new commit arrives, record the current commit, successful checks and outstanding checks from GitHub as the answer key. Keep it with the first colleague.
2. Give the second colleague one PR number at a time. Use the team's usual handoff for one PR and CTXVYR for the other. Both MCP clients must use the same private history directory on the same machine. Time each attempt from receipt of the PR number until the colleague identifies the current commit, available evidence and next check. Use a stable head and CI state during each timed attempt.
3. Compare each decision to its answer key. Count claims that a check passed on the new commit without supporting evidence. Separately count passed checks unnecessarily flagged for another review. Record incomplete attempts too. If repeating the experiment, reverse the method order with two fresh PRs.

| Method | Seconds | Correct decision? | Unsupported passes | Unnecessary alerts |
| --- | ---: | --- | ---: | ---: |
| Usual handoff | | | | |
| CTXVYR | | | | |

[Join or share aggregate results](https://github.com/mmxb88/CTXVYR-MCP-Local/issues/new?template=handoff-pilot.yml). English and French responses are welcome. Indicate whether you would use it again, what capability is missing and what monthly price your team would consider. Keep private URLs, logs, client names and contact details out of public issues. No subscription is created.

[Protocole en français](PILOTE.md)
