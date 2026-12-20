"""Compare the checks returned by GitHub for two PR observations."""
from collections import defaultdict

FAILURES = {"FAILURE", "ERROR", "TIMED_OUT", "ACTION_REQUIRED", "STARTUP_FAILURE"}


def group_checks(checks):
    groups = defaultdict(list)
    for check in checks:
        groups[check.get("name")].append(check)
    return groups


def review_checks(current, prior, requested_revision=""):
    compatible = prior is not None and (
        not requested_revision or requested_revision.lower() == prior["revision"].lower()
    )
    before = group_checks(prior["checks"] if compatible else [])
    after = group_checks(current)
    review = {
        "baseline_revision": prior["revision"] if compatible else None,
        "baseline_available": compatible,
        "no_current_checks": not bool(current),
        "regressed": [],
        "needs_attention": [],
        "no_longer_observed": [],
        "ambiguous_names": [],
    }
    for name in sorted(before.keys() | after.keys(), key=lambda value: value or ""):
        previous = before.get(name, [])
        latest = after.get(name, [])
        if not name or len(previous) > 1 or len(latest) > 1:
            review["ambiguous_names"].append(name)
            review["needs_attention"].extend(c for c in latest if c["result"] != "SUCCESS")
        elif not latest:
            review["no_longer_observed"].extend(previous)
        elif latest[0]["result"] != "SUCCESS":
            if previous and previous[0]["result"] == "SUCCESS" and latest[0]["result"] in FAILURES:
                review["regressed"].append(latest[0])
            else:
                review["needs_attention"].append(latest[0])
    return review
