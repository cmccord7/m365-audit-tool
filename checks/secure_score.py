"""checks/secure_score.py - Pulls Microsoft Secure Score and the biggest improvement opportunities."""
import re
from graph import GraphClient, GraphError

TOP_ACTIONS = 5


def strip_html(text):
    """Microsoft's remediation text contains HTML tags; remove them for plain output."""
    return re.sub(r"<[^>]+>", "", text or "").strip()


def run(graph):
    """Run the Secure Score check. Returns score details, top actions, and findings."""
    findings = []

    # $top=1 = only the newest daily snapshot (Graph returns newest first)
    try:
        scores = graph.get("/security/secureScores", params={"$top": 1}).get("value", [])
    except GraphError as e:
        # Tenants without security licensing don't have the backend that computes the score.
        # Report it as skipped instead of crashing the whole audit.
        return {"available": False, "reason": str(e), "findings": []}

    if not scores:
        # Brand-new tenants may not have a score calculated yet
        return {"available": False, "reason": "no score calculated for this tenant yet", "findings": []}

    latest = scores[0]
    current = latest.get("currentScore", 0)
    maximum = latest.get("maxScore", 0)
    percent = round(current / maximum * 100) if maximum else 0  # guard against divide-by-zero

    # Control details, keyed by ID so we can look them up from the snapshot
    profiles = {p["id"]: p for p in graph.get_all("/security/secureScoreControlProfiles")}

    # How many points is each control missing?
    gaps = []
    for control in latest.get("controlScores", []):
        profile = profiles.get(control["controlName"])
        if not profile or profile.get("deprecated"):
            continue
        missing = (profile.get("maxScore") or 0) - (control.get("score") or 0)
        if missing > 0:
            gaps.append({
                "title": profile.get("title", control["controlName"]),
                "missing_points": round(missing, 1),
                "category": control.get("controlCategory", ""),
                "remediation": strip_html(profile.get("remediation")),
            })

    # Biggest missing points first; the top ones are the best return on effort
    gaps.sort(key=lambda g: g["missing_points"], reverse=True)
    top_actions = gaps[:TOP_ACTIONS]

    if percent < 70:
        findings.append({
            "check": "Secure Score",
            "severity": "High" if percent < 40 else "Medium",
            "title": f"Microsoft Secure Score is {percent}% ({current:.0f} / {maximum:.0f})",
            "detail": "Microsoft's own assessment of the tenant's security configuration.",
            "affected": [f"{a['title']} (+{a['missing_points']} pts)" for a in top_actions],
            "remediation": "Start with the highest-point actions listed above "
                           "(Microsoft Defender portal > Exposure management > Secure Score > Recommended actions).",
        })

    return {"available": True, "current": current, "max": maximum, "percent": percent,
            "date": latest.get("createdDateTime", "")[:10], "top_actions": top_actions,
            "findings": findings}


if __name__ == "__main__":
    result = run(GraphClient())

    if not result["available"]:
        print(f"Secure Score skipped: {result['reason']}")
    else:
        print(f"Secure Score: {result['current']:.0f} / {result['max']:.0f} "
              f"({result['percent']}%) as of {result['date']}")
        print(f"\nTop {len(result['top_actions'])} improvement actions:")
        for a in result["top_actions"]:
            print(f"  +{a['missing_points']:>5} pts  [{a['category']}] {a['title']}")

    print(f"\n{len(result['findings'])} finding(s):")
    for f in result["findings"]:
        print(f"  [{f['severity']}] {f['title']}")