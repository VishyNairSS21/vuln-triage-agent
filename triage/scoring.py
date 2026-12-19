"""STEP 3: group findings into Issues and rank them with a plain, explainable formula.

An Issue = one vulnerability (one Nessus plugin) across ALL the hosts it shows up on.
Fixing one issue usually means one patch, so ranking issues is more useful than
ranking 400 individual rows.

The ranking is normal code on purpose, NOT the AI. That way the order is
repeatable and you can explain exactly why something is #1 in an interview.
The AI (agent.py) explains and answers questions on top of this ranking.
"""
from dataclasses import dataclass, field

RISK_TO_BASE = {"critical": 9.0, "high": 7.5, "medium": 5.0, "low": 2.0, "none": 0.0}


@dataclass
class Issue:
    id: str                       # we use the Nessus plugin id
    name: str
    risk: str
    cvss: float | None
    cves: list[str]
    hosts: list[str]
    ports: list[str]
    solution: str
    synopsis: str
    description: str
    plugin_output: str
    in_kev: bool
    kev_entries: list[dict]
    ransomware: bool = False
    score: float = 0.0
    tier: str = ""
    reasons: list[str] = field(default_factory=list)


TIER_LABELS = {
    "P0": "Fix now (actively exploited)",
    "P1": "Fix this week (critical)",
    "P2": "Fix this sprint (high)",
    "P3": "Schedule (medium)",
    "P4": "Backlog (low)",
}


def score_issue(issue: Issue) -> None:
    """Fill in issue.score (0 to 100), issue.tier and issue.reasons.

    Formula:
      base      = CVSS score (or a default from the risk label) times 6   -> 0 to 60
      KEV bonus = +35 if the CVE is on CISA's exploited list
      ransomware= +5 more if KEV says ransomware groups use it
      spread    = +1 per extra affected host, up to +5
    Tier rules: anything in KEV is P0 no matter what CVSS says.
    """
    base = issue.cvss if issue.cvss is not None else RISK_TO_BASE.get(issue.risk, 0.0)
    score = base * 6
    issue.reasons = [f"base severity {base} (CVSS or risk label)"]

    if issue.in_kev:
        score += 35
        issue.reasons.append("on CISA KEV: attackers are exploiting this right now")
        if issue.ransomware:
            score += 5
            issue.reasons.append("KEV says it is used in ransomware campaigns")

    extra_hosts = len(issue.hosts) - 1
    if extra_hosts > 0:
        score += min(5, extra_hosts)
        issue.reasons.append(f"affects {len(issue.hosts)} hosts")

    issue.score = round(min(score, 100), 1)

    if issue.in_kev:
        issue.tier = "P0"
    elif base >= 9.0:
        issue.tier = "P1"
    elif base >= 7.0:
        issue.tier = "P2"
    elif base >= 4.0:
        issue.tier = "P3"
    else:
        issue.tier = "P4"


def build_issues(findings: list) -> list[Issue]:
    """Group findings by plugin id, score each group, return highest score first."""
    groups: dict[str, list] = {}
    for f in findings:
        groups.setdefault(f.plugin_id, []).append(f)

    issues = []
    for pid, items in groups.items():
        first = items[0]
        cvss_values = [i.cvss for i in items if i.cvss is not None]
        kev_entries, seen = [], set()
        for i in items:
            for e in i.kev_entries:
                if e["cveID"] not in seen:
                    seen.add(e["cveID"])
                    kev_entries.append(e)
        issue = Issue(
            id=pid,
            name=first.name,
            risk=first.risk,
            cvss=max(cvss_values) if cvss_values else None,
            cves=sorted({c for i in items for c in i.cves}),
            hosts=sorted({i.host for i in items}),
            ports=sorted({i.port for i in items if i.port and i.port != "0"}),
            solution=first.solution,
            synopsis=first.synopsis,
            description=first.description,
            plugin_output=first.plugin_output,
            in_kev=any(i.in_kev for i in items),
            kev_entries=kev_entries,
            ransomware=any(e.get("knownRansomwareCampaignUse", "").lower() == "known"
                           for e in kev_entries),
        )
        score_issue(issue)
        issues.append(issue)

    issues.sort(key=lambda x: (-x.score, x.name))
    return issues


def scan_overview(findings: list, issues: list[Issue]) -> dict:
    """Small summary of the whole scan, used by the report and by the agent."""
    tiers: dict[str, int] = {}
    for i in issues:
        tiers[i.tier] = tiers.get(i.tier, 0) + 1
    return {
        "total_findings": len(findings),
        "unique_issues": len(issues),
        "hosts_scanned": len({f.host for f in findings}),
        "issues_in_kev": sum(1 for i in issues if i.in_kev),
        "issues_per_tier": dict(sorted(tiers.items())),
    }
