"""STEP 1: read a Nessus CSV export and turn every row into a clean Finding object.

Why this exists: scanner CSVs are messy (different column names between versions,
blank cells, multiple CVEs in one cell). Everything else in the project works on
the clean Finding objects, so the mess stays contained in this one file.
"""
import csv
import re
from dataclasses import dataclass, field

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# Nessus calls the same column different things across versions.
# Left side is our name, right side is every header we accept (lowercased).
COLUMN_ALIASES = {
    "plugin_id": ["plugin id", "pluginid"],
    "cve": ["cve"],
    "cvss_v3": ["cvss v3.0 base score", "cvss v3 base score", "cvss v3.1 base score"],
    "cvss_v2": ["cvss v2.0 base score", "cvss v2 base score", "cvss"],
    "risk": ["risk", "severity"],
    "host": ["host", "ip address", "ip"],
    "protocol": ["protocol"],
    "port": ["port"],
    "name": ["name", "plugin name"],
    "synopsis": ["synopsis"],
    "description": ["description"],
    "solution": ["solution"],
    "plugin_output": ["plugin output", "output"],
}

RISK_LEVELS = {"critical", "high", "medium", "low", "none"}


@dataclass
class Finding:
    """One vulnerability on one host and port."""
    plugin_id: str
    name: str
    host: str
    port: str
    protocol: str
    risk: str                      # critical, high, medium, low
    cvss: float | None             # best CVSS score we could find
    cves: list[str] = field(default_factory=list)
    synopsis: str = ""
    description: str = ""
    solution: str = ""
    plugin_output: str = ""
    # filled in later by kev.py
    in_kev: bool = False
    kev_entries: list[dict] = field(default_factory=list)


def _to_float(value: str) -> float | None:
    try:
        return float(str(value).strip())
    except (ValueError, TypeError):
        return None


def _build_column_map(headers: list[str]) -> dict[str, str]:
    """Map our field names to the real header names found in this file."""
    lowered = {h.strip().lower(): h for h in headers}
    mapping = {}
    for ours, options in COLUMN_ALIASES.items():
        for opt in options:
            if opt in lowered:
                mapping[ours] = lowered[opt]
                break
    return mapping


def parse_nessus_csv(path: str, include_info: bool = False) -> list[Finding]:
    """Read a Nessus CSV and return a list of Findings.

    include_info=False drops "None" risk rows (informational stuff like
    "OS detected"), which is not a vulnerability and just adds noise.
    """
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError("That file has no header row. Is it a Nessus CSV?")
        cols = _build_column_map(reader.fieldnames)
        missing = [c for c in ("plugin_id", "host", "name", "risk") if c not in cols]
        if missing:
            raise ValueError(
                f"Missing expected Nessus columns: {missing}. Found: {reader.fieldnames}"
            )

        def get(row, key):
            return (row.get(cols[key], "") or "").strip() if key in cols else ""

        findings, seen = [], set()
        for row in reader:
            risk = get(row, "risk").lower()
            if risk not in RISK_LEVELS:
                continue
            if risk == "none" and not include_info:
                continue
            plugin_id, host, port = get(row, "plugin_id"), get(row, "host"), get(row, "port")
            key = (plugin_id, host, port)
            if key in seen:            # skip exact duplicate rows
                continue
            seen.add(key)

            cvss = _to_float(get(row, "cvss_v3"))
            if cvss is None:
                cvss = _to_float(get(row, "cvss_v2"))

            findings.append(Finding(
                plugin_id=plugin_id,
                name=get(row, "name"),
                host=host,
                port=port,
                protocol=get(row, "protocol"),
                risk=risk,
                cvss=cvss,
                cves=sorted({c.upper() for c in CVE_RE.findall(get(row, "cve"))}),
                synopsis=get(row, "synopsis"),
                description=get(row, "description"),
                solution=get(row, "solution"),
                plugin_output=get(row, "plugin_output"),
            ))
    return findings
