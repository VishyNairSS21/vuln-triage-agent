"""STEP 2: check findings against CISA's Known Exploited Vulnerabilities (KEV) list.

KEV is a public list of CVEs that attackers are ACTUALLY using right now.
A CVE on that list is urgent even if its CVSS score looks mild, which is the
whole point of this project: CVSS says "how bad could it be", KEV says "is it
being used against people today".
"""
import json
import os
import urllib.request
from dataclasses import dataclass

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(os.path.dirname(HERE), "data")
CACHE_PATH = os.path.join(DATA_DIR, "kev_cache.json")
SAMPLE_PATH = os.path.join(DATA_DIR, "kev_sample.json")


@dataclass
class KevCatalog:
    entries: dict          # CVE id -> KEV record
    source: str            # where we loaded it from, shown to the user
    is_sample: bool = False

    def lookup(self, cve: str) -> dict | None:
        return self.entries.get(cve.upper())


def _read(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return {v["cveID"].upper(): v for v in data["vulnerabilities"]}


def download_kev(dest: str = CACHE_PATH, timeout: int = 20) -> None:
    """Download the live KEV list from CISA and save it to disk."""
    req = urllib.request.Request(KEV_URL, headers={"User-Agent": "vuln-triage-agent"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    json.loads(raw)                        # make sure it is valid before saving
    with open(dest, "wb") as f:
        f.write(raw)


def load_kev(path: str | None = None, allow_download: bool = True) -> KevCatalog:
    """Load KEV, trying in this order:
    1. a file you pass in
    2. a fresh download from CISA (saved as a cache)
    3. the cache from a previous download
    4. the tiny bundled sample (so the tool still runs offline, with a warning)
    """
    if path:
        return KevCatalog(_read(path), f"file: {path}")
    if allow_download:
        try:
            download_kev()
            return KevCatalog(_read(CACHE_PATH), "live CISA download")
        except Exception:
            pass
    if os.path.exists(CACHE_PATH):
        return KevCatalog(_read(CACHE_PATH), "cached CISA download (could be old)")
    return KevCatalog(_read(SAMPLE_PATH), "BUNDLED SAMPLE (tiny, not the real list)", True)


def enrich_with_kev(findings: list, catalog: KevCatalog) -> None:
    """Mark each finding as in_kev if any of its CVEs is on the list."""
    for f in findings:
        hits = [catalog.lookup(c) for c in f.cves]
        f.kev_entries = [h for h in hits if h]
        f.in_kev = bool(f.kev_entries)
