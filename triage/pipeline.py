"""Glue: runs steps 1 to 3 in order so the CLI and the web app share one code path."""
from .parser import parse_nessus_csv
from .kev import load_kev, enrich_with_kev
from .scoring import build_issues, scan_overview


def run_pipeline(csv_path, kev_path=None, allow_download=True, include_info=False):
    findings = parse_nessus_csv(csv_path, include_info=include_info)   # step 1
    catalog = load_kev(kev_path, allow_download=allow_download)        # step 2
    enrich_with_kev(findings, catalog)
    issues = build_issues(findings)                                    # step 3
    overview = scan_overview(findings, issues)
    return findings, issues, overview, catalog
