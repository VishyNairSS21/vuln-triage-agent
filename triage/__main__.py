"""Command line entry point. Run:  python -m triage data/sample_scan.csv"""
import argparse
import sys

from .pipeline import run_pipeline
from .report import build_report
from .agent import TriageAgent, TriageTools, make_client, FULL_REPORT_PROMPT


def main(argv=None):
    p = argparse.ArgumentParser(description="Triage a Nessus CSV scan.")
    p.add_argument("csv", help="path to the Nessus CSV export")
    p.add_argument("--kev", help="path to a KEV json file (otherwise it downloads one)")
    p.add_argument("--offline", action="store_true", help="do not try to download KEV")
    p.add_argument("--top", type=int, default=15, help="how many issues to show")
    p.add_argument("--ai", action="store_true", help="add an AI written analysis (needs OPENAI_API_KEY)")
    p.add_argument("--chat", action="store_true", help="ask the agent questions interactively")
    p.add_argument("--out", help="save the report to this markdown file")
    p.add_argument("--verbose", action="store_true", help="show which tools the agent calls")
    args = p.parse_args(argv)

    findings, issues, overview, catalog = run_pipeline(
        args.csv, kev_path=args.kev, allow_download=not args.offline)

    agent = None
    if args.ai or args.chat:
        try:
            agent = TriageAgent(make_client(), TriageTools(issues, overview, catalog),
                                verbose=args.verbose)
        except Exception as e:
            print(f"Could not start the AI agent: {e}", file=sys.stderr)
            return 1

    ai_text = agent.ask(FULL_REPORT_PROMPT) if (agent and args.ai) else None
    report = build_report(issues, overview, catalog, top=args.top, ai_text=ai_text)
    print(report)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"\nSaved to {args.out}")

    if args.chat:
        print("\nAsk the agent anything about this scan. Type 'exit' to quit.")
        while True:
            try:
                q = input("\nyou> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if q.lower() in {"exit", "quit", ""}:
                break
            print("\n" + agent.ask(q))
    return 0


if __name__ == "__main__":
    sys.exit(main())
