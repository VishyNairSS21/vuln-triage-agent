# Vulnerability Scan Triage Agent

Takes a Nessus CSV scan, figures out which problems actually matter, and uses an
AI agent to explain what to fix first and answer your questions.

The big idea (your interview talking point): CVSS tells you how bad a bug COULD be.
CISA KEV tells you whether attackers are ACTUALLY using it today. This tool puts
KEV first, so a "medium" bug being exploited in the wild beats a "high" bug nobody uses.

## Run it (5 minutes)

1. Install Python 3.10 or newer, then in this folder run:
   pip install -r requirements.txt
2. Try it with no AI and no API key:
   python -m triage data/sample_scan.csv --offline --kev data/kev_sample.json
3. Download the real KEV list by running without those two flags (needs internet):
   python -m triage data/sample_scan.csv
4. Add the AI agent. Get an OpenAI API key, then set it:
   Mac or Linux:  export OPENAI_API_KEY="sk-..."
   Windows PowerShell:  $env:OPENAI_API_KEY="sk-..."
   Then:  python -m triage data/sample_scan.csv --ai --verbose
   Or chat with it:  python -m triage data/sample_scan.csv --chat --verbose
5. Web app:  streamlit run app.py
6. Run the tests:  python -m pytest -q tests

## What every file does

triage/parser.py (step 1)
Reads the Nessus CSV. Handles different column names, splits "CVE-1, CVE-2" cells
into a list, drops informational rows and exact duplicates, and turns every row into
a Finding object. Everything after this works on clean objects, not raw CSV.

triage/kev.py (step 2)
Gets the CISA KEV list (live download, then cache, then a tiny bundled sample if
you are offline) and marks each finding as in_kev or not. This is the step that makes
the tool smarter than "sort by CVSS".

triage/scoring.py (step 3)
Groups findings into Issues (one bug across many hosts, because one patch fixes it)
and scores each from 0 to 100: CVSS times 6, plus 35 if on KEV, plus 5 if ransomware
groups use it, plus up to 5 for how many hosts are hit. Anything on KEV is tier P0.
This is plain code on purpose so the ranking is repeatable and explainable.

triage/agent.py (step 4)
The AI agent. It gets five tools (scan overview, list top issues, issue details,
check one CVE in KEV, issues on one host) and decides which to call. The loop: send
question and tool list to the model, run any tools it asks for, send results back,
repeat until it answers in plain text. It cannot invent CVE data because it reads
facts from the tools. Scanner text is clipped and labeled untrusted, and the system
prompt tells the model never to follow instructions found inside it. The sample scan
has a fake "IGNORE ALL PREVIOUS INSTRUCTIONS" row so you can test that.

triage/report.py
Builds the markdown report. The ranked table is always code generated, and the AI
analysis is added on top when you use --ai.

triage/pipeline.py
Runs steps 1 to 3 in order so the command line and web app share the same code.

triage/__main__.py
The command line (python -m triage). Flags: --ai, --chat, --verbose, --top, --out,
--kev, --offline.

app.py
Streamlit web page: upload CSV, see the ranked table, paste an API key, generate the
AI report, chat with the agent, download the report.

data/sample_scan.csv
A fake scan for practice. No real systems. One KEV issue has a deliberately low CVSS
to show KEV beating CVSS.

data/kev_sample.json
A tiny stand in KEV list so the project runs offline. Not the real list.

tests/
Six tests covering the parser, KEV ranking, tools, and the agent loop (using a fake
OpenAI client so tests cost nothing).

## Honest limits (good to say in interviews)

- Only reads Nessus CSV so far. Other scanners would need their own parser.
- The score weights are judgment calls, not a standard. You can tune them in scoring.py.
- The agent loop is tested with a fake client. Test with a real key and read the output.
- It does not know your business context (which servers are internet facing or hold
  customer data). Adding an asset criticality file is a good next feature.

## Ideas to extend it

1. Add EPSS scores (exploit probability) as another ranking signal.
2. Add an asset file with criticality per host and multiply the score by it.
3. Add support for Qualys or OpenVAS exports.
4. Save results to SQLite and track what got fixed between scans.
