"""Web app so anyone can use it. Run:  streamlit run app.py"""
import tempfile

import pandas as pd
import streamlit as st

from triage.pipeline import run_pipeline
from triage.agent import TriageAgent, TriageTools, make_client, FULL_REPORT_PROMPT
from triage.report import build_report

st.set_page_config(page_title="Vulnerability Triage Agent", layout="wide")
st.title("Vulnerability Scan Triage Agent")
st.caption("Upload a Nessus CSV. Issues are ranked by code, with CISA KEV overriding CVSS. "
           "The AI agent then explains and answers questions.")

with st.sidebar:
    api_key = st.text_input("OpenAI API key (optional)", type="password",
                            help="Only used in this session, never saved.")
    model = st.text_input("Model", value="gpt-4o-mini")
    offline = st.checkbox("Skip KEV download (use cache or sample)")

upload = st.file_uploader("Nessus CSV export", type=["csv"])
if not upload:
    st.info("No scan handy? Upload data/sample_scan.csv from the project folder.")
    st.stop()

# save the upload to a temp file, because our parser reads from a path
with tempfile.NamedTemporaryFile(delete=False, suffix=".csv") as tmp:
    tmp.write(upload.getvalue())

if st.session_state.get("loaded_name") != upload.name:
    try:
        st.session_state.result = run_pipeline(tmp.name, allow_download=not offline)
    except Exception as e:
        st.error(f"Could not read that file: {e}")
        st.stop()
    st.session_state.loaded_name = upload.name
    st.session_state.agent = None
    st.session_state.chat = []

findings, issues, overview, catalog = st.session_state.result

if catalog.is_sample:
    st.warning("Only the tiny sample KEV list was loaded, so KEV flags are incomplete.")
st.write(f"KEV source: {catalog.source}")

c1, c2, c3, c4 = st.columns(4)
c1.metric("Hosts", overview["hosts_scanned"])
c2.metric("Findings", overview["total_findings"])
c3.metric("Unique issues", overview["unique_issues"])
c4.metric("On CISA KEV", overview["issues_in_kev"])

st.subheader("Ranked issues")
st.dataframe(pd.DataFrame([{
    "Tier": i.tier, "Score": i.score, "Issue": i.name, "CVSS": i.cvss,
    "KEV": "YES" if i.in_kev else "", "Hosts": len(i.hosts),
    "CVEs": ", ".join(i.cves[:3])} for i in issues]), use_container_width=True, hide_index=True)

st.subheader("AI agent")
if not api_key:
    st.info("Add an OpenAI API key in the sidebar to use the agent. The ranking above works without it.")
    st.download_button("Download report (no AI)", build_report(issues, overview, catalog),
                       file_name="triage_report.md")
    st.stop()

if st.session_state.agent is None:
    st.session_state.agent = TriageAgent(make_client(api_key), TriageTools(issues, overview, catalog),
                                         model=model)
agent = st.session_state.agent

if st.button("Write full triage report"):
    with st.spinner("Agent is working..."):
        text = agent.ask(FULL_REPORT_PROMPT)
    st.session_state.chat.append(("assistant", text))
    st.session_state.report = build_report(issues, overview, catalog, ai_text=text)

if st.session_state.get("report"):
    st.download_button("Download report", st.session_state.report, file_name="triage_report.md")

for role, text in st.session_state.chat:
    st.chat_message(role).write(text)
if q := st.chat_input("Ask about this scan (example: what should I patch first on 10.0.0.5?)"):
    st.session_state.chat.append(("user", q))
    st.chat_message("user").write(q)
    with st.spinner("Thinking..."):
        a = agent.ask(q)
    st.session_state.chat.append(("assistant", a))
    st.chat_message("assistant").write(a)
