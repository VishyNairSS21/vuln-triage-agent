import json, os, sys
from types import SimpleNamespace as NS
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from triage.pipeline import run_pipeline
from triage.agent import TriageAgent, TriageTools

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV = os.path.join(ROOT, "data", "sample_scan.csv")
KEV = os.path.join(ROOT, "data", "kev_sample.json")

def load():
    return run_pipeline(CSV, kev_path=KEV)

def test_parser_drops_info_and_duplicates():
    findings, *_ = load()
    assert all(f.risk != "none" for f in findings)
    assert len(findings) == 14          # 16 rows - 1 info - 1 duplicate

def test_cve_split():
    findings, *_ = load()
    smb = [f for f in findings if f.plugin_id == "97833"][0]
    assert smb.cves == ["CVE-2017-0144", "CVE-2017-0145"]

def test_kev_beats_cvss():
    _, issues, *_ = load()
    citrix = next(i for i in issues if i.id == "183390")
    ssl = next(i for i in issues if i.id == "20007")
    assert citrix.in_kev and citrix.tier == "P0"
    assert citrix.score > ssl.score and citrix.cvss < 7

def test_ranking_order_and_tiers():
    _, issues, ov, _ = load()
    assert issues[0].tier == "P0"
    assert [i.score for i in issues] == sorted([i.score for i in issues], reverse=True)
    assert ov["issues_in_kev"] == 4

def test_tools():
    _, issues, ov, cat = load()
    t = TriageTools(issues, ov, cat)
    assert t.check_kev("cve-2021-44228")["in_kev"] is True
    assert t.check_kev("CVE-2000-0001")["in_kev"] is False
    assert "error" in t.get_issue_details("nope")
    assert t.list_top_issues(limit=2, tier="P0")[0]["in_kev"]
    assert "error" in t.call("delete_everything", {})

def _call(id_, name, args):
    return NS(id=id_, type="function", function=NS(name=name, arguments=json.dumps(args)))

class FakeClient:
    """Pretends to be OpenAI: first asks for two tools, then gives a final answer."""
    def __init__(self):
        self.n = 0
        self.completions = NS(create=self.create)
        self.chat = NS(completions=self.completions)
        self.seen = []
    def create(self, **kw):
        self.n += 1
        self.seen.append(kw["messages"])
        if self.n == 1:
            msg = NS(content=None, tool_calls=[_call("a", "get_scan_overview", {}),
                                               _call("b", "list_top_issues", {"limit": 3})])
        else:
            msg = NS(content="Patch Log4j first.", tool_calls=None)
        return NS(choices=[NS(message=msg)])

def test_agent_loop_runs_tools_then_answers():
    _, issues, ov, cat = load()
    client = FakeClient()
    agent = TriageAgent(client, TriageTools(issues, ov, cat), model="fake")
    assert agent.ask("what first?") == "Patch Log4j first."
    roles = [m["role"] for m in client.seen[1]]
    assert roles.count("tool") == 2     # both tool results were sent back to the model
