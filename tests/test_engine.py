import pytest
from pydantic import ValidationError

from secaudit.facts import FactStore
from secaudit.models import Asset, Inventory, Rule
from secaudit.rules import evaluate_rule, load_ruleset
from secaudit.scoring import compute_risk

BASE = dict(title="t", category="remote_access", severity="high", description="d", rationale="r",
            remediation={"summary": "s"})


def rule(**kw) -> Rule:
    return Rule.model_validate({**BASE, "id": "TST-001", **kw})


def store(**facts) -> FactStore:
    s = FactStore()
    for k, v in facts.items():
        s.set(k.replace("__", "."), v, "test")
    return s


ASSET = Asset(id="h", role="web_server", exposure="public", criticality="medium")


def test_ruleset_valid(root):
    rs = load_ruleset(root / "rules" / "linux")
    assert len(rs.rules) >= 30
    assert len({r.id for r in rs.rules}) == len(rs.rules)


def test_rule_schema_rejects_typos():
    with pytest.raises(ValidationError):
        rule(check={"fact": "a.b", "op": "equals", "value": 1})
    with pytest.raises(ValidationError):
        rule(check={"fact": "a.b", "op": "eq", "value": 1}, severty="low")
    with pytest.raises(ValidationError):
        rule(check={"fact": "a.b", "op": "eq"})                 # thiếu value
    with pytest.raises(ValidationError):
        rule(check={"fact": "a.b", "op": "empty"}, references={"attack": ["T99"]})


def test_pass_fail_and_message():
    r = rule(check={"fact": "sshd.permitrootlogin", "op": "eq", "value": "no"})
    assert evaluate_rule(r, store(sshd__permitrootlogin="no"), ASSET).status == "PASS"
    res = evaluate_rule(r, store(sshd__permitrootlogin="yes"), ASSET)
    assert res.status == "FAIL" and "'yes'" in res.message and res.evidence["sshd.permitrootlogin"] == "yes"


def test_missing_fact_is_error_not_pass():
    r = rule(check={"fact": "x.y", "op": "empty"})
    assert evaluate_rule(r, store(), ASSET).status == "ERROR"


def test_requires_false_is_not_applicable():
    r = rule(check={"fact": "nginx.server_tokens_off", "op": "is_true"}, applies_to={"requires": ["nginx.present"]})
    assert evaluate_rule(r, store(nginx__present=False), ASSET).status == "NOT_APPLICABLE"
    assert evaluate_rule(r, store(), ASSET).status == "ERROR"


def test_all_any_operators():
    r = rule(check={"all": [{"fact": "a.x", "op": "gte", "value": 14}, {"fact": "a.y", "op": "is_true"}]})
    assert evaluate_rule(r, store(a__x=14, a__y=True), ASSET).status == "PASS"
    res = evaluate_rule(r, store(a__x=6, a__y=False), ASSET)
    assert res.status == "FAIL" and res.message.count("yêu cầu") == 2
    r2 = rule(check={"any": [{"fact": "a.x", "op": "eq", "value": 1}, {"fact": "a.y", "op": "in", "value": [3, 4]}]})
    assert evaluate_rule(r2, store(a__x=0, a__y=4), ASSET).status == "PASS"


def test_os_family_and_roles():
    r = rule(check={"fact": "a.x", "op": "eq", "value": 1}, applies_to={"roles": ["database_server"]})
    assert evaluate_rule(r, store(a__x=1), ASSET).status == "NOT_APPLICABLE"
    win = Asset(id="w", os="Windows Server 2022", role="x")
    assert evaluate_rule(rule(check={"fact": "a.x", "op": "eq", "value": 1}), store(a__x=1), win).status == "NOT_APPLICABLE"


@pytest.mark.parametrize("likelihood,impact,exposure,crit,score,band", [
    (3, 4, "internal", "critical", 15, "critical"),   # DB trust trên db-01
    (2, 3, "public", "medium", 12, "high"),           # SSH root trên web-01
    (2, 4, "mgmt", "high", 12, "high"),               # sudo NOPASSWD trên jump-01
    (1, 1, "public", "medium", 3, "low"),             # lộ phiên bản nginx
    (1, 1, "internal", "low", 1, "low"),
    (3, 4, "public", "critical", 25, "critical"),
])
def test_risk_matrix(likelihood, impact, exposure, crit, score, band):
    r = rule(check={"fact": "a", "op": "empty"}, likelihood=likelihood, impact=impact)
    a = Asset(id="x", role="r", exposure=exposure, criticality=crit)
    risk = compute_risk(r, a, Inventory(assets=[a]))
    assert (risk.score, risk.band) == (score, band)
    assert 1 <= risk.likelihood <= 5 and 1 <= risk.impact <= 5


def test_same_rule_different_context_different_risk():
    r = rule(check={"fact": "a", "op": "empty"}, likelihood=2, impact=3)
    pub = Asset(id="p", role="r", exposure="public", criticality="high")
    internal = Asset(id="i", role="r", exposure="internal", criticality="low")
    inv = Inventory(assets=[pub, internal])
    assert compute_risk(r, pub, inv).score > compute_risk(r, internal, inv).score
