from types import SimpleNamespace as NS
from secaudit.policy import Policy, annotate

POL = Policy({"zones": {"dmz": {"hosts": ["web-01"]}, "internal": {"hosts": ["db-01"]}},
              "flows": [{"id": "F1", "from": "internet", "to": ["web-01"], "ports": [443]},
                        {"id": "F2", "from": ["web-01"], "to": ["db-01"], "ports": [5432]},
                        {"id": "F8", "from": ["tools-01"], "to": ["web-01", "db-01"], "ports": ["all"]}]})


def test_reach_levels():
    assert POL.reach("web-01", 443)["reach"] == "internet"
    assert POL.reach("db-01", 5432)["reach"] == "internal"
    assert POL.reach("db-01", 22)["reach"] == "management"      # chỉ máy quét tới được
    assert POL.reach("db-02", 22)["reach"] == "none"


def test_annotate_openvas_and_rules():
    ov = {"results": [{"port": "443/tcp"}, {"port": "package"}, {"port": "5432/tcp"}]}
    h = NS(asset=NS(id="db-01"), sources={"openvas": ov}, results=[NS(rule_id="DB-001", evidence={})])
    annotate(NS(hosts=[h]), POL)
    assert ov["results"][2]["policy"]["reach"] == "internal" and ov["results"][2]["policy"]["flows"] == ["F2", "F8"]
    assert ov["results"][1]["policy"]["scope"] == "host"
    assert h.results[0].evidence["policy_reach"]["reach"] == "internal"


def test_cis_checks_get_ports_groups_and_policy_reach():
    from secaudit.policy import cis_in_groups, cis_ports
    ssh = {"id": "WZ-1", "cis": "5.1.20", "policy_id": "cis_ubuntu24-04", "title": "Ensure sshd PermitRootLogin is disabled"}
    smb = {"id": "WZ-2", "cis": "18.4.3", "policy_id": "cis_win10_enterprise",
           "title": "Ensure 'Configure SMB v1 server' is set to 'Disabled'"}
    other = {"id": "WZ-3", "cis": "1.1.1.1", "policy_id": "cis_ubuntu24-04", "title": "Ensure cramfs kernel module is not available"}
    assert cis_ports(ssh) == [22] and cis_ports(smb) == [445] and cis_ports(other) == []
    assert cis_in_groups(ssh, ("SSH",)) and not cis_in_groups(other, ("SSH",)) and cis_in_groups(smb, ("WIN",))
    h = NS(asset=NS(id="web-01"), sources={"wazuh": {"failed": [ssh, other]}}, results=[])
    annotate(NS(hosts=[h]), POL)
    assert ssh["policy_reach"]["reach"] == "management" and ssh["policy_reach"]["ports"] == [22]
    assert "policy_reach" not in other
