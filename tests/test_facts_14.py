"""Helper 1.4.0 (06/12/2026): systemd root, file capability, nhóm tương đương root, tệp lộ trong thư mục web, quyền ~/.ssh."""
from secaudit.facts import (FactStore, ParseContext, Section, p_file_caps, p_priv_groups, p_ssh_keys_perms,
                            p_systemd_root, p_web_exposed)


def _run(parser, name, lines):
    st = FactStore()
    parser({name: Section(name, lines, 0, False)}, st, ParseContext())
    return st


def test_systemd_root_writable_exec():
    st = _run(p_systemd_root, "systemd_root", [
        "ssh.service|755 root root|755 root root|/usr/sbin/sshd",
        "docs-mirror.service|775 www-data www-data|755 root root|/opt/docs/serve.py"])
    out = st.get("systemd.root_writable_exec")
    assert len(out) == 1 and "/opt/docs/serve.py" in out[0]


def test_file_caps_only_dangerous():
    st = _run(p_file_caps, "file_caps", ["/usr/bin/ping cap_net_raw=ep", "/usr/bin/python3.12 cap_setuid=ep",
                                         "/usr/bin/mtr-packet = cap_net_raw+ep", "/usr/lib/snapd/snap-confine cap_setuid,cap_sys_admin=p"])
    out = st.get("files.dangerous_caps")
    assert len(out) == 1 and "python3.12" in out[0] and "cap_setuid" in out[0]


def test_priv_groups_need_tool_installed():
    st = _run(p_priv_groups, "priv_groups", ["tool docker=no", "tool lxd=no", "tool libvirt=no",
                                             "lxd:x:110:vu", "docker:x:999:alice", "sudo:x:27:vu"])
    assert st.get("accounts.root_equivalent_members") == []
    st = _run(p_priv_groups, "priv_groups", ["tool lxd=yes", "lxd:x:110:vu,ops", "sudo:x:27:vu"])
    assert st.get("accounts.root_equivalent_members") == ["lxd: ops (lxd đang cài: thành viên chiếm được root)"]
    st = _run(p_priv_groups, "priv_groups", ["tool docker=yes", "tool lxd=no", "docker:x:999:alice", "disk:x:6:bob"])
    out = st.get("accounts.root_equivalent_members")
    assert len(out) == 2 and any(x.startswith("docker: alice") for x in out)


def test_web_exposed_and_ssh_keys():
    st = _run(p_web_exposed, "web_exposed", ["d 755 www-data /var/www/html/.git", "f 644 root /var/www/html/db.sql"])
    assert st.get("web.sensitive_files_in_webroot") == ["/var/www/html/.git/ (755 www-data)", "/var/www/html/db.sql (644 root)"]
    st = _run(p_ssh_keys_perms, "ssh_keys_perms", ["vu|750 vu vu|/home/vu", "vu|700 vu vu|/home/vu/.ssh",
                                                   "vu|600 vu vu|/home/vu/.ssh/authorized_keys",
                                                   "ops|755 ops ops|/home/ops", "ops|777 ops ops|/home/ops/.ssh",
                                                   "ops|644 alice alice|/home/ops/.ssh/authorized_keys"])
    out = st.get("ssh.key_files_bad_perms")
    assert len(out) == 2 and all("ops" in x for x in out)
