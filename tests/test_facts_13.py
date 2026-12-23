"""Helper 1.3.0 (06/12/2026, sau thử nghiệm mù): SUID, tệp bí mật, cron root, autoindex, cổng không khai báo."""
from secaudit.facts import (FactStore, ParseContext, Section, add_exposure_facts, p_cron_root, p_nginx,
                            p_secret_files, p_suid)


def _run(parser, name, lines):
    st = FactStore()
    parser({name: Section(name, lines, 0, False)}, st, ParseContext())
    return st


def test_suid_flags_gtfobins_and_unknown_only():
    st = _run(p_suid, "suid", ["4755 root root /usr/bin/sudo", "4755 root root /usr/bin/find",
                               "2755 root shadow /usr/sbin/unix_chkpwd", "4755 root root /opt/x/helper"])
    bad = st.get("files.suid_unexpected")
    assert len(bad) == 2 and any("/usr/bin/find" in b and "GTFOBins" in b for b in bad)


def test_secret_files_ignore_public_certs():
    st = _run(p_secret_files, "secret_files", ["name 644 root root /etc/pki/fwupd/LVFS-CA.pem",
                                               "name 644 root root /opt/portal/.env",
                                               "pkey 644 root root /opt/portal/deploy_ed25519"])
    out = st.get("files.secrets_world_readable")
    assert len(out) == 2 and not any("LVFS" in x for x in out)


def test_cron_root_writable_target():
    st = _run(p_cron_root, "cron_root", [
        "/etc/cron.d/sysstat|666 root root|755 root root|/dev/null",
        "/etc/cron.d/e2scrub_all|755 root root|755 root root|/sbin/e2scrub_all",
        "/etc/cron.d/asset-cache|775 www-data www-data|755 root root|/usr/local/bin/asset-cache.sh"])
    out = st.get("cron.root_writable_targets")
    assert len(out) == 1 and "asset-cache.sh" in out[0] and "www-data" in out[0]


def test_missing_new_sections_mark_not_collected():
    st = FactStore()
    p_suid({}, st, ParseContext())
    assert st.get("files.suid_collected") is False and not st.problems


def test_nginx_autoindex_and_undeclared_listen():
    st = _run(p_nginx, "nginx", ["version=1.24.0", "active=active", "directive: server_tokens off;", "autoindex: autoindex on;"])
    assert st.get("nginx.autoindex_on") == ["autoindex on"]
    st.set("network._sockets", [
        {"proto": "tcp", "address": "0.0.0.0", "raw_address": "0.0.0.0", "port": 8088, "process": "python3"},
        {"proto": "tcp", "address": "0.0.0.0", "raw_address": "0.0.0.0", "port": 22, "process": "sshd"},
        {"proto": "tcp", "address": "127.0.0.53", "raw_address": "127.0.0.53", "port": 53, "process": "systemd-resolve"}], "t")
    add_exposure_facts(st, None, {22, 80, 443})
    assert st.get("network.undeclared_listening") == ["0.0.0.0:8088 (python3)"]
