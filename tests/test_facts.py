from secaudit.facts import (FactStore, ParseContext, _parse_lastlog, _parse_ss, _sshd_from_config,
                            _sudo_nopasswd_all, parse_raw, split_sections)


def sec(name, body, rc=0):
    return f"@@SECAUDIT-BEGIN {name}@@\n{body}\n@@SECAUDIT-END {name} rc={rc}@@\n"


def test_split_sections_absent_and_done():
    raw = sec("a", "x=1") + sec("b", "@@ABSENT@@") + sec("c", "err", rc=3) + "@@SECAUDIT-DONE@@\n"
    s, done = split_sections(raw)
    assert done
    assert s["a"].ok and s["a"].lines == ["x=1"]
    assert s["b"].absent and not s["b"].ok
    assert s["c"].rc == 3 and not s["c"].ok


def test_truncated_output_detected():
    _, done = split_sections(sec("a", "x"))
    assert not done


def test_sshd_config_first_value_wins_with_include():
    files = {
        "/etc/ssh/sshd_config": ["Include /etc/ssh/sshd_config.d/*.conf", "PermitRootLogin yes", "X11Forwarding yes"],
        "/etc/ssh/sshd_config.d/00-hardening.conf": ["PermitRootLogin no"],
        "/etc/ssh/sshd_config.d/50-cloud-init.conf": ["PasswordAuthentication yes", "PermitRootLogin yes"],
    }
    v = _sshd_from_config(files)
    assert v["permitrootlogin"] == "no"          # 00- được đọc trước, giá trị đầu tiên thắng
    assert v["passwordauthentication"] == "yes"
    assert v["x11forwarding"] == "yes"
    assert v["maxauthtries"] == "6"               # mặc định biên dịch


def test_sshd_config_ignores_match_blocks():
    v = _sshd_from_config({"/etc/ssh/sshd_config": ["Match User bob", "PermitRootLogin yes"]})
    assert v["permitrootlogin"] == "prohibit-password"


def test_sudo_parser():
    assert _sudo_nopasswd_all("f", "ops ALL=(ALL) NOPASSWD: ALL")
    assert _sudo_nopasswd_all("f", "%dev ALL=(ALL:ALL) NOPASSWD:ALL")
    assert _sudo_nopasswd_all("f", "ops ALL=(root) NOPASSWD: /bin/ls, ALL")
    assert not _sudo_nopasswd_all("f", 'secaudit ALL=(root) NOPASSWD: /usr/local/lib/secaudit/collect ""')
    assert not _sudo_nopasswd_all("f", "%sudo ALL=(ALL:ALL) ALL")
    assert not _sudo_nopasswd_all("f", "root ALL=(ALL) NOPASSWD: ALL")
    assert not _sudo_nopasswd_all("f", "ops ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL")
    assert not _sudo_nopasswd_all("f", "Defaults use_pty")


def test_ss_parser():
    socks = _parse_ss([
        'tcp   LISTEN 0 4096      0.0.0.0:5432   0.0.0.0:*  users:(("postgres",pid=1,fd=6))',
        'tcp   LISTEN 0 4096         [::]:22        [::]:*  users:(("sshd",pid=2,fd=3))',
        'tcp   LISTEN 0 4096 127.0.0.53%lo:53   0.0.0.0:*  users:(("systemd-resolve",pid=3,fd=1))',
    ])
    assert socks[0]["port"] == 5432 and socks[0]["process"] == "postgres"
    assert socks[1]["address"] == "::" and socks[1]["port"] == 22
    assert socks[2]["raw_address"] == "127.0.0.53"


def test_lastlog_parser():
    out = _parse_lastlog([
        "Username         Port     From                                       Latest",
        "root                                                                **Never logged in**",
        "vu               pts/0    100.88.12.5                                Thu Oct 30 04:59:00 +0000 2026",
        "bao              pts/1    100.88.12.6                                Sat Nov  1 07:00:00 +0700 2026",
    ])
    assert out["root"] is None
    assert out["vu"].year == 2026 and out["vu"].day == 30
    assert out["bao"].day == 1


def test_parse_raw_pg_hba_and_nginx():
    raw = (sec("meta", "epoch=1793520000\neuid=0")
           + sec("nginx", "version=nginx/1.24.0\nactive=active\ndirective: server_tokens on;")
           + sec("postgres", "\n".join([
               ">>> CLUSTER 16/main",
               ">>> FILE /etc/postgresql/16/main/postgresql.conf",
               "listen_addresses = '*'   # comment",
               ">>> FILE /etc/postgresql/16/main/pg_hba.conf",
               "local all postgres peer",
               "host all all 10.10.10.0/24 trust",
               "host all all 0.0.0.0 0.0.0.0 md5",
           ])))
    st, _, _ = parse_raw(raw, ParseContext())
    assert st.get("nginx.server_tokens_off") is False
    assert st.get("postgres.listen_addresses") == {"16/main": "*"}
    assert st.get("postgres.hba_trust_entries") == ["16/main: host all all 10.10.10.0/24 trust"]
    assert len(st.get("postgres.hba_any_address_entries")) == 1


def test_failed_section_is_reported_not_guessed():
    st, _, _ = parse_raw(sec("sudoers", "boom", rc=1), ParseContext())
    assert not st.has("sudo.nopasswd_all")
    assert "sudoers" in st.problems
    assert "rc=1" in st.explain_missing("sudo.nopasswd_all")


def test_lynis_section_parsed_without_affecting_rules():
    body = "\n".join([
        "lynis_version=3.0.9", "hardening_index=58", "tests_executed=SSH-7408|FIRE-4590|",
        "warning[]=FIRE-4590|No firewall found|-|-|",
        "suggestion[]=SSH-7408|Consider hardening SSH configuration|PermitRootLogin (set YES to NO)|-|",
    ])
    store, _, _ = parse_raw(sec("lynis", body), ParseContext())
    assert store.get("lynis.present") is True
    assert store.get("lynis.hardening_index") == 58
    assert store.get("lynis.tests_executed_count") == 2
    assert store.get("lynis.warnings") == [{"test_id": "FIRE-4590", "message": "No firewall found",
                                            "details": "", "solution": ""}]
    assert store.get("lynis.suggestions")[0]["details"] == "PermitRootLogin (set YES to NO)"


def test_lynis_absent_and_timeout():
    store, _, _ = parse_raw(sec("lynis", "@@ABSENT@@"), ParseContext())
    assert store.get("lynis.present") is False
    store, _, _ = parse_raw(sec("lynis", "", rc=124), ParseContext())
    assert "quá thời gian" in store.problems["lynis"]


def test_package_source_columns():
    body = "libssl3t64\t3.0.13-0ubuntu3\tii \topenssl\t3.0.13-0ubuntu3\nopenssl\t3.0.13-0ubuntu3\tii \topenssl\t3.0.13-0ubuntu3"
    store, _, _ = parse_raw(sec("packages", body), ParseContext())
    src = store.get("packages._sources")
    assert src["openssl"]["version"] == "3.0.13-0ubuntu3"
    assert sorted(src["openssl"]["binaries"]) == ["libssl3t64", "openssl"]
    # helper cũ (3 cột) vẫn đọc được
    store, _, _ = parse_raw(sec("packages", "nginx\t1.24.0\tii "), ParseContext())
    assert store.get("packages.installed") == {"nginx": "1.24.0"} and not store.has("packages._sources")


def test_collector_runs_lynis_without_refreshing_apt_lists(tmp_path):
    """Sửa 01/12/2026: bài PKGS-7392 của Lynis mặc định tự chạy 'apt-get update' (root) ở mỗi lần quét, làm collector
    không còn chỉ đọc và làm PKG-001 trôi theo bản vá Ubuntu mới. Collector phải chạy Lynis với profile
    refresh-repositories=no và xoá file tạm sau khi đọc."""
    import subprocess
    from pathlib import Path
    collect = Path(__file__).resolve().parents[1] / "src" / "secaudit" / "helper" / "collect.sh"
    fake = tmp_path / "bin"
    fake.mkdir()
    log = tmp_path / "lynis.args"
    (fake / "lynis").write_text(
        "#!/bin/bash\n"
        f"echo \"$@\" > {log}\n"
        "while [ $# -gt 0 ]; do case \"$1\" in --profile) cat \"$2\" >> " + str(log) + "; shift;;\n"
        "  --report-file) printf 'lynis_version=3.0.9\\nhardening_index=70\\n' > \"$2\"; shift;; esac; shift; done\n"
        "exit 1\n")
    (fake / "lynis").chmod(0o755)
    script = ('have(){ command -v "$1" >/dev/null 2>&1; }; absent(){ echo ABSENT; }; '
              f'eval "$(sed -n \'/^c_lynis() {{/,/^}}/p\' {collect})"; c_lynis; echo "rc=$?"')
    before = set(Path("/tmp").glob("secaudit-lynis*"))
    out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                         env={"PATH": f"{fake}:/usr/bin:/bin"})
    assert "lynis_version=3.0.9" in out.stdout and "rc=0" in out.stdout
    args = log.read_text()
    assert "--profile" in args and "refresh-repositories=no" in args and "--no-log" in args
    assert set(Path("/tmp").glob("secaudit-lynis*")) == before                  # không để lại file tạm


def test_lynis_empty_report_is_reported_not_silent():
    """Lynis thoát ngay (rc=0) mà báo cáo rỗng -> phải có lỗi rõ ràng, không coi là thành công."""
    store, _, _ = parse_raw(sec("lynis", ""), ParseContext())
    assert store.get("lynis.present") is True
    assert "lynis" in store.problems and "không tạo báo cáo" in store.problems["lynis"]
    assert not store.has("lynis.tests_executed_count")
