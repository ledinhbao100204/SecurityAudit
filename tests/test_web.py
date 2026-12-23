"""Giao diện web: đăng nhập, các trang, chống truy cập file ngoài runs/, gửi việc vào hàng đợi chung."""
import http.client
import json
import threading
from urllib.parse import urlencode

import pytest

from secaudit.web.app import WebApp, ensure_password, make_web_server
from test_service import base_run, svc  # noqa: F401  (fixture dùng chung)


@pytest.fixture
def web(svc, root, tmp_path):  # noqa: F811
    svc.runner(["run"])                                     # có sẵn một lần quét
    app = WebApp(svc, svc.runs_dir, root / "lab" / "network_policy.yaml", "pw-test", 1.0, log=lambda m: None)
    srv = make_web_server("127.0.0.1:0", app)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def req(port, method, path, body=None, cookie=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Content-Type": "application/x-www-form-urlencoded", **(headers or {})}
    if cookie:
        h["Cookie"] = cookie
    c.request(method, path, body=urlencode(body) if body else None, headers=h)
    r = c.getresponse()
    return r.status, dict(r.getheaders()), r.read()


def login(port):
    st, h, _ = req(port, "POST", "/login", {"password": "pw-test"})
    assert st == 303
    return h["Set-Cookie"].split(";")[0]


def test_requires_login_and_wrong_password(web):
    assert req(web, "GET", "/")[0] == 303
    assert req(web, "GET", "/api/state")[0] == 401
    assert req(web, "POST", "/login", {"password": "sai"})[0] == 401


def test_pages_render(web):
    ck = login(web)
    for p in ("/", "/chay", "/lan-quet", "/canh-bao", "/thuc-nghiem"):
        st, _, body = req(web, "GET", p, cookie=ck)
        assert st == 200, p
        assert "Lỗi" not in body.decode()[:200]
    st, _, body = req(web, "GET", "/", cookie=ck)
    assert "web-01" in body.decode() and "Sơ đồ mạng" in body.decode()


def test_only_html_inside_runs(web):
    ck = login(web)
    for p in ("/bao-cao/../../../etc/passwd", "/bao-cao/x/results.json", "/lan-quet/..%2f..%2fetc"):
        assert req(web, "GET", p, cookie=ck)[0] in (400, 404), p


def test_submit_job_and_csrf(web, svc):  # noqa: F811
    ck = login(web)
    st, _, body = req(web, "POST", "/api/jobs", {"kind": "scan", "hosts": "web-01"}, cookie=ck)
    assert st == 200 and svc.q.qsize() == 1
    assert req(web, "POST", "/api/jobs", {"kind": "scan"}, cookie=ck, headers={"Origin": "http://evil.example"})[0] == 403
    assert req(web, "POST", "/api/jobs", {"kind": "scan", "hosts": "khong-co"}, cookie=ck)[0] == 400
    st, _, body = req(web, "POST", "/api/jobs", {"kind": "analyze", "model": "claude-sonnet-5-5"}, cookie=ck)
    assert st == 409 and "trần chi phí" in json.loads(body)["error"]      # trần 0.2 USD trong fixture
    jid = svc.q.get().id
    st, _, body = req(web, "GET", f"/api/jobs/{jid}/log?since=0", cookie=ck)
    assert st == 200 and json.loads(body)["job"]["status"] == "queued"


def test_password_file_created(tmp_path):
    pw, created = ensure_password(tmp_path / "sub" / "web_password")
    assert created and len(pw) >= 12 and oct((tmp_path / "sub" / "web_password").stat().st_mode)[-3:] == "600"
    assert ensure_password(tmp_path / "sub" / "web_password") == (pw, False)


def test_viewer_cannot_submit(svc, root):  # noqa: F811
    svc.runner(["run"])
    app = WebApp(svc, svc.runs_dir, root / "lab" / "network_policy.yaml", "pw-test", 1.0, log=lambda m: None,
                 viewer_password="xem")
    srv = make_web_server("127.0.0.1:0", app)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    st, h, _ = req(port, "POST", "/login", {"password": "xem"})
    ck = h["Set-Cookie"].split(";")[0]
    st, _, body = req(port, "GET", "/chay", cookie=ck)
    assert st == 200 and 'data-kind="scan"' not in body.decode() and "chỉ xem" in body.decode()
    assert req(port, "POST", "/api/jobs", {"kind": "scan"}, cookie=ck)[0] == 403
    assert svc.q.qsize() == 0
    srv.shutdown()


def test_rule_page(web):
    ck = login(web)
    st, _, body = req(web, "GET", "/quy-tac/web-01:WEB-001", cookie=ck)
    b = body.decode()
    assert st == 200 and "WEB-001" in b and "Khắc phục" in b
    assert req(web, "GET", "/quy-tac/KHONG-001", cookie=ck)[0] == 404


def test_host_and_guide_pages(web):
    ck = login(web)
    st, _, body = req(web, "GET", "/may/web-01", cookie=ck)
    assert st == 200 and "web-01" in body.decode() and "Luồng mạng" in body.decode()
    assert req(web, "GET", "/may/khong-co", cookie=ck)[0] == 404
    st, _, body = req(web, "GET", "/huong-dan", cookie=ck)
    assert st == 200 and "Thuật ngữ" in body.decode() and "Auditor" in body.decode()


def test_run_detail_shows_changes_since_previous_scan(web, svc):  # noqa: F811
    svc.runner(["run"])                                     # lần quét thứ hai (fixture đã có một lần)
    runs = sorted(p.name for p in svc.runs_dir.iterdir() if not p.name.startswith("_"))
    c = login(web)
    first = req(web, "GET", f"/lan-quet/{runs[0]}", cookie=c)[2].decode()
    second = req(web, "GET", f"/lan-quet/{runs[1]}", cookie=c)[2].decode()
    assert "So với lần quét trước" not in first
    assert "So với lần quét trước" in second and runs[0] in second and "+0</b> lỗi mới" in second


def test_plan_page_and_download(web, svc):  # noqa: F811
    run = sorted(p.name for p in svc.runs_dir.iterdir() if not p.name.startswith("_"))[0]
    c = login(web)
    code, _, body = req(web, "GET", f"/ke-hoach/{run}", cookie=c)
    page = body.decode()
    assert code == 200 and "không tự chạy" in page and "fix_web-01.sh" in page
    code, hdr, sh = req(web, "GET", f"/ke-hoach/{run}/tang1/fix_web-01.sh", cookie=c)
    assert code == 200 and sh.startswith(b"#!/usr/bin/env bash") and "attachment" in hdr.get("Content-Disposition", "")
    assert req(web, "GET", f"/ke-hoach/{run}/tang1/..%2F..%2Fresults.json", cookie=c)[0] == 404
    assert req(web, "GET", f"/ke-hoach/{run}/tang1/fix_web-01.sh")[0] in (302, 303, 401)    # phải đăng nhập
    assert f"/ke-hoach/{run}" in req(web, "GET", f"/lan-quet/{run}", cookie=c)[2].decode()
