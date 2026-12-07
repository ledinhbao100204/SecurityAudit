# secaudit — AI Agent kiểm toán cấu hình và tương quan rủi ro

Hệ thống tự động **thu thập cấu hình** máy Linux và Windows qua SSH (chỉ đọc), **đánh giá theo 42 quy tắc**
(31 Linux, 11 Windows) có chấm rủi ro L×I và ánh xạ ISO 27001 / PCI DSS, rồi để **AI agent** tương quan với
Lynis, OpenVAS và Wazuh SCA, đặt từng lỗi vào bối cảnh mạng, dựng chuỗi tấn công và lập lộ trình khắc phục.
Mọi kết luận của agent đi qua bộ kiểm chứng tất định. Cảnh báo của Wazuh SIEM có thể tự kích hoạt kiểm toán lại.
Điều khiển qua giao diện web và bot Telegram.

```
 máy đích Linux (collect.sh + Lynis) ─┐ SSH chỉ đọc            ┌──────────── auditor-01 ────────────┐
 máy đích Windows (collect.ps1) ──────┼──────────────────────► │ tầng 1: 42 quy tắc, L×I, tuân thủ  │
 OpenVAS (XML) · Wazuh SCA (API) ─────┘                         │ tầng 2: AI agent + verifier        │
 Wazuh SIEM (tools-01) ── cảnh báo ≥10 ──► hook :8787 ────────► │ báo cáo · web :8080 · Telegram     │
                                                                └────────────────────────────────────┘
```

| Tài liệu | Nội dung |
|---|---|
| `docs/WEB.md` | Giao diện web, truy cập từ xa qua Tailscale |
| `docs/BOT.md` | Bot Telegram, luồng cảnh báo Wazuh → kiểm toán |
| `docs/WAZUH.md` | Cài Wazuh manager + agent, lấy SCA |
| `docs/WINDOWS.md` | Thu thập Windows (collect.ps1, provision_windows.ps1) |
| `docs/DEMO.md` | Kịch bản demo, kiểm tra lab, phương án dự phòng |

## Chạy thử ngay (không cần dựng VM)

Thư mục `samples/lab/` chứa output thu thập mẫu của 4 máy lab, đã cài đúng các lỗi trong `lab/ground_truth.csv`.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

secaudit run --replay samples/lab \
    --ground-truth lab/ground_truth.csv --chains lab/expected_chains.yaml
# Mở runs/<run_id>/report.html bằng trình duyệt; kết quả đánh giá ở runs/<run_id>/evaluation.md

pytest -q          # 77 test
```

## Cấu trúc dự án

```
config/secaudit.yaml        cấu hình: SSH, quét cổng, chính sách (ngưỡng tài khoản ngủ đông, OS hỗ trợ)
lab/assets.yaml             inventory tài sản (ngữ cảnh cho chấm điểm rủi ro)
lab/ground_truth.csv        đáp án: máy nào cài lỗi nào
lab/expected_chains.yaml    chuỗi tấn công + thứ tự ưu tiên kỳ vọng (để so sánh với AI agent)
lab/network_policy.yaml     vùng mạng + luồng kết nối dự kiến (đầu vào cho AI agent)
lab/scripts/                vm_init.sh, setup_auditor.sh, lab_up.sh, provision_target.sh, inject/*.sh, harden/golden-01.sh
rules/linux/*.yaml          bộ rule (31 rule, 13 nhóm con, 7 nhóm theo đề cương)
src/secaudit/helper/collect.sh   helper thu thập chạy trên máy đích (chỉ đọc)
src/secaudit/               facts.py (phân tích), rules.py (engine), scoring.py, report.py, evaluate.py, cli.py
samples/lab/                output mẫu để demo/replay
tools/make_lab_samples.py   sinh lại output mẫu
tests/                      unit test + end-to-end
```

Mỗi lần chạy tạo `runs/<run_id>/` gồm `raw/` (bằng chứng gốc), `facts/` (dữ liệu đã phân tích),
`results.json`, `report.html`, `findings.csv` và (nếu có) `evaluation.md`.

---

## Dựng lab thật

Toàn bộ lab chạy trên **một laptop** (VMware Workstation Pro), chung mạng NAT `VMnet8` đặt subnet
`10.10.10.0/24`, IP tĩnh: auditor-01 dùng Ubuntu Desktop 24.04 (cài riêng), 4 máy đích dùng Ubuntu Server
24.04 clone từ một máy mẫu. Hướng dẫn từng lệnh nằm trong tài liệu
"Hướng dẫn dựng môi trường lab secaudit"; tóm tắt:

| Máy | IP | Vùng (giả lập) | Kịch bản |
|---|---|---|---|
| auditor-01 | 10.10.10.10 | quản trị | chạy secaudit |
| web-01 | 10.10.10.21 | DMZ | cài lỗi GT-01..05 |
| golden-01 | 10.10.10.22 | DMZ | hardening, đối chứng |
| db-01 | 10.10.10.31 | nội bộ | cài lỗi GT-06..10 |
| jump-01 | 10.10.10.41 | quản trị | cài lỗi GT-11..13 |

1. VMware → Virtual Network Editor → `VMnet8` subnet `10.10.10.0`, mask `255.255.255.0`.
2. Máy mẫu Ubuntu Server 24.04 (user `vu`, OpenSSH), chép `secaudit/` vào `~`, `apt full-upgrade`,
   làm rỗng `/etc/machine-id`, tắt máy, snapshot, clone ra 4 máy đích.
3. auditor-01: cài Ubuntu Desktop 24.04, `apt install openssh-server open-vm-tools-desktop unzip`,
   chép và giải nén `secaudit.zip` vào `~`.
4. Trên từng máy (console hoặc Terminal): `sudo bash ~/secaudit/lab/scripts/vm_init.sh <tên-máy>`
   (script tự nhận biết Desktop dùng NetworkManager hay Server dùng systemd-networkd).
5. Trên auditor-01:

```bash
cd ~/secaudit
bash lab/scripts/setup_auditor.sh        # venv + khoá audit + tự kiểm tra
bash lab/scripts/lab_up.sh               # đăng ký 4 máy đích + cài lỗi + hardening golden-01
source .venv/bin/activate
secaudit run --ground-truth lab/ground_truth.csv --chains lab/expected_chains.yaml
```

### Gỡ lỗi nhanh

| Hiện tượng | Nguyên nhân thường gặp |
|---|---|
| `failed: Lỗi kết nối SSH (rc=255) ... Host key verification failed` | Máy vừa dựng lại: chạy lại `bash lab/scripts/lab_up.sh <máy>` để ghi host key mới |
| `Permission denied (publickey)` | Máy chưa đăng ký, hoặc kết nối không xuất phát từ 10.10.10.10 (khoá audit chỉ nhận nguồn này) |
| Máy ở trạng thái `partial`, nhiều rule `Lỗi thu thập` | Xem cột Ghi chú ở phụ lục C của báo cáo: thường là thiếu lệnh trên máy đích |
| `Phiên bản helper ... khác bản mong đợi` | Chạy lại `lab_up.sh` sau khi cập nhật `collect.sh` |
| SSH lần đầu sau khi bật máy rất chậm | Máy vừa đổi machine-id (sau `vm_init.sh`): khởi động lại máy đó một lần |
| auditor-01 đen màn hình sau đăng nhập | VMware → VM → Power → Restart Guest |
| `ping` máy vừa đổi IP vẫn trả về máy cũ | Bộ nhớ ARP của Windows chưa hết hạn: chờ 1-2 phút |
| `import-openvas` báo "Anonymous XML" | Xuất lại báo cáo trong OpenVAS với Report Format = **XML** |
| OpenVAS báo `Auth-SSH-Failure` cho golden-01 | Đúng thiết kế: golden-01 đã tắt đăng nhập SSH bằng mật khẩu |

---

## Các lệnh

| Lệnh | Tác dụng |
|---|---|
| `secaudit run [--hosts a,b] [--no-scan]` | Thu thập qua SSH + đánh giá + báo cáo |
| `secaudit run --replay DIR` | Dùng output đã lưu (demo, phát triển agent) |
| `secaudit run --local [--as web-01]` | Kiểm tra chính máy đang chạy lệnh |
| `secaudit assess runs/<id>` | Đánh giá lại dữ liệu cũ bằng bộ rule hiện tại (không kết nối lại máy) |
| `secaudit report runs/<id>` | Sinh lại báo cáo |
| `secaudit evaluate runs/<id>` | Đối chiếu với ground truth |
| `secaudit import-openvas report.xml [runs/<id>]` | Gắn báo cáo OpenVAS (XML) vào lần audit làm nguồn đối chiếu thứ hai |
| `secaudit agent [runs/<id>] --model claude-sonnet-5-5` | AI agent: rủi ro theo ngữ cảnh, ATT&CK, chuỗi tấn công xuyên máy |
| `secaudit import-wazuh [runs/<id>] [--from-file wazuh_raw.json]` | Nhập kết quả Wazuh SCA (qua API trên tools-01 hoặc từ file đã xuất) làm nguồn thứ tư; hướng dẫn cài: `docs/WAZUH.md` |
| `secaudit bot [--check]` | Dịch vụ nền: bot Telegram + nhận cảnh báo Wazuh + giao diện web (`bot.web_bind`); xem `docs/BOT.md`, `docs/WEB.md` |
| `bash lab/scripts/demo_check.sh` | Kiểm tra lab trước demo/thực nghiệm (không tốn API) |
| `secaudit agent ... --exclude-sources wazuh` | Ablation: chạy agent khi bỏ bớt nguồn độc lập |
| `secaudit agent-compare <agent A> <agent B>` | So sánh hai lần chạy agent cùng dữ liệu, khác ngữ cảnh (kịch bản B: `lab/scenarios/b/`) |
| `secaudit agent runs/<id> --tag a1 --render-only` | Dựng lại `agent.html` và **`bao_cao.html` (báo cáo tổng hợp tầng 1 + agent)** từ kết quả đã lưu, không gọi LLM |
| `python tools/experiments.py runs/<id> --plan "A:sonnet:a2 B:haiku:bn1"` | Chạy loạt thực nghiệm (bỏ qua lần đã có, hỏi xác nhận chi phí), tổng hợp vào `runs/<id>/experiments.md` kèm độ lặp lại |
| `secaudit rules list` · `lint` · `show SSH-001` | Quản lý bộ rule |
| `secaudit schema` | JSON Schema của `results.json` — hợp đồng dữ liệu cho AI agent |

Tuỳ chọn chung: `-c config/secaudit.yaml`, `-i lab/assets.yaml`, `-r rules/linux,rules/windows`.

---

## Thiết kế (tư liệu cho báo cáo đồ án)

**1. Tách thu thập khỏi đánh giá.** Collector chỉ lấy dữ liệu thô và lưu nguyên vẹn (`raw/`); mọi suy luận
nằm ở phía auditor. Nhờ vậy: có bằng chứng gốc cho mọi kết luận; đổi rule thì `secaudit assess` đánh giá lại
mà không chạm vào máy đích; và có bộ dữ liệu cố định để phát triển, kiểm thử AI agent.

**2. Đặc quyền tối thiểu nhiều lớp.** Tài khoản `secaudit` bị khoá mật khẩu; khoá SSH bị ép `restrict` +
`from="10.10.10.10"` (chỉ IP của auditor) + forced command; sudo chỉ cho đúng một script, cấm tham số; script do root sở hữu.
Kể cả khi khoá của auditor bị lộ, kẻ tấn công chỉ chạy được đúng thao tác đọc, và chỉ từ chính
auditor-01. SSH dùng OpenSSH của hệ thống với `StrictHostKeyChecking` và `BatchMode`.

**3. Tối thiểu hoá dữ liệu.** Helper không bao giờ xuất hash mật khẩu, khoá riêng hay toàn bộ file cấu hình;
chỉ lấy đúng trường rule cần (ví dụ chỉ chỉ thị `server_tokens` của nginx, chỉ trạng thái P/L/NP của tài khoản).
Có test tự động kiểm tra output không chứa hash. Đây là tiền đề để sau này gửi dữ liệu cho LLM.

**4. Không đoán khi thiếu dữ liệu.** Mỗi rule trả về một trong bốn trạng thái. Thiếu dữ liệu là `ERROR` kèm
lý do (ví dụ "máy đích không có lệnh ss"), không bị tính là đạt; nó làm giảm *độ phủ* hiển thị riêng cạnh điểm.
Output bị cắt cụt được phát hiện nhờ marker kết thúc.

**5. Rule khai báo, logic phân tích tập trung.** Rule chỉ là điều kiện trên facts (`sshd.permitrootlogin eq no`),
được kiểm tra schema chặt (gõ sai tên trường hay toán tử là báo lỗi ngay). Phần khó — mô phỏng cách sshd đọc
`Include`, phân tích sudoers với tag `NOPASSWD`/`PASSWD`, pg_hba dạng netmask — nằm trong `facts.py` và có unit test.

**6. Rủi ro theo ngữ cảnh tài sản.** Ma trận 5×5:

```
L = likelihood_rule (1–3) + exposure (nội bộ 1, quản trị 2, public 3) − 1
I = 1 + ⌊(impact_rule (1–4) + criticality (1–4) − 2) × 2/3⌋
Điểm = L × I    nghiêm trọng ≥15 · cao 10–14 · trung bình 5–9 · thấp 1–4
```

Cùng lỗi "SSH cho đăng nhập bằng mật khẩu": trên web-01 (public) là **cao** (12), trên db-01 (nội bộ) là
**trung bình** (8). Điểm tuân thủ dùng trọng số theo severity (1/2/4/8); điểm toàn hệ thống lấy trung bình theo
mức quan trọng của máy.

**7. Hai góc nhìn mạng.** `ss` trên máy đích (đang lắng nghe gì) và quét TCP từ auditor (thực sự lộ ra gì).
Ví dụ trên db-01: telnet đang chạy (SVC-001 không đạt) nhưng bị ufw chặn từ ngoài (NET-002 đạt).

**8. Đánh giá thực nghiệm có sẵn.** `secaudit evaluate` tính TP/FP/FN/TN, precision/recall, cảnh báo sai trên
máy đối chứng, độ trùng ATT&CK (Jaccard), Kendall tau của thứ tự ưu tiên, và số chuỗi tấn công phát hiện được.
Kết quả tầng 1 trên lab mẫu:

| Chỉ số | Tầng 1 |
|---|---|
| Precision / Recall | 100% / 100% (13 lỗi, 8 ca đối chứng) |
| Cảnh báo sai trên golden-01 (toàn bộ 31 rule) | 0 |
| Độ trùng ATT&CK (Jaccard trung bình) | 0.73 |
| Kendall tau thứ tự ưu tiên / trùng top-3 | 0.62 / 2/3 |
| Chuỗi tấn công xuyên máy phát hiện được | 0/2 |

Ba dòng cuối chính là mốc để chứng minh giá trị của AI agent: liên kết phát hiện giữa các máy (dựa trên
inventory và `lab/network_policy.yaml`), suy luận chuỗi tấn công, và sắp xếp ưu tiên sát với chuyên gia hơn.

---

## Viết thêm rule

```yaml
- id: SSH-008                       # NHÓM-số, dùng trong ground_truth.csv
  title: ...
  category: remote_access           # xem CATEGORY_TO_GROUP trong models.py
  severity: medium                  # low | medium | high | critical
  likelihood: 2                     # 1..3
  impact: 3                         # 1..4 (mặc định theo severity)
  description: ...                  # phát hiện là gì
  rationale: ...                    # vì sao nguy hiểm
  applies_to: {requires: [sshd.present]}
  check: {fact: sshd.xxx, op: eq, value: "no"}   # hoặc all: [...] / any: [...]
  evidence: [sshd.source]
  remediation: {summary: ..., commands: |, verify: ..., caution: ...}
  references: {cis: "...", attack: [T1110.001]}
```

Nếu rule cần dữ liệu mới: thêm lệnh vào `collect.sh` (một `section`), thêm parser trong `facts.py`, thêm test.
Chạy `secaudit rules lint` và `pytest -q` trước khi commit.

## Giới hạn hiện tại

- Linux họ Debian/Ubuntu và Windows 10/11 (collect.ps1). Họ RHEL chưa có bộ thu thập.
- Cột `cis` ghi tên khuyến nghị; số mục CIS cụ thể cần đối chiếu tài liệu CIS Ubuntu 24.04 và bổ sung.
- PKG-001 dựa vào chỉ mục apt trên máy đích (auditor không chạy `apt update` vì đó là thao tác ghi);
  độ mới của chỉ mục được ghi trong bằng chứng.
- Tầng 1 đánh giá từng máy độc lập, không suy luận chuỗi tấn công — đó là phần việc của tầng AI agent.
