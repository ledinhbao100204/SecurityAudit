# Thử nghiệm mù lần 2

Thử nghiệm được làm ngày 09/12/2026 để đo khả năng phát hiện lỗi của hệ thống bằng một đề không do nhóm viết. Kết quả được trình bày ở mục 4.6 của báo cáo.

## Nguồn đề

Đề lấy từ dự án ComplianceAsCode/content, phiên bản v0.1.83, commit 35eedbe1c53e13a7bf5359ebcc6fde74487ebf83 ngày 27/11/2026. Mỗi luật của dự án có các script kiểm thử `*.fail.sh` đưa máy vào trạng thái vi phạm luật đó. Nhóm dùng nguyên văn các script này để gài lỗi.

## Cách chọn 10 lỗi

Nhóm CIS gồm các luật thuộc hồ sơ CIS Ubuntu 24.04 Level 1 Server có script `*.fail.sh`. Nhóm ngoài CIS gồm các luật thuộc STIG Ubuntu 24.04 không nằm trong mục CIS nào.

Hạt giống ngẫu nhiên là mã SHA-256 của chuỗi `ComplianceAsCode v0.1.83 35eedbe1c53e13a7bf5359ebcc6fde74487ebf83 | Auditor codehash cfe78eb126f8661d`, có giá trị e423cfa3f5130a123de9efdf30677f51746199fc61425f4f9821a5c8feb28ff0. Chuỗi này gắn với mã băm của hệ thống đã được đóng băng, nên không đổi được hạt giống sau khi biết kết quả.

Danh sách luật được xáo trộn bằng hạt giống này rồi lấy lần lượt. Một ứng viên bị loại nếu vi phạm một trong năm quy tắc đặt trước:

1. Mỗi mục hoặc mỗi chỗ cấu hình chỉ có một lỗi.
2. Script phải thay đổi máy.
3. Script không được làm hỏng đăng nhập, sudo, việc ghi nhật ký hay việc thu thập.
4. Đối tượng của luật phải tồn tại trên Ubuntu 24.04 của máy đích.
5. Script không được ghi đè hay xóa nguyên một tệp cấu hình.

Bảng 22 ứng viên và lý do loại từng ứng viên nằm trong `bang_chon_mu2.md`.

## Đóng băng hệ thống

Mã nguồn, bộ luật và cấu hình được đóng băng với mã băm cfe78eb126f8661d lúc 22:29 ngày 09/12/2026, trước khi chọn đề. Mã băm được tính lại trước khi chấm và không đổi. Script gài lỗi `plant_mu2.sh` có mã SHA-256 44ae18100fe39a30ec4f58a89857290771a4cc80dafcffb1a2e474827767f0de.

## Các bước đã làm

1. Quét mốc golden-01: lần quét 20261209T152954Z-99da.
2. Tạo snapshot golden-01 rồi chạy `plant_mu2.sh` bằng quyền root.
3. Chờ Wazuh SCA quét lại, rồi quét để chấm: lần quét 20261209T161656Z-9042. Agent Haiku phân tích lần quét này.
4. Chấm: một lỗi được tính là phát hiện nếu có mục chuyển từ đạt sang lỗi so với lần quét mốc và phản ánh đúng lỗi đó.
5. Khôi phục golden-01 từ snapshot, rồi quét xác nhận: lần quét 20261209T174407Z-c9b8.

Nhật ký đầy đủ nằm trong `log.txt`.
