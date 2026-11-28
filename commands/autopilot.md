---
description: "Điều phối phiên săn lỗi qua kiểm tra scope, recon, xếp ưu tiên, kiểm thử, xác minh và tạo bản nháp báo cáo, với điểm dừng tùy chọn. Cú pháp: /autopilot target.com [--paranoid|--normal|--yolo]."
---

# /autopilot

Chạy các bước của một phiên săn lỗi bằng vòng điều phối của agent. Phạm vi được kiểm tra bằng quy tắc xác định; chế độ checkpoint quyết định lúc nào agent dừng để người vận hành xem kết quả.

## Cách dùng

```
/autopilot target.com                    # Mặc định dùng chế độ --paranoid.
/autopilot target.com --normal           # Điểm dừng theo nhóm sau xác minh.
/autopilot target.com --yolo             # Ít điểm dừng, vẫn cần duyệt báo cáo theo quy trình này.
/autopilot target.com --quick            # Quét bề mặt nhanh, ít phép thử và dùng ít token hơn.
/autopilot targets.txt                   # Nhiều mục tiêu, mỗi dòng file là một domain.
```

## Tách phiên theo mục tiêu

Nên mở một phiên Claude Code mới cho mỗi target. Trong cùng phiên, agent tích lũy giả định về công nghệ, payload và finding; đổi target mà không đổi ngữ cảnh có thể làm dùng nhầm dữ liệu mục tiêu trước.

```bash
# Terminal 1 xử lý mục tiêu A.
claude  →  /autopilot targetA.com

# Terminal 2 xử lý mục tiêu B bằng tiến trình riêng.
claude  →  /autopilot targetB.com
```

Nếu cần đổi target trong cùng phiên, dùng `/pickup target.com` ở đầu mỗi lần chuyển để nạp đúng hồ sơ và lịch sử.

## Giảm thời gian và token

`--quick` bỏ fuzz sâu và một số template nuclei mở rộng. Nguồn ước lượng giảm khoảng 40% token, mức thực tế tùy phiên:

```
/autopilot target.com --quick    # Nguồn ước lượng ít hơn khoảng 40% token, tập trung bề mặt chính.
/hunt target.com --vuln-class idor   # Chỉ một nhóm lỗi để giảm lượng token.
```

Với phiên dài, nguồn gợi ý `/compact` của Claude Code để nén ngữ cảnh và giữ thông tin cần tiếp tục.

## Pipeline được điều phối

Lệnh ghép các bước sẵn có thành một vòng, không tự thêm scanner hay kỹ thuật mới:

1. **Scope:** nạp và xác nhận danh sách mục tiêu được phép (`/scope`).
2. **Recon:** gọi `bash poirot/tools/recon_engine.sh <target>`; nguồn mô tả dùng lại cache còn dưới 7 ngày (`/recon`).
3. **Xếp ưu tiên:** `recon-ranker` chọn nơi cần kiểm tra trước (`/surface`).
4. **Tìm lỗi:** `python3 poirot/tools/hunt.py --target <target> --scan-only` (`/hunt`).
5. **Validate:** bộ 7 câu hỏi kiểm tra finding (`/validate`).
6. **Report:** viết bản nháp cho finding đủ bằng chứng (`/report`).
7. **Checkpoint:** trình kết quả để người vận hành xem theo chế độ.

## Chọn tự chạy hay từng lệnh

Dùng `/recon → /hunt → /validate → /report` riêng khi muốn đọc kết quả giữa từng bước, học nhóm lỗi mới hoặc model cần được hướng dẫn sát. Dùng autopilot khi đã hiểu bề mặt và muốn một vòng điều phối với điểm dừng rõ. Cả hai dùng cùng script và lưu trong `recon/<target>/`, `findings/<target>/`.

## Các kiểm soát được tài liệu mô tả

Nguồn đặt các yêu cầu: kiểm tra URL theo allowlist; ghi request vào `hunt-memory/audit.jsonl`; không tự gửi báo cáo; yêu cầu duyệt PUT/DELETE/PATCH kể cả yolo; ngắt khi 5 lần 403/429/timeout liên tiếp trên cùng host; giới hạn kiểm thử 1 request/giây và recon 10 request/giây. Khi đánh giá triển khai, đối chiếu đường chạy cụ thể và giới hạn scanner/redirect trong `docs/phase2-scope-hardening.md`; mô tả mục tiêu kiểm soát không thay cho bằng chứng mọi request đã đi qua guard.

## Chế độ checkpoint

| Cờ | Khi dừng | Phù hợp |
|---|---|---|
| `--paranoid` | Mỗi finding và tín hiệu chưa đủ | Mục tiêu mới, đang tìm hiểu |
| `--normal` | Sau một đợt xác minh | Bao phủ có hệ thống |
| `--yolo` | Sau khi xét hết bề mặt đã chọn | Mục tiêu quen, người vận hành có kinh nghiệm |

## Khi kết thúc

Dùng `/remember` lưu bài học/pattern, `/pickup target.com` cho lần sau, và đọc audit/trace tương ứng để truy lại các hành động đã chạy.
