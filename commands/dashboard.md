---
description: "Mở dashboard web cục bộ để xem lead, recon, finding, báo cáo, ảnh chụp và hunt memory tại một nơi. Cú pháp: /dashboard [--port 8777] hoặc /dashboard --export dashboard.html."
---

# /dashboard

Trạng thái một phiên thường nằm rải ở `memory/leads/<target>.jsonl`, `recon/<target>/`, `findings/`, `reports/`, gallery ảnh và `hunt-memory/*.jsonl`. Dashboard đọc các nguồn này để hiển thị cùng một chỗ, giúp thấy cả manh mối ưu tiên cao bị bỏ lâu và những bài học vừa ghi.

Dùng thư viện chuẩn, không cần phụ thuộc Python thêm; mặc định chỉ lắng nghe loopback `127.0.0.1`.

## Cách dùng

```
/dashboard                      # Phục vụ tại http://127.0.0.1:8777.
/dashboard --port 9000          # Chọn port riêng.
/dashboard --export report.html # Ghi snapshot tự chứa để chia sẻ.
```

Gọi trực tiếp:

```bash
poirot/tools/hunt_dashboard.py serve --port 8777
poirot/tools/hunt_dashboard.py export -o dashboard.html
```

Đây là **giao diện web giữ trạng thái tích lũy**; `poirot/tools/dashboard.py` là thanh tiến độ ANSI trong terminal lúc recon/hunt, hai thành phần có mục đích khác nhau.

## Nội dung hiển thị

- Tổng số target/lead, chưa xử lý/đang xử lý/finding; cảnh báo đỏ cho lead HIGH còn new ít nhất 2 ngày chưa được đụng tới.
- Lead theo từng target và trạng thái new→investigating→reported→parked→killed, ưu tiên mục chưa xử lý, kèm tuổi/độ ưu tiên.
- Số subdomain, host sống, URL và kết quả nuclei.
- File .md/.txt trong findings/reports, mới trước, có thể mở trong phạm vi repo.
- Link đến gallery.html của lệnh screenshot.
- Số bản ghi journal/pattern/audit và hoạt động gần đây, thể hiện vòng học từ kết quả các phiên.

## Endpoint

| Đường | Nội dung |
|---|---|
| `/` | Dashboard tự làm mới mỗi 30 giây |
| `/api/state` | Cùng dữ liệu ở dạng JSON cho script/công cụ khác |
| `/file?path=<rel>` | Mở báo cáo/finding trong gốc repo |

## Kiểm soát của giao diện

Mặc định bind 127.0.0.1; bind ra ngoài sẽ cảnh báo. Allowlist Host gồm loopback, host bind và `--allow-host` được thêm để từ chối Host lạ bằng 403, giảm rủi ro DNS rebinding.

`/file` chuẩn hóa path, chỉ nhận phần nằm trong repo và loại tệp cho xem; traversal bị từ chối. HTML thu từ mục tiêu được phục vụ dưới dạng **text/plain**, kèm `X-Content-Type-Options: nosniff`, để nội dung PoC/recon không chạy script trong origin của dashboard. Văn bản lấy từ recon cũng được escape HTML khi hiển thị.
