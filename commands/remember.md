---
description: "Lưu finding hoặc bài học nghiên cứu vào hunt memory. Tự điền từ ngữ cảnh và kết quả /validate nếu có. Cú pháp: /remember."
---

# /remember

Lưu kết quả và bài học để phiên sau biết đã thử gì, điều gì có tác động và giả thuyết nào từng bị bác bỏ. Dữ liệu dùng schema v2.

## Những gì được thực hiện

Tự lấy target/endpoint/nhóm lỗi/kỹ thuật từ phiên hoặc `/validate`, đưa ra cho bạn sửa/xác nhận rồi lưu. `journal.jsonl` luôn nhận bản ghi; `patterns.jsonl` chỉ nhận mẫu đã xác nhận **và** tiền thưởng lớn hơn 0. Hồ sơ target cập nhật `tested_endpoints`, `findings`. Với false positive, có thêm `hunt-memory/cases/<case_id>.json` lưu cục bộ, mặc định không chia sẻ.

## Cách dùng

```
/remember                         # Sau khi có phát hiện cần thẩm định.
/remember --from-validate         # Lấy dữ liệu từ lượt /validate gần nhất.
/remember --fp                    # Báo nhầm: result=false_positive và tạo research case.
/remember --correct               # Người nghiên cứu sửa lại kết luận agent.
/remember --outcome accepted      # Lưu kết quả nền tảng: accepted, duplicate, informative,... giữ nguyên các mã trạng thái.
```

## Những trường trong bước nhập liệu

Hiển thị target, endpoint, vuln class và technique đã lấy từ phiên; hỏi result (`confirmed/rejected/partial/informational/false_positive`), severity (`critical/high/medium/low/none`), payout, ghi chú và tag phân tách bằng dấu phẩy.

Với `--fp`, ghi **lý do báo nhầm** và dấu hiệu nên loại, ví dụ đã có middleware kiểm tra chủ sở hữu trước khi lấy đối tượng. Với `--correct`, ghi giả thuyết ban đầu, điều chỉnh và bài học: ví dụ tưởng SSRF nhưng đích bị allowlist khép kín. Với `--outcome`, lưu kết quả báo cáo: `accepted/duplicate/informative/not_applicable/out_of_scope/rejected/pending`. Cuối cùng người dùng xác nhận lưu.

## Ghi dữ liệu đúng schema

Agent nên dùng helper Python để giữ kiểm tra schema/rotation thống nhất:

```bash
# Kết quả báo nhầm.
python3 -c "from tools.research_log import log_false_positive; print(log_false_positive(
  target='TARGET', vuln_class='idor', endpoint='/api/x/{id}',
  fp_reason='middleware_authorization', kill_signal='…', notes='…'))"

# Bản sửa kết luận.
python3 -c "from tools.research_log import log_correction; print(log_correction(
  target='TARGET', vuln_class='ssrf', endpoint='/hooks/preview',
  initial_hypothesis='…', correction='…', lesson='…'))"

# Kết quả xử lý báo cáo.
python3 -c "from tools.research_log import log_report_outcome; print(log_report_outcome(
  target='TARGET', vuln_class='idor', endpoint='/api/x',
  report_outcome='duplicate', lesson='…'))"
```

Hoặc gọi `memory.HuntJournal` với `make_journal_entry`/`make_research_event`. Giữ `share_consent=false`; không lưu cookie, token hoặc response body thô vào bộ nhớ học.

## Tối thiểu phải có

`target`, `vuln_class`, `endpoint` và `result`.

| Loại thông tin | Journal | Patterns | Cases | Hồ sơ target |
|---|---|---|---|---|
| Finding | Luôn lưu | Chỉ confirmed + payout > 0 | Khi --fp | Cập nhật findings[] |
| Research event | Khối research tùy chọn | Không | Nguồn gốc/bằng chứng kết luận | Không |
| Endpoint đã thử | Không lưu như bảng riêng | Không | Không | Cập nhật tested_endpoints[] |

False positive trở thành dấu hiệu sàng lọc dùng lại; điều chỉnh giúp tránh khẳng định sai lần sau; outcome cho biết quyết định thực tế của chương trình. Bộ nhớ dùng chung qua target vẫn chỉ học mẫu từ finding đã xác nhận nhận thưởng theo quy tắc nguồn.
