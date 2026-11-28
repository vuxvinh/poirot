<a id="research-event-schema-step-5"></a>

# Cấu trúc dữ liệu cho sự kiện nghiên cứu — Bước 5

Thiết kế xuất phát từ việc khảo sát khả năng ghi nhận kinh nghiệm và đóng góp của người kiểm thử. Quyết định là mở rộng `memory/schemas.py` lên schema **v2**. Sự kiện nghiên cứu nằm trong trường `research` tùy chọn của nhật ký; có thể bổ sung tệp tình huống `research_case` tại máy. Không tạo kho bộ nhớ thứ hai. Phiên bản đầu của tính năng chưa chia sẻ lên cộng đồng.

<a id="principles"></a>

## Nguyên tắc

| Nguyên tắc | Cách áp dụng |
|---|---|
| Dùng lại bộ nhớ hiện có | Giữ `journal.jsonl`, `patterns.jsonl`, cơ chế xoay tệp và dọn dữ liệu. |
| Cấu trúc chặt chẽ | Từ chối trường cấp cao chưa được khai báo; thêm trường phải định nghĩa rõ. |
| Mặc định học từ dữ liệu tại máy | Ghi sự kiện cục bộ. |
| Chưa chia sẻ cộng đồng | Không tải lên hoặc chia sẻ trong phiên bản đầu. |
| Tài liệu kỹ thuật không phải hồ sơ cá nhân | Không lập hồ sơ tên người dùng HackerOne hay email. |
| Giữ vai trò của các bước xác minh | Sự kiện chỉ ghi kết quả 7 câu hỏi/4 bước kiểm tra, không tự quyết định lỗi hợp lệ. |
| Không lưu bí mật | Loại hoặc che cookie, token, Authorization, email và nội dung thân yêu cầu/phản hồi thô. |

<a id="event-enum-v1-ship-set"></a>

## Các loại sự kiện của phiên bản đầu

| Sự kiện | Khi nào ghi | Thành phần ghi chính |
|---|---|---|
| `candidate_created` | Có manh mối trạng thái `new`. | `lead_board`. |
| `finding_investigating` | Manh mối chuyển sang `investigating`. | `lead_board.touch`. |
| `finding_validated` | Đạt 7 câu hỏi / có `validated_finding`. | `/validate`, `/remember`. |
| `finding_rejected` | Không đạt 7 câu hỏi hoặc 4 bước kiểm tra. | `/validate`, `/triage`. |
| `finding_unverified` | Mới có bằng chứng từng phần. | `/remember`. |
| `false_positive_identified` | Người kiểm thử xác định là báo nhầm. | `/remember --fp`. |
| `report_generated` | Đã tạo bản nháp báo cáo. | `/report`. |
| `report_outcome` | Người dùng nhập kết quả xử lý từ nền tảng. | `/remember --outcome`. |
| `technique_succeeded` | Một kỹ thuật có thể dùng lại đã được xác nhận hiệu quả. | `/remember` và `PatternDB`. |
| `technique_failed` | Hướng kỹ thuật không thành công. | `/remember`. |
| `user_corrected_agent` | Người kiểm thử sửa nhận định hoặc cách làm của agent. | `/remember --correct`. |
| `contribution_opportunity` | Có bản xem trước đóng góp, chỉ tại máy. | Được suy ra từ dữ liệu. |

Chưa triển khai: ghi tràn lan mọi phiên recon/hunt, sự kiện payload/quy tắc/framework, tự tạo PR, chấm điểm và bộ dữ liệu cộng đồng.

<a id="schema-v2"></a>

## Schema v2

```text
CURRENT_SCHEMA_VERSION = 2
```

<a id="enum-extensions"></a>

### Mở rộng các tập giá trị cho phép

- `VALID_ACTIONS` thêm `correct`, `contribute`.
- `VALID_RESULTS` thêm `false_positive`.
- `VALID_RESEARCH_EVENTS` dùng danh sách sự kiện phía trên.
- `VALID_REPORT_OUTCOMES`: accepted (chấp nhận) | duplicate (trùng) | informative (chỉ cung cấp thông tin) | not_applicable (không áp dụng) | out_of_scope (ngoài phạm vi) | rejected (từ chối) | pending (đang chờ).
- `VALID_CONTRIBUTION_TYPES`: false_positive_test (kiểm thử cảnh báo giả) | regression_test (kiểm thử hồi quy) | validation_method (cách xác minh) | skill_improvement (cải thiện skill) | new_payload (payload mới) | documentation (tài liệu) | bug_fix (sửa lỗi).
- `VALID_GATE_VERDICTS`: pass (đạt) | kill (loại) | downgrade (hạ mức độ) | n/a (không áp dụng).

Giữ nguyên những giá trị kỹ thuật này khi ghi JSON; phần diễn giải tiếng Việt không thay tên enum.

<a id="journal-new-optional-fields"></a>

### Các trường tùy chọn mới của nhật ký

| Trường | Kiểu | Mục đích |
|---|---|---|
| `finding_id` | string | Liên kết xác minh → ghi nhớ → báo cáo → kết quả xử lý. |
| `lead_id` | string | Liên kết với bảng manh mối. |
| `research` | object | Chứa nội dung sự kiện nghiên cứu. |

<a id="research-object"></a>

### Nội dung của đối tượng `research`

| Trường | Điều kiện bắt buộc | Ý nghĩa |
|---|---|---|
| `event` | Luôn bắt buộc. | Một giá trị trong `VALID_RESEARCH_EVENTS`. |
| `gate_verdict` | Không. | Kết quả 7 câu hỏi hoặc sàng lọc. |
| `validation_status` | Không. | `validated_finding` hoặc `scanner_hit`. |
| `report_outcome` | Khi ghi kết quả báo cáo. | Kết quả xử lý từ nền tảng. |
| `fp_reason` | Khi xác định báo nhầm. | Mã lý do, như `middleware_authorization`. |
| `kill_signal` | Khi xác định báo nhầm. | Dấu hiệu loại bỏ, liên hệ mẫu issue báo nhầm. |
| `initial_hypothesis` / `correction` / `lesson` | Khi ghi việc sửa nhận định. | Giả thuyết ban đầu, điều chỉnh và bài học kỹ thuật; không ghi hồ sơ danh tính. |
| `technique_outcome` | Với sự kiện technique_*. | succeeded hoặc failed. |
| `framework` / `language` / `security_control` | Không. | Thông tin chuẩn hóa để đối chiếu. |
| `contribution_type` | Khi có cơ hội đóng góp. | Một giá trị thuộc tập đóng góp đã giới hạn. |
| `contribution_preview_id` | Không. | ID bản xem trước tại máy. |
| `share_consent` | Không. | Mặc định false; thành phần ghi phải giữ false trong v1. |
| `redacted` | Không. | Ghi nhận dữ liệu đã qua xử lý che thông tin. |

<a id="finding-lifecycle-reuse-lead-board"></a>

## Vòng đời phát hiện dùng lại bảng manh mối

Bảng manh mối theo dõi công việc săn lỗi; nhật ký và `research` ghi bài học rút ra.

| Trạng thái manh mối | Sự kiện nghiên cứu | Kết quả nhật ký |
|---|---|---|
| new | candidate_created | informational / partial: thông tin ban đầu hoặc bằng chứng một phần. |
| investigating | finding_investigating | partial: bằng chứng mới đầy đủ một phần. |
| killed | finding_rejected hoặc false_positive_identified | rejected / false_positive. |
| reported | report_generated, rồi bổ sung kết quả khi có | confirmed. |

<a id="example-—-false-positive"></a>

## Ví dụ một trường hợp báo nhầm

Ví dụ giữ nguyên tên trường và giá trị để có thể đối chiếu với schema:

```json
{
  "ts": "2026-09-15T17:22:01Z",
  "target": "example.com",
  "action": "remember",
  "vuln_class": "idor",
  "endpoint": "/api/project/{id}/export",
  "result": "false_positive",
  "schema_version": 2,
  "finding_id": "fnd-a1b2c3",
  "lead_id": "lb-9f3a21",
  "research": {
    "event": "false_positive_identified",
    "gate_verdict": "kill",
    "fp_reason": "middleware_authorization",
    "kill_signal": "Middleware đã kiểm tra chủ sở hữu trước khi lấy đối tượng",
    "framework": "FastAPI",
    "language": "Python",
    "contribution_type": "false_positive_test",
    "share_consent": false,
    "redacted": true
  }
}
```

<a id="research_case-fixture-local--contributed"></a>

## Tệp tình huống `research_case`

Ưu tiên lưu tại `hunt-memory/cases/<case_id>.json`. Chỉ đưa bản đã loại thông tin nhạy cảm vào `tests/fixtures/research_cases/` khi đóng góp.

Ánh xạ đến `.github/ISSUE_TEMPLATE/false_positive.md`: mục flagged thành candidate; mục why thành counter_evidence và reason; mục Kill Signal thành kill_signal.

<a id="hook-points"></a>

## Vị trí tích hợp

| Điểm tích hợp | Vị trí |
|---|---|
| Hàm tạo đối tượng theo schema | `memory/schemas.py`. |
| Lưu kết quả xác minh | `poirot/tools/validate.py:write_validation_json`. |
| Ghi nhớ | `commands/remember.md`; khôi phục hàm mỏng ghi nối nhật ký. |
| Vòng đời manh mối | `poirot/tools/lead_board.py` với touch/add/ingest. |
| Kiểm thử hồi quy báo nhầm | `tests/test_false_positives.py`. |
| Xoay và dọn tệp | `memory/rotation.py`, `poirot/tools/memory_gc.py`. |

<a id="migration-v1-→-v2"></a>

## Chuyển từ v1 sang v2

Thành phần đọc chấp nhận `schema_version` bằng 1 hoặc 2; thành phần ghi tạo phiên bản 2. Chuyển đổi ngoại tuyến bằng `poirot/tools/memory_migrate.py` hoặc lệnh `poirot memory migrate` ở giai đoạn sau. Sao chép sang định dạng mới, không xóa hunt-memory.

<a id="non-goals-feature-v1"></a>

## Những việc không thuộc phiên bản đầu

Không tạo cơ sở dữ liệu bộ nhớ thứ hai, chia sẻ cộng đồng, PR GitHub tự động, xếp hạng uy tín, lưu bí mật, thay bộ kiểm tra 7 câu hỏi, toàn bộ danh mục sự kiện sản phẩm hoặc điểm cơ hội đóng góp. `poirot update`/`version` là luồng công việc khác.

<a id="coding-sprint-7-tasks"></a>

## Bảy việc trong đợt triển khai

1. Nâng schema lên v2 và thêm kiểm thử.
2. Thêm kết quả `false_positive`, cờ remember và hàm ghi nối nhật ký gọn.
3. Nối `write_validation_json` với bản nháp sự kiện nghiên cứu.
4. Tạo `research_case` cục bộ từ tình huống báo nhầm.
5. Bổ sung các đường xử lý `--correct` và `--outcome`.
6. Cho bảng manh mối lưu thêm `finding_id` nếu có.
7. Viết `memory_migrate.py`, cho cơ chế dọn dữ liệu nhận biết định dạng mới và mô tả mặc định chỉ lưu tại máy.

<a id="open-questions"></a>

## Những câu hỏi còn mở

1. Ghi `false_positive` thành giá trị result hay chỉ dùng rejected kèm sự kiện? Thiết kế chọn cả hai.
2. Lưu tình huống tại hunt-memory/cases và chỉ đưa fixture vào repo khi đóng góp?
3. Khôi phục API ghi nối nhỏ trong `memory/hunt_journal.py` hay chỉ điều khiển bằng prompt?
4. Sau xác minh thất bại, tự hỏi người dùng về báo nhầm hay yêu cầu `--fp` rõ ràng?
5. Thêm `finding_id` tùy chọn vào bảng manh mối ngay trong đợt này?
6. Có hash tên mục tiêu trong bản xuất research_case dù chỉ lưu tại máy?
7. Tăng phiên bản plugin khi schema v2 ra mắt hay chờ CLI cập nhật?
