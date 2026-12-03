<a id="phase-3-—-evidence--provenance-foundation"></a>

# Giai đoạn 3 — Nền tảng bằng chứng và nguồn gốc của phát hiện

Phải lần ngược được một phát hiện mà không cần tin vào câu chuyện AI kể: hành động → quyết định phạm vi → bằng chứng → phát hiện → xác minh → báo cáo. **Bằng chứng được thu thập** là những gì bộ điều phối quan sát. Bộ nhớ làm việc và lời khẳng định của mô hình không tự trở thành bằng chứng.

<a id="evidence-model"></a>

## Mô hình bằng chứng

Mỗi phiên có một nhật ký chỉ ghi nối, nằm cạnh các tệp hiện có:

```text
recon/<domain>/sessions/<session_id>/
  agent_trace.jsonl      nhật ký hoạt động đang diễn ra, giữ vai trò như trước
  agent_session.json     bộ nhớ phiên được cập nhật liên tục
  evidence.jsonl         bằng chứng được lưu bền vững
  evidence_head.json     mốc kiểm tra để phát hiện phần cuối nhật ký bị cắt
```

`agent_trace.jsonl` vẫn là nhật ký hoạt động; `agent_session.json` lưu bộ nhớ phiên; `evidence.jsonl` lưu bằng chứng lâu dài; `evidence_head.json` là mốc giúp phát hiện việc cắt mất cuối nhật ký.

`EvidenceStore.capture()` ghi một bản ghi với các trường đang được sử dụng:

| Trường | Vai trò |
|---|---|
| `evidence_id` | ID ổn định có tiền tố `ev-`. |
| `session_id`, `step`, `agent` | Xác định phiên, bước và agent, như `desktop-mvp`. |
| `kind` | `action`, `scope_decision`, `finding` hoặc `link`. |
| `tool`, `target`, `url`, `method` | Công cụ đã chạy và mục tiêu của thao tác. |
| `scope` | Bản chụp quyết định, quy tắc khớp và danh sách quy tắc tại thời điểm ghi. |
| `status` | `ok`, `blocked`, `require_approval`, `error`, `time_budget_blocked` hoặc mức độ. |
| `timing.elapsed_s` | Thời gian do bộ điều phối đo. |
| `observation` | Kết quả công cụ có giới hạn độ dài, không phải lời kể của mô hình. |
| `request` / `response` | Chỉ có nội dung khi bên gọi thực sự nắm dữ liệu đó. |
| `finding_id`, `parent_id` | Nối phát hiện và bằng chứng nguồn. |
| `prev_hash`, `digest` | Kiểm tra tính toàn vẹn. |

Với công cụ quét chạy như tiến trình con, request/response để trống. Bộ điều phối không dựng ra phần thân HTTP mà nó chưa từng thấy; bản tái dựng phải nói rõ giới hạn đó.

<a id="capture-boundary"></a>

## Thời điểm thu thập

```text
run_agent_hunt()
  → EvidenceStore(session_dir)
  → ToolDispatcher.dispatch()
       → AutopilotGuard.check_request()
       → EvidenceStore.capture()     # Trước khi tool chạy, ghi quyết định chặn hoặc yêu cầu duyệt;
                                      # sau khi trả về, ghi thành công hoặc lỗi.
  → AgentTracer.tool_result(..., evidence_id=...)
```

Khi có EvidenceStore, mọi kết quả của công cụ mạng đều được ghi: cho chạy, chặn phạm vi, cần phê duyệt, hết thời gian, chặn host trong tệp sqlmap hoặc lỗi. `run_agent_hunt` luôn gắn store. Kiểm thử đơn vị tự tạo dispatcher không có store vẫn giữ hành vi cũ.

Khi chặn hoặc cần phê duyệt, ghi trước khi công cụ chạy. Khi thành công hoặc lỗi, ghi sau khi nhận kết quả. Nhật ký hoạt động vẫn được giữ; `tool_result.evidence_id` dẫn sang bản ghi bằng chứng.

Phát hiện tạo trong `_classify_obs` có ID ổn định tiền tố `fnd-` và bản ghi `link` nối đến bằng chứng hành động. `link_finding` ném `EvidenceError` nếu ID bằng chứng không tồn tại.

<a id="redaction"></a>

## Che thông tin nhạy cảm trước khi lưu

Dùng chung `memory.redaction.redact_obj`; `redact.py` của MCP chuyển việc xử lý cho hàm này. Thứ tự luôn là: dữ liệu thu được → che thông tin → ghi lâu dài.

Áp dụng trước khi ghi:

- Các trường nội dung trong `evidence.jsonl`.
- Toàn bộ sự kiện trong `agent_trace.jsonl`.
- Một bản sao đã che của `agent_session.json`; ghi chú trong RAM vẫn dùng được cho agent đang chạy.
- Tham số công cụ được in ra stdout và bản xem trước quan sát.
- Khi xuất Evidence Bundle: che thêm lần nữa để xử lý cả bí mật bị chèn vào nhật ký sau lúc thu thập.

Quy tắc có kết quả xác định và gọi lặp không làm thay đổi thêm dữ liệu đã xử lý. Nó nhận diện tên khóa nhạy cảm như `cookies`, `authorization`, `x-auth-token`, `email`, `phone`, `ssn`; đồng thời nhận dạng bearer, basic, cookie header, thông tin đăng nhập trong URL, tham số truy vấn bí mật, JWT, PEM, khóa kiểu AWS/GitHub/Slack/Stripe/OpenAI và giá trị JSON password/token trong dấu nháy.

URL thông thường và câu văn bình thường được giữ. Email trong câu mô tả phát hiện không bị xóa hàng loạt vì có thể chính là đối tượng cần chứng minh; nhưng giá trị của khóa đối tượng mang tên `email` được che.

<a id="provenance"></a>

## Lần ngược nguồn gốc bằng chứng

```text
bằng chứng của hành động (ev-…)
    ← bản ghi liên kết (parent_id = ev-…, finding_id = fnd-…)
    ← bản ghi phát hiện (finding_id = fnd-…)
```

`provenance_for(finding_id)` trả các bản ghi liên quan theo thứ tự nhật ký. `export_bundle(..., finding_id=)` sử dụng tập đó. Chỉ gắn `validation.json` khi `finding_id` trùng. Thiếu liên kết khiến `provenance_ok` là false và có danh sách `errors`; `strict=True` ném `EvidenceError`.

Các tệp xác minh/báo cáo từ CLI cũ, `poirot/tools/validate.py` và `brain.py`, chưa tự ghi `evidence_ids`. Bundle là nơi nối chúng. Manifest bên trong trình viết báo cáo thuộc giai đoạn xác minh/báo cáo sau này.

<a id="integrity"></a>

## Kiểm tra tính toàn vẹn

Hash SHA-256 của mỗi bản ghi bao phủ mọi trường trừ `digest`, kể cả `prev_hash`, trên JSON chuẩn hóa bằng sort_keys và dấu phân cách gọn. Giữ một khóa tệp trong suốt chuỗi thao tác: đọc cuối tệp → tính hash → ghi đủ bản ghi → thay tệp head theo cách nguyên tử.

`verify_chain()` báo lỗi khi:

- Một trường bị sửa: `digest_mismatch`.
- Đổi thứ tự hoặc xóa bản ghi ở giữa: `prev_hash_mismatch`.
- Cắt mất cuối nhật ký nhưng mốc head vẫn còn: `head_anchor_mismatch`.
- Có bản ghi nhưng thiếu mốc head: `missing_head_anchor`.
- JSON hỏng, dữ liệu không phải đối tượng hoặc trùng khóa: `malformed_record`.

Nếu cuối nhật ký hỏng, lần ghi nối tiếp theo cũng báo lỗi; không tự khởi tạo chuỗi mới để bỏ qua phần hỏng.

<a id="trust-assumption"></a>

### Giới hạn tin cậy của cơ chế

Đây là cơ chế **phát hiện dấu vết sửa đổi**, không phải kho lưu không thể sửa. Người có thể viết lại cả `evidence.jsonl` lẫn `evidence_head.json` có thể tạo một chuỗi mới khớp nhau. Không có khóa xác nhận ở kênh bên ngoài. Người kiểm soát thư mục phiên nằm trong ranh giới tin cậy. Cơ chế phát hiện được sửa từng phần, đổi thứ tự, xóa ở giữa hoặc cắt cuối mà chưa sửa mốc head.

<a id="evidence-bundle"></a>

## Gói bằng chứng Evidence Bundle

`export_bundle(session_dir, finding_id=..., out_path=...)` xuất JSON chứa các bản ghi đã liên kết và che bí mật, bản chụp phạm vi, kết quả kiểm tra toàn vẹn, kết quả xác minh đúng ID phát hiện, văn bản tái dựng đã che, cùng `provenance_ok` và `errors`.

<a id="replay"></a>

## Tái dựng thao tác để đọc lại

`build_replay` chỉ đọc bản ghi đã lưu và đã che. Phương thức HTTP phải là từ viết hoa ngắn; nếu không, thay bằng `GET`. Các giá trị được đặt trong dấu nháy theo JSON. Đây là bản tái dựng dễ đọc, không phải lệnh để dán vào shell cùng thông tin xác thực thật.

<a id="scope-snapshot"></a>

## Bản chụp phạm vi

Đối tượng `scope` sao chép quyết định, quy tắc khớp và danh sách cho phép/loại trừ đang có tại lúc ghi. Thay đổi `ScopeChecker` đang hoạt động sau đó không thay nội dung bản ghi cũ.

<a id="tests"></a>

## Kiểm thử

- `tests/test_redaction.py`: bí mật, token, cookie, mật khẩu JSON, URL có thông tin đăng nhập, PEM, tính xác định, văn bản thường và khác biệt giữa khóa email với email trong câu.
- `tests/test_evidence_provenance.py`: mở lại chuỗi; bản chụp phạm vi; liên kết và ID thiếu; sửa/đổi thứ tự/xóa/JSON hỏng/trùng khóa; từ chối nối chuỗi hỏng; che khi xuất; xác minh thuộc phát hiện khác; bí mật chèn sau lúc thu; ID bằng chứng trong trace; che tệp phiên; hành động bị chặn không chạy công cụ và hành động được chạy có liên kết phát hiện.
- Các kiểm thử cũ về cookie trong trace vẫn chạy qua cơ chế che chung.

Bản gốc ghi nhận toàn repo **883 bài đạt, không có bài thất bại**.

<a id="known-limitations"></a>

## Các giới hạn đã biết

- nuclei/sqlmap/httpx chạy như tiến trình con chưa trả HTTP thô về dispatcher. Hiện chỉ ghi công cụ, URL, quyết định phạm vi, thời gian và quan sát; chưa tự dựng phần thân còn thiếu.
- Tệp thô trong `recon/` và `findings/` là đầu ra riêng của công cụ, chưa qua `redact_obj`; desktop phải coi chúng là dữ liệu cục bộ nhạy cảm.
- Markdown báo cáo của `brain.py`, bảng manh mối và nhật ký săn lỗi chưa nằm trên đường ghi được che của desktop.
- Guard chưa gọi `AuditLog.log_request`. Bản ghi bằng chứng hiện đã là nhật ký phạm vi+hành động có cấu trúc; ghi thêm schema audit cũ sẽ trùng dữ liệu.
- Bí mật mới có độ ngẫu nhiên cao nhưng không có tiền tố hoặc tên khóa nhận diện chưa chắc bị bắt. Lọc mọi chuỗi ngẫu nhiên sẽ phá cả ID và hash hợp lệ.
- Email và số điện thoại trong văn bản quan sát được giữ có chủ đích.
- Không phát hiện được trường hợp người có quyền viết lại đồng thời nhật ký và mốc head.

<a id="independent-review"></a>

## Rà soát độc lập

Một lượt security-review bằng mô hình khác, không viết phần mã này, đã xem việc thu thập, che dữ liệu, lưu trữ, liên kết nguồn gốc, phạm vi, toàn vẹn, xuất gói, tái dựng, nối trace và các đường lỗi.

Kết luận của đợt rà soát là **APPROVED**: không có bí mật đi vào những nơi ghi lâu dài của luồng desktop được kiểm tra; chặn phạm vi được ghi trước khi chạy công cụ; chuỗi bị sửa không được xác nhận nguyên vẹn. Giới hạn khi viết lại cả log lẫn mốc head đúng với mã thực tế.

Một khoảng trống được phát hiện là `run_sqlmap_on_file` trả “request file not found” mà không ghi bằng chứng. Sau rà soát, lỗi này đã được ghi giống các lỗi công cụ mạng khác. Đây là thiếu nhật ký, không phải lộ bí mật hay hỏng kiểm tra toàn vẹn.
