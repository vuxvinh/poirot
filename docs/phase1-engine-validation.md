# Giai đoạn 1 — Kiểm tra bộ máy săn lỗi hiện có

## Kết luận chính

Điểm phù hợp để ứng dụng desktop kết nối với bộ máy săn lỗi là hàm `run_agent_hunt()` và ba tệp theo dõi từng phiên: `agent_session.json`, `agent_trace.jsonl`, `agent_bump.txt`. Hàm Python này có thể import và gọi trực tiếp (`agent.py:1653`). Nó tìm hoặc tạo thư mục phiên, lưu trạng thái dưới dạng JSON/JSONL, ghi sự kiện trong lúc chạy và đọc chỉ dẫn bổ sung từ người vận hành. Nhờ đó, desktop có thể gọi hàm để bắt đầu rồi đọc các tệp để cập nhật giao diện, không cần viết lại vòng lặp của agent.

Có ba điểm dễ hiểu nhầm: **vòng lặp agent tự động chỉ dùng Ollama**; lớp nhiều nhà cung cấp trong `brain.py` phục vụ CLI `engine.py`, chưa phục vụ `run_agent_hunt()`. Cờ `hunt.py --agent` được tài liệu nhắc đến nhưng **không tồn tại** trong `tools/hunt.py`. Cuối cùng, dữ liệu agent lưu đã bị rút ngắn nhiều lần; desktop phải tự bổ sung chỗ lưu request/response đầy đủ nếu muốn dùng làm bằng chứng.

Các đường dẫn, số dòng và nhận xét trong tài liệu thuộc phiên bản được khảo sát ở Giai đoạn 1. Đây là kết quả đọc mã nguồn, không phải xác nhận rằng mọi phiên bản sau này vẫn hoạt động như vậy.

## Bộ máy hiện hoạt động ra sao

### Hai cách bắt đầu một cuộc kiểm tra

**Agent tự động:** `main()` trong `agent.py:1760` đọc `--target`/`--domain`/`-x` rồi gọi `run_agent_hunt()` ở `agent.py:1844`.

**CLI tương tác:** `main()` trong `engine.py` chuyển các lệnh `recon`/`hunt`/`validate`/`report`/`chain`/`chat` sang `brain.py` (`engine.py:806-819`).

Docstring ở `agent.py:35-37` vẫn chỉ cách gọi `hunt.py --target x --agent`, nhưng phần argparse của `tools/hunt.py:776-793` không khai báo `--agent`. Đây là hướng dẫn cũ, không thể dùng làm giao diện tích hợp.

### Hàm `run_agent_hunt()` làm gì

Chữ ký tại `agent.py:1653-1665` là `run_agent_hunt(domain, *, scope_lock=False, max_urls=100, max_steps=20, time_budget_hours=2.0, cookies="", model=None, resume_session_id=None, use_langgraph=False, scope_checker=None)`.

Hàm chọn phiên bằng `hunt._activate_recon_session()` (`agent.py:1674`), tạo `HuntMemory` và `ToolDispatcher`, sau đó chọn một trong hai bộ chạy:

- LangGraph nếu `use_langgraph` được bật và thư viện có thể import (`agent.py:1702`).
- Vòng lặp ReAct tích hợp sẵn trong trường hợp còn lại (`agent.py:1729-1748`).

Kết quả là một dict gồm `domain`, `success`, `model`, `backend` (`"builtin-react"` hoặc `"langgraph"`), `steps`, `completed_steps`, `findings`, `findings_log`, `working_memory`, `verdict`, `session_file`. Nhánh tích hợp sẵn còn trả `trace_path` và `bump_path` (`agent.py:1520-1537`, `1750-1752`).

Cả `ReActAgent` (`agent.py:1190`) lẫn `build_langgraph_agent` (`agent.py:1544`) đều gọi **Ollama**: nhánh đầu dùng `_ollama_lib.Client(host=OLLAMA_HOST)` tại `agent.py:1224`, nhánh sau dùng `ChatOllama` tại `agent.py:1587`. Nếu không cài thư viện Ollama, `ReActAgent.__init__` ném ngoại lệ (`agent.py:1221-1222`).

### Trạng thái phiên được lưu ở đâu

`HuntMemory` (`agent.py:425`) lưu vào `agent_session.json` trong thư mục phiên (`agent.py:1680-1681`). Mỗi lần `save()` ghi:

- `working_memory`: nội dung agent cần nhớ để tiếp tục công việc.
- `findings_log`: tối đa 200 mục gần nhất (`MAX_FINDINGS_LOG=200`).
- `observation_buf`: 10 quan sát gần nhất.
- `completed_steps`, `step_count` và `saved_at`.

Chi tiết ở `agent.py:456-466`. Khi khởi tạo, `_load()` đọc lại các trường này. Tuy nhiên, mọi lỗi phân tích tệp đều bị bỏ qua; tệp hỏng khiến phiên bắt đầu với bộ nhớ rỗng thay vì báo lỗi (`agent.py:443-454`).

Thư mục phiên là `recon/<domain>/sessions/<session_id>/`; ID gồm thời gian và UUID (`tools/hunt.py:130-131`). `resume_session_id="latest"` chọn thư mục cuối theo thứ tự tên, không dựa trên một chỉ mục phiên riêng (`tools/hunt.py:143-144`).

### Theo dõi sự kiện trong lúc chạy

`AgentTracer` (`agent.py:1051`) ghi nối tiếp vào `agent_trace.jsonl`. Mỗi sự kiện được đẩy ngay từ bộ đệm xuống tệp, nên có thể xem liên tục bằng `tail -f` (`agent.py:1064-1069`).

| Sự kiện | Dữ liệu đáng chú ý |
|---|---|
| `tool_call` | `event`, `step`, `tool`, `args`; giá trị nhạy cảm trong đối số được che trước khi ghi |
| `tool_result` | `event`, `step`, `tool`, `elapsed_s`, `result_preview`; phần xem trước chỉ lấy `result[:400]` |
| `loop_warn` / `loop_break` | Cảnh báo/phát hiện vòng lặp và dừng vòng lặp |
| `bump` | Chỉ dẫn bổ sung từ người vận hành |
| `finding` | Nội dung phát hiện bị cắt ở `text[:300]` |
| `finish` | Sự kiện kết thúc |

Các dạng sự kiện nằm ở `agent.py:1079-1101`. Những khóa `cookies/cookie/authorization/token/password` bị thay bằng `"REDACTED"` (`agent.py:1058-1077`). Đây là **che bí mật**, không phải sắp xếp lại đối số.

### Hướng dẫn thêm bằng `agent_bump.txt`

Đầu mỗi bước ReAct, `step()` gọi `_check_bump()` để đọc tệp (`agent.py:1305-1316`, `1330`). Nếu có nội dung, agent đưa nó vào bộ nhớ với nhãn `[OPERATOR GUIDANCE]`, ghi sự kiện `bump`, đặt lại bộ phát hiện vòng lặp rồi **xóa nội dung tệp** bằng cách ghi chuỗi rỗng (`agent.py:1312`). Vì thế mỗi nội dung chỉ được dùng một lần, tối đa một lần ở mỗi bước.

CLI có thể ghi chỉ dẫn bằng `agent.py --bump SESSION_DIR "message"` (`agent.py:1820-1826`). Giao diện cần tính đến việc agent chưa đọc ngay nếu đang chờ công cụ chạy xong.

### Bốn loại bộ nhớ khác nhau

| Thành phần | Lưu gì và lưu ở đâu |
|---|---|
| `PatternDB` trong `pattern_db.py` | Các kỹ thuật đã hiệu quả, dạng JSONL; chống trùng theo `target+vuln_class+technique` (`memory/pattern_db.py:69-101`). Schema gồm `ts,target,vuln_class,technique,tech_stack,schema_version` và các trường tùy chọn (`memory/schemas.py:22-24`). `match()` ưu tiên mức thưởng rồi độ mới (`memory/pattern_db.py:139-169`). |
| `lead_board.py` | Sổ manh mối riêng cho từng mục tiêu ở `memory/leads/<target>.jsonl` (`tools/lead_board.py:34-35`). Trạng thái: `new\|investigating\|killed\|reported\|parked` (`:401`). Bảng regex chuyển tín hiệu recon sang các skill `hunt-*` (`:44-120`); nhập lại dữ liệu không làm mất trạng thái cũ. |
| `HuntJournal` trong `hunt_journal.py` | Nhật ký chỉ ghi thêm, mặc định `hunt-memory/journal.jsonl` (`memory/hunt_journal.py:63-66`). Có khóa ghi bằng fcntl và kiểm tra schema (`memory/schemas.py:254-302`); tập giá trị action/result nằm ở `:48-53`. |
| `AuditLog` trong `audit_log.py` | Nhật ký yêu cầu gửi đi ở `hunt-memory/audit.jsonl`, với `ts,url,method,scope_check,schema_version` cùng trường tùy chọn (`memory/schemas.py:44-46`). Việc có lớp này chưa tự chứng minh mọi nhánh đã gọi ghi log. |

`memory/audit_log.py` còn chứa `RateLimiter` giới hạn tốc độ theo host (`:117-149`), `CircuitBreaker` tạm ngắt sau N lần lỗi liên tiếp rồi chờ hồi phục (`:152-201`), `SafeMethodPolicy` cho phép GET/HEAD/OPTIONS còn các method khác cần duyệt (`:204-237`), và `AutopilotGuard`. Các kho JSONL luân chuyển tệp khi đạt 10 MB, giữ 3 bản cũ qua `memory/rotation.py`.

### Kiểm soát phạm vi được phép

Việc chặn diễn ra ở **lúc điều phối công cụ**, chưa nằm trong từng scanner. `ToolDispatcher.dispatch()` (`agent.py:578`) đưa mọi công cụ thuộc `NETWORK_TOOLS` (`:525-530`) qua `AutopilotGuard.check_request(method, "https://{domain}")` (`:632-644`), dùng HTTP method tương ứng của từng công cụ từ `TOOL_METHODS` (`:536-550`).

Guard kiểm tra theo thứ tự **phạm vi → cơ chế ngắt do lỗi → chính sách method** (`memory/audit_log.py:302-356`). Phạm vi là điều kiện chặn cứng được xét trước (`:310-321`). Nếu không có `ScopeChecker`, mặc định `fail_closed=True` chặn mọi yêu cầu mạng (`:322-333`): thiếu thông tin cho phép thì không chạy.

Trong phiên bản Giai đoạn 1, `ScopeChecker.is_in_scope(url)` (`tools/scope_checker.py:38-87`) chỉ trả `True` khi hostname khớp danh sách cho phép và không bị loại trừ. So khớp hậu tố có ranh giới rõ: `*.target.com` nhận `sub.target.com`, không nhận `eviltarget.com` hoặc chính `target.com` (`:133-147`). Đầu vào rỗng/sai trả `False`. **IP/CIDR chưa được hỗ trợ trong phiên bản khảo sát này**: `_is_ip()` phát hiện IP rồi trả `False` kèm cảnh báo stderr (`:66-72`, `149-161`); lớp chưa có logic CIDR. Tài liệu Giai đoạn 2 mô tả phần mở rộng sau đó.

Ngoài ra, các tệp URL do recon tạo được lọc lại theo phạm vi trước khi scanner đọc (`agent.py:794-837`). `run_sqlmap_on_file` lấy `Host:` từ tệp request và chặn host ngoài phạm vi trước khi chạy (`agent.py:615-630`).

### Finding có đáng dùng ngay làm bằng chứng không

`findings_log` là danh sách dict `{tool, severity, text, ts}`; `text` chỉ giữ 500 ký tự (`agent.py:479-485`). `_classify_obs` gán CRITICAL/HIGH/MEDIUM/LOW bằng từ khóa trong văn bản (`agent.py:983-1002`), **không phải kết quả scanner có cấu trúc đã được xác minh**. Phiên chỉ giữ tối đa 200 finding.

Không có nơi lưu đầy đủ cặp request/response trong bản ghi của agent. Quan sát bị cắt ở `MAX_OBS_CHARS=3000` (`agent.py:123`, `473`), preview trace ở 400 ký tự, nội dung finding ở 300–500 ký tự. Tệp kết quả scanner thô vẫn có thể nằm trong `recon/<domain>/` và `findings/<domain>/` rồi được dispatcher tóm tắt (`agent.py:841-981`), nhưng bản tóm tắt của agent đã mất chi tiết. Desktop không thể coi preview là bằng chứng đầy đủ.

### Xác minh bằng `tools/validate.py`

Đây là checklist tương tác **4 cửa kiểm tra** (`tools/validate.py:301-502`):

1. **Lỗi có thật không?** Có kiểm tra danh tính giữa hai tài khoản.
2. **Có trong phạm vi cho phép không?**
3. **Có khai thác được không?** Phải có PoC curl thực tế.
4. **Có trùng báo cáo không?** Tra cứu HackerOne bằng GraphQL.

“7-Question Gate” trong tài liệu skill và `brain.triage_finding()` (`brain.py:1721`) là luồng sàng lọc khác, không phải tên khác của checklist 4 cửa này.

Script nhận câu trả lời từ bàn phím cùng `--program`, `--scanner-summary`, `--scanner-confidence` (`tools/validate.py:854-870`). Điểm CVSS 4.0 là **ước tính theo bảng tra** (`:94-129`). Kết quả gồm khung `hackerone-report.md`, `submission-notes.md` và `validation.json` trong `findings/<program>-<vuln>/` (`:950-979`, `782-849`). JSON phân biệt `validated_finding` với `scanner_hit`, có ghi chú từng cửa và lý do loại. Script phụ thuộc stdin/TTY, chưa phải API gọi hàm để nhận kết quả.

### Ba cách tạo báo cáo

1. **LLM viết:** `Brain.write_report()` (`brain.py:1601`) dựng đầu vào từ bằng chứng, yêu cầu báo cáo cho 3 finding hàng đầu theo mẫu HackerOne (`:1615-1667`), kiểm tra đầu ra bằng `_ground_report_output` để giảm chi tiết bịa rồi lưu `findings/<dir>/04_h1_reports.md`. Lệnh `engine.py report` gọi luồng này (`engine.py:535`).
2. **Script xác minh tạo khung:** `validate.py` như phần trên.
3. **Mẫu Markdown tĩnh:** `skills/report-writing/SKILL.md` có HackerOne (`:72`), Bugcrowd (`:148`), Intigriti (`:185`), Immunefi (`:247`). Agent/`report-writer` đọc chúng như hướng dẫn; chưa có template engine tự điền bốn mẫu từ một finding object.

### Chọn nhà cung cấp AI trong `brain.py`

`LLMClient` ưu tiên `BRAIN_PROVIDER` nếu được chỉ định. Nếu không, `_auto_detect()` ưu tiên nhà cung cấp có biến môi trường API key, rồi thử theo `PROVIDER_PRIORITY` (`brain.py:222-233`, `236-272`). Thứ tự trong mã là ollama, groq, deepseek, cerebras, gemini, kimi, mistral, together, perplexity, orcarouter, openrouter, claude, openai, grok (`:181-185`); cuối cùng quay về Ollama. Các biến như `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GROQ_API_KEY`, `OLLAMA_HOST` được đọc ở `:20-36` và `237-252`.

`BRAIN_MODEL` chỉ định model. Với Ollama, `_pick_model()` duyệt `MODEL_PRIORITY` (`:692-707`, `793-815`); nếu người dùng chỉ rõ một model không có, hàm báo lỗi thay vì âm thầm chọn model khác (`:807-808`).

Lớp nhiều nhà cung cấp này phục vụ **CLI/các bước của `engine.py`**. Trong luồng agent, chỉ nhánh LangGraph có thể dùng `brain._pick_model()` để chọn **tên model** khi `_BRAIN_OK` (`agent.py:1704`); agent không khởi tạo `LLMClient` để suy luận. Tên model được chọn không đồng nghĩa với khả năng gọi nhà cung cấp cloud.

### Có thể tái sử dụng CLI cho desktop tới đâu

`engine.py` cung cấp `setup`, `providers`, `models`, `status`, `chat`, `recon`, `hunt`, `validate`, `triage`, `report`, `chain`, `mcp` (`:806-819`). Đây là chương trình dành cho terminal: `setup`/`chat`/`validate` gọi `input()` (`:255`, `594`, `670-680`); nhiều lệnh in văn bản có màu thay vì trả dữ liệu.

Desktop nên import các thành phần bên dưới: phương thức `Brain.analyze_recon`, `interpret_scan`, `write_report`, `build_chains`, `triage_finding` và helper `load_config`/`save_config` (`engine.py:83-97`). Chúng có thể gọi trực tiếp; các phương thức Brain trả chuỗi. Không thể lấy nguyên giao diện CLI rồi coi là API cho GUI.

### Sơ đồ vị trí dữ liệu

| Dữ liệu | Vị trí mặc định |
|---|---|
| Kết quả trinh sát | `recon/<domain>/` |
| Phiên agent | `recon/<domain>/sessions/<id>/`, chứa `agent_session.json`, `agent_trace.jsonl`, `agent_bump.txt` |
| Phát hiện | `findings/<domain>/` |
| Báo cáo | `reports/<domain>/` |
| Nhật ký, mẫu kỹ thuật, audit | `hunt-memory/journal.jsonl`, `hunt-memory/patterns.jsonl`, `hunt-memory/audit.jsonl`; có thể đổi bằng `POIROT_MEMORY_DIR` |
| Sổ manh mối | `memory/leads/<target>.jsonl`; đây là gốc khác với `hunt-memory/` |
| Cấu hình và khóa API | `~/.poirot/config.json`; lưu provider, model từng provider và **khóa API dạng văn bản rõ**, đặt quyền `0600` |

Đường dẫn runtime được định nghĩa ở `engine.py:53-58` và `tools/hunt.py:88-93`; cấu hình ở `engine.py:58`, `94-97`, `267-287`. Bộ nhớ được mô tả ở `tools/validate.py:804`, `memory/hunt_journal.py:63-66`; lead board ở `tools/lead_board.py:34-35`.

## Những gì có thể dùng lại ngay

- Hàm `run_agent_hunt()` rõ ràng, import được, trả dict và lưu phiên theo cấu trúc dễ dự đoán.
- Trace có thể đọc trực tiếp khi agent đang chạy; trạng thái có thể khôi phục từ `agent_session.json`.
- Có thể hướng dẫn giữa chừng qua `agent_bump.txt`, theo cơ chế đọc một lần ở đầu mỗi bước.
- Kiểm tra phạm vi theo quy tắc xác định, mặc định chặn khi thiếu scope; có lọc tệp recon và kiểm tra host của tệp request.
- Có các lớp giới hạn tốc độ, ngắt khi lỗi liên tiếp, chính sách method và thành phần nhật ký chỉ ghi thêm; dữ liệu JSONL có schema và luân chuyển theo kích thước. Cần kiểm tra nơi gọi thực tế trước khi khẳng định mọi hành động đều được ghi audit.
- Tiếp tục phiên theo ID hoặc `"latest"` (`tools/hunt.py:119-153`).
- Có bộ nhớ học từ các mục tiêu trước và sổ manh mối theo dõi trạng thái/chuyển việc sang skill phù hợp.
- Lớp AI nhiều nhà cung cấp (14 mục trong danh sách) dùng được cho CLI, viết báo cáo và sàng lọc.
- Có xác minh 4 cửa, CVSS 4.0 ước tính, khung báo cáo HackerOne, mẫu cho bốn nền tảng và luồng LLM viết báo cáo dựa trên bằng chứng.
- Trace che các giá trị cookie/token/password theo tên khóa.

## Những gì desktop còn phải bổ sung

| Phần thiếu | Công việc cần làm |
|---|---|
| Bằng chứng đầy đủ | Lưu cặp request/response thô và ảnh; liên kết với giai đoạn thu thập bằng chứng. Các bản ghi 3000/400/300–500 ký tự hiện tại không đủ. |
| Agent dùng nhiều nhà cung cấp | Nối `brain.LLMClient` vào vòng ReAct nếu MVP phải chạy được mà không cần model cục bộ; thuộc giai đoạn provider/settings. |
| API điều khiển không cần terminal | Tạo lớp mỏng start/stop/status/bump qua daemon/HTTP/IPC hoặc bridge; hiện chỉ có gọi hàm trong cùng tiến trình. |
| Finding có cấu trúc | Tạo schema và kho dữ liệu cho request/response/CVSS/trạng thái thay cho văn bản phân loại bằng từ khóa. |
| Phạm vi IP/CIDR | Mở rộng `ScopeChecker`; phiên bản khảo sát đang từ chối IP. |
| Lưu secret an toàn | Đưa khóa khỏi JSON văn bản rõ sang macOS Keychain theo kế hoạch desktop. |
| Chỉ mục dữ liệu | Thêm SQLite hoặc chỉ mục khác trên các phiên/finding/bộ nhớ đang nằm rải rác, phục vụ màn hình danh sách/chi tiết. |
| Điểm gọi ổn định | Gọi trực tiếp `run_agent_hunt()`; không dựa vào cờ `hunt.py --agent` không tồn tại. |
| Xác minh không tương tác | Tách hàm trả kết quả có cấu trúc khỏi script `validate.py` vốn phụ thuộc stdin/TTY. |

## Ranh giới tích hợp

Kết nối bằng **`agent.run_agent_hunt(...)`**, truyền `ScopeChecker` đã tạo cùng `model`, `time_budget_hours` và `max_steps` rõ ràng. Đừng chỉ để thiếu checker rồi chờ mặc định chặn mà không giải thích cho người dùng.

Để cập nhật giao diện, đọc thêm các dòng mới của `agent_trace.jsonl`, đọc định kỳ `agent_session.json` cho finding/bộ nhớ, và ghi `agent_bump.txt` để gửi chỉ dẫn. Hai tệp đầu do engine quản lý, desktop chỉ đọc; tệp bump là kênh ghi dành cho người vận hành và bị xóa nội dung sau khi đọc. Xác minh/sàng lọc/báo cáo nên gọi phương thức `Brain` trực tiếp.

Giữ một nơi chịu trách nhiệm cho mỗi chức năng: dùng lại vòng ReAct, dispatch, điều phối scanner của `tools/hunt.py` và bộ kiểm tra phạm vi. Nếu cần IP/CIDR thì mở rộng `ScopeChecker` hiện có, không viết bộ so khớp thứ hai. Cấu trúc `recon/<domain>/sessions/<id>/` và các đường dẫn bộ nhớ là giao ước với engine; muốn đổi phải sửa cả engine.

## Rủi ro cần tính vào thiết kế

1. **Cao — agent chỉ dùng Ollama.** Các lệnh suy luận tại `agent.py:1223` và `1587` đều đi tới Ollama; `brain.py` chỉ có thể giúp chọn tên model ở `agent.py:1704`. Nếu MVP đã giả định cloud dùng ngay được cho săn lỗi, cần đổi kế hoạch provider/settings.
2. **Cao — khóa API lưu rõ trên đĩa.** `~/.poirot/config.json` chứa khóa nguyên văn (`engine.py:94-97`, `267-283`), chỉ được bảo vệ bằng quyền `0600`. Bản desktop cần kho secret phù hợp.
3. **Cao — nguồn gốc bằng chứng yếu hơn dự kiến.** Finding phân loại bằng từ khóa và bị cắt nội dung (`agent.py:479-485`, `983-1002`, `1083-1085`). Preview trace chỉ để xem tiến độ, không đủ chứng minh lỗi trong báo cáo.
4. **Trung bình — chưa hỗ trợ IP/CIDR.** IP bị chặn ở `tools/scope_checker.py:66-72`. Chương trình chỉ cấp phạm vi IP sẽ không chạy; cần báo ngay ở bước cấu hình thay vì để mọi request bị chặn về sau.
5. **Trung bình — điểm gọi cũ và đổi backend âm thầm.** `hunt.py --agent` chưa được cài đặt; `use_langgraph` có thể quay về vòng tích hợp sẵn khi gặp lỗi (`agent.py:1726-1727`). Backend thực tế có thể khác lựa chọn ban đầu.
6. **Trung bình — khôi phục phiên chưa chắc chắn.** `HuntMemory._load()` bỏ qua lỗi tệp, `latest` dựa vào thứ tự tên thư mục, chưa có khóa cho tệp phiên (`agent.py:443-454`; `tools/hunt.py:143-144`). Các lượt chạy đồng thời cùng domain có thể gây xung đột.
7. **Trung bình — system prompt yêu cầu không từ chối.** `BRAIN_SYSTEM` (`brain.py:733-774`) và `AGENT_SYSTEM` có chỉ dẫn này, nhưng nhà cung cấp hosted vẫn có thể từ chối/lọc. `.chat()` trả `""` khi lỗi (`brain.py:498-506`); giao diện phải xử lý đầu ra rỗng/ngắn.
8. **Trung bình — các gốc bộ nhớ phụ thuộc thư mục chạy khác nhau.** Recon/finding/report/lead dùng gốc repo qua `__file__` (`tools/hunt.py:88-93`; `tools/lead_board.py:34-35`), còn journal/pattern/audit mặc định dùng `Path("hunt-memory")` tương đối với CWD (`memory/hunt_journal.py:65`; `mcp/poirot-mcp/adapters.py:243`). Desktop phải đặt `POIROT_MEMORY_DIR` và thư mục chạy rõ ràng để tránh ghi dữ liệu sang nơi khác.
9. **Cao — chưa dừng hợp tác được.** Hàm chạy đồng bộ trong tiến trình; giới hạn thời gian chỉ ngăn **bắt đầu** công cụ mạng mới khi còn dưới khoảng 10% thời gian (`agent.py:585-599`). Scanner đã chạy có thể kéo dài tới timeout riêng, recon khoảng 3600 giây, quét lỗi khoảng 1800 giây. Nút Stop hiện phải kết thúc tiến trình sidecar và dọn dẹp an toàn, hoặc chờ; chưa thể giả định agent tự dừng ngay.
10. **Trung bình — phụ thuộc binary bên ngoài.** Dispatcher gọi nuclei/sqlmap và các công cụ khác qua `tools/hunt.py`. Bản desktop đóng gói có thể thiếu chúng và chỉ nhận văn bản lỗi. Cần kiểm tra công cụ sẵn có trước khi bắt đầu.

## Giới hạn của lần xác minh này

- Giai đoạn 1 chỉ đọc mã nguồn; không chạy engine để kiểm chứng hành vi.
- Chưa đọc hết mọi nhánh của `brain.py` (khoảng 2.388 dòng) hoặc toàn bộ `tools/hunt.py`. Kết luận về báo cáo/sàng lọc dựa trên các phương thức đã dẫn; điều chưa xác nhận được nêu ngay tại phần liên quan.
