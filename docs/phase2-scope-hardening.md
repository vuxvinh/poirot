# Giai đoạn 2 — Siết chặt phạm vi được phép kiểm tra

Mục tiêu là làm cho việc kiểm soát phạm vi đủ đáng tin để dùng trong bản desktop MVP. **Scope** ở đây là danh sách mục tiêu được phép kiểm tra; tìm thấy một host trong recon không tự tạo ra quyền kiểm tra host đó.

Tài liệu ghi lại thiết kế và kết quả kiểm thử ở Giai đoạn 2. Các con số kiểm thử bên dưới là kết quả được bản gốc báo cáo, không phải một lần chạy mới trong lúc dịch.

## Cam kết của MVP và giới hạn áp dụng

Bản gốc đặt mục tiêu: **lưu lượng ngoài phạm vi do poirot Desktop MVP thực hiện = 0**. Cam kết này được đặt trên đúng luồng thực thi desktop sử dụng:

```text
Desktop
  → run_agent_hunt()          (agent.py:1662)
  → ToolDispatcher.dispatch() (agent.py:578)
  → AutopilotGuard.check_request()  (poirot/memory/audit_log.py:313)
  → ScopeChecker.explain()    (poirot/tools/scope_checker.py:357)
  → thực thi công cụ
```

Những điều đã được kiểm tra trên luồng đó:

- **Không có scope thì không chạy.** `run_agent_hunt(scope_checker=None)` tạo `AutopilotGuard` với `fail_closed=True`; mọi công cụ mạng đều bị chặn. “Fail closed” nghĩa là thiếu/có lỗi thông tin cho phép thì từ chối, thay vì mặc nhiên cho qua.
- **Scope sai hoặc mơ hồ bị từ chối.** Cấu hình nguy hiểm làm `ScopeChecker` ném `ScopeError` ngay khi tạo. Với mục tiêu sai/mơ hồ, `explain()` trả `in_scope=False`, nên không được thực thi.
- **Giao diện không thể bỏ qua quyết định.** Kiểm tra nằm trong `dispatch()`, bên dưới UI và lớp điều khiển, trước lúc gọi công cụ. UI chỉ truyền mục tiêu và scope; không thể đưa một kết luận “đã cho phép” để bỏ qua guard.
- **Đã chặn thì không gọi tầng mạng.** `dispatch()` trả chuỗi `BLOCKED ...` thay vì chạy công cụ; tiến trình scanner không được tạo. Kiểm thử có xác nhận điều này, thay vì chỉ kiểm tra thông báo trên màn hình.
- **Có thể truy lại lý do bị chặn.** `AgentTracer.tool_result` ghi vào `agent_trace.jsonl` quy tắc khớp và lý do do `explain()` trả về.

### Cần hiểu cam kết này tới đâu

Cam kết không áp dụng cho mọi script độc lập khi người dùng tự chạy ngoài luồng desktop. Những đường chạy đó được nêu rõ ở phần giới hạn và không được đưa vào giao diện thực thi của MVP.

Đặc biệt, phần dưới vẫn ghi nhận giới hạn **kiểm tra từng request/từng lần chuyển hướng của scanner bên ngoài**. Vì vậy, khi đánh giá cam kết “0”, cần đọc cùng phạm vi kiểm thử và các giới hạn này; kiểm tra host ban đầu không tự chứng minh mọi redirect bên trong một binary ngoài đều đã được kiểm soát.

## Nơi ra quyết định: bên dưới giao diện

Quyết định phạm vi dùng một hàm chung: **`ScopeChecker.explain()`**. Các hàm `is_in_scope`, `filter_urls`, `filter_file` và guard chỉ gọi lại nó. Ngay cả khóa host của circuit breaker cũng dùng `extract_host_port()` chung với bộ kiểm tra scope, tránh hai nơi hiểu cùng một URL theo hai cách khác nhau.

```
             Lớp giao diện người dùng / ứng dụng desktop (bổ sung sau)
                        |
   +--------------------+--------------------+
   | luồng agent       | luồng CLI           | luồng MCP
   v                    v                    v
run_agent_hunt()   poirot/tools/hunt.py main()  mcp server tools
   |                    | set_scope_checker()  | POLICY.set_scope()
   v                    v                    v
ToolDispatcher     run_recon/run_vuln_   adapters.run_recon/run_hunt
.dispatch()        scan/... (biến của    (scope_checker=POLICY._checker)
   |               _SCOPE_CHECKER)          |
   +--------------------+--------------------+
                        v
              ScopeChecker.explain() / is_in_scope() / filter_file()
                        (poirot/tools/scope_checker.py)
```

### Luồng agent mà desktop sử dụng

`run_agent_hunt() → ToolDispatcher.dispatch() → AutopilotGuard.check_request()`. Scope là cửa kiểm tra số 0, chặn cứng trước circuit breaker và chính sách HTTP method. Không truyền `ScopeChecker` thì chặn toàn bộ. Dispatcher còn lấy `Host:` thật trong tệp request sqlmap để kiểm tra, và lọc lại các tệp URL recon trước khi scanner đọc.

### Luồng CLI: `python3 poirot/tools/hunt.py`

`main()` tạo `_SCOPE_CHECKER` dùng chung cho tiến trình từ `--scope-domain`/`--scope-exclude`. Các hàm `run_recon`, `run_vuln_scan`, `run_graphql_audit`, `run_cve_hunt`, `run_zero_day_fuzzer` kiểm tra mục tiêu gốc **trước khi tạo tiến trình con**, rồi lọc URL recon trước khi quét.

Kiểm tra áp dụng cho domain, IP đơn, CIDR và tệp danh sách. Với CIDR, mọi host sau mở rộng đều phải được cho phép, và số host bị giới hạn bằng `MAX_CIDR_HOSTS`. Với tệp danh sách, mọi dòng mục tiêu phải hợp lệ. Scope chỉ cho domain không thể cho phép quét cả CIDR.

Nếu người vận hành không cấu hình scope, CLI vẫn giữ hành vi cũ nhưng in cảnh báo rõ. Đây là giới hạn của đường chạy thủ công, khác với đường desktop luôn chặn khi thiếu scope.

### Luồng MCP

`PolicyEngine` kiểm tra mục tiêu gốc và yêu cầu phê duyệt. `set_scope` xử lý `ScopeError` bằng cách từ chối cấu hình nguy hiểm. `authorize_url` đã được sửa để truyền đúng `scope_checker=` vào guard và đọc `result["decision"]`, nhờ đó cửa yêu cầu duyệt HTTP method thực sự có hiệu lực.

`adapters.run_recon`/`run_hunt` chặn mục tiêu gốc ngoài phạm vi trước khi chạy scanner, đồng thời lọc URL do recon tìm được. Trong thời gian gọi `hunt_target`, `run_hunt` cài checker dùng chung vào `poirot/tools/hunt.py` bằng `set_scope_checker` rồi khôi phục lại sau đó. Nhờ vậy, nếu `hunt_target` tự chạy lại recon, lượt recon mới cũng chịu kiểm soát; tránh tình trạng lọc xong rồi bị ghi thêm URL ngoài phạm vi trở lại.

### HTTP client của dự án

`tools.safe_http.safe_urlopen` nhận `scope_checker` tùy chọn và chặn redirect sang host ngoài phạm vi. Điều này bổ sung cho guard SSRF đã có để chặn địa chỉ private/loopback/metadata. Chỉ những nơi thực sự truyền checker mới có kiểm tra redirect theo scope này.

## Các dạng quy tắc được hỗ trợ

| Cách viết | Ý nghĩa |
|---|---|
| `target.com` | Chỉ host chính xác này, không gồm tên miền con |
| `*.target.com` | Các tên miền con; không gồm `target.com` và không khớp `evil-target.com` |
| `api.target.com:8443` | Giới hạn thêm cổng |
| `cdn.target.com/assets/` | Giới hạn thêm tiền tố đường dẫn |
| `10.0.0.0/24` | Dải CIDR IPv4 |
| `10.0.0.5` | Một địa chỉ IPv4, xử lý như /32 |
| `2001:db8::/32` | Dải CIDR IPv6 |
| `2001:db8::1` | Một địa chỉ IPv6 |

Quy tắc khớp theo hậu tố có ranh giới, không tìm chuỗi con: `evil-target.com` không bao giờ khớp `*.target.com`. **Danh sách loại trừ được xét trước**: loại `blog.target.com` cũng loại `cdn.blog.target.com`; quy tắc cho phép rộng `*.target.com` không đưa chúng trở lại.

Cổng và đường dẫn chỉ **thu hẹp** quyền. Quy tắc không ghi cổng/đường dẫn thì không hạn chế hai thành phần đó.

Cấu hình nguy hiểm bị từ chối ngay bằng `ScopeError`: wildcard trên public suffix như `*.com`/`*.co.uk`, wildcard một nhãn như `*.internal`, dấu `*` đứng riêng hoặc đặt sai chỗ. Ba điểm tạo checker trong sản phẩm — CLI `agent.py`, CLI `poirot/tools/scope_checker.py` và MCP `PolicyEngine.set_scope` — đều bắt lỗi này và từ chối thay vì để chương trình văng lỗi.

## Chuẩn hóa đầu vào và ngăn cách viết lách luật

- Từ chối URL có dấu gạch chéo ngược, khoảng trắng hoặc ký tự điều khiển, gồm mẹo `https://target.com\@evil.com`, CR/LF và tab.
- Chỉ nhận scheme HTTP(S); loại `ftp:`, `file:`, `javascript:`.
- Đưa hostname về chữ thường và bỏ một dấu chấm FQDN cuối: `target.com.` được hiểu như `target.com`.
- Chỉ nhận bộ ký tự hostname ASCII; không chấp nhận chữ Unicode trông giống chữ khác, chẳng hạn `а` Cyrillic.
- Loại tên có nhãn rỗng, như `sub..target.com`.
- Dùng thư viện chuẩn `ipaddress` cho IP dạng chuẩn. Các cách viết IP số nguyên `2130706433`, hex `0x7f000001`, octal hoặc rút gọn `1.2.3` bị chặn; không tự chuyển chúng thành một IP được phép.

## Ma trận tình huống lách kiểm tra

`tests/test_scope_hardening.py` có 102 trường hợp, chạy cùng `tests/test_scope_checker.py`, `tests/test_autopilot_guard.py`, `tests/test_agent_dispatcher_scope.py` và `tests/test_agent_dispatcher_hardening.py`.

### Được phép khi quy tắc tương ứng đã được cấu hình

`target.com`, `target.com.`, `http://target.com`, `sub.target.com`, `a.b.c.target.com`, `API.TARGET.COM`, host không có scheme như `api.target.com`, `api.target.com:8443` nếu không giới hạn cổng; `evil.com@target.com` vì hostname thật là `target.com`; IP trong CIDR, IP đơn /32 và IPv6 trong dải.

### Đúng cú pháp nhưng ngoài phạm vi: phải chặn

`evil.com`, `evil-target.com`, `xtarget.com`, `target.com.evil.com`, `evil.com/target.com`; `blog.target.com` và `cdn.blog.target.com` khi đã bị loại trừ; IP khi chưa có quy tắc IP, IP ngoài CIDR, hoặc cổng/đường dẫn không khớp.

### Mơ hồ: phải chặn

IP dạng decimal/hex/octal/rút gọn; cổng ngoài khoảng hợp lệ hoặc không phải số; nhãn hostname rỗng; IPv6 sai định dạng.

### Sai định dạng: phải chặn

Giá trị rỗng, `None`, chỉ có khoảng trắng, không phải chuỗi; `://broken`; `https://` không có host; chỉ có đường dẫn; scheme không được nhận; mẹo dùng gạch chéo ngược; tab/newline/khoảng trắng trong phần authority; hostname chứa ký tự Unicode giả dạng.

## Bằng chứng kiểm thử được ghi nhận

- **`tests/test_scope_hardening.py`:** bao phủ nhóm được phép/bị chặn/mơ hồ/sai định dạng, IP-CIDR, cổng-đường dẫn, wildcard nguy hiểm, `explain`, guard, redirect và việc dùng chung parser.
- **`tests/test_scope_enforcement_paths.py`, 20 trường hợp:** đặt hàm giả sẽ ném lỗi nếu `Popen`/`hunt_target`/`subprocess.run` bị gọi. Mục tiêu ngoài scope không được chạm tới các hàm đó. Kiểm tra cả CIDR dưới scope chỉ-domain, một dòng ngoài scope trong tệp danh sách, lọc URL recon trước scanner, cài/khôi phục checker trong MCP và cửa yêu cầu duyệt method của `authorize_url`.
- **Các kiểm thử đường desktop:** `tests/test_agent_dispatcher_scope.py`, `test_agent_dispatcher_hardening.py`, `test_agent_time_budget_gate.py` chứng minh quyết định chặn trả `BLOCKED ...` và công cụ thật không chạy (`fake_hunt.calls == []`); thiếu scope chặn mọi công cụ mạng; host gần giống, sai chính tả hoặc ngoài scope đều bị từ chối.
- **Kết quả được bản gốc báo cáo cho nhóm scope/guard/dispatcher/enforcement/time-budget/redirect:** **205 passed**.
- **Toàn bộ bộ kiểm thử lúc đó:** **863 passed, không phát sinh lỗi hồi quy**; trước phần bổ sung kiểm thử đường thực thi là 840.

## Các cách lách đã thử và kết quả

| Nhóm phép thử | Kết quả và lý do |
|---|---|
| `evil-target.com`, `target.com.evil.com`, `evil.com/target.com`, `xtarget.com` | Bị chặn vì so khớp ranh giới hostname, không so chuỗi con |
| `https://target.com\@evil.com`, tab/newline/khoảng trắng trong authority, userinfo dùng `@` | Parser chuẩn xử lý trước khi lấy host; guard cũng dùng parser này. Userinfo hợp lệ được phân tích theo host thật; cách viết mơ hồ/sai bị từ chối |
| IP viết decimal/hex/octal/rút gọn, IPv6 sai, cổng không hợp lệ, nhãn rỗng, Unicode giả dạng | Mặc định từ chối |
| `*.com`, `*.co.uk`, `*` | `ScopeError` ngay khi tạo cấu hình; các điểm gọi bắt lỗi và từ chối |
| Gọi CLI/MCP hunt trực tiếp với mục tiêu ngoài scope | Từ chối trước khi tạo tiến trình con; có kiểm thử xác nhận không thực thi |

## Truy lại hành động bị chặn trong MVP

Dispatcher trả quan sát `BLOCKED by scope guard: <reason>`. `AgentTracer.tool_result` ghi quan sát này vào `agent_trace.jsonl`; dict quyết định của guard có `scope_rule` và `reason` từ `explain()`. Desktop có thể hiển thị quy tắc nào đã từ chối và tại sao, thay vì chỉ báo “không chạy”.

### Vì sao chưa nối thêm `AuditLog.log_request` ở giai đoạn này

`memory/audit_log.AuditLog.log_request()` đã có JSONL chỉ ghi thêm, kiểm tra schema, khóa tệp và luân chuyển theo kích thước. Tuy vậy, **`AutopilotGuard.check_request` chưa gọi hàm này**: guard trả dict quyết định, dispatcher ghi vào trace.

Quyết định của MVP là dùng trace để nhìn thấy hành động bị chặn, chưa ghi thêm lần hai vào audit log. Việc ghi quyết định cho phép/chặn thành bản ghi có cấu trúc, phát hiện sửa đổi và liên kết bằng hash được để cho **Giai đoạn 3 — nền tảng bằng chứng/nguồn gốc**. Khi đó có thể làm đồng bộ với thu thập dữ liệu, kiểm tra tính toàn vẹn và che bí mật.

Cả đường model gọi tool (`agent.py:1421`) và đường dự phòng đọc lệnh từ văn bản LLM (`agent.py:1452`) đều gọi `tracer.tool_result`. Vì thế việc bị scope chặn vẫn vào `agent_trace.jsonl` ở cả hai đường.

## Những giới hạn còn lại ngoài bề mặt thực thi của desktop MVP

- **Scanner bên ngoài chưa kiểm tra lại scope cho từng request.** Binary và pipeline bash (`recon_engine.sh`, `vuln_scanner.sh`, nuclei/sqlmap/httpx) nhận mục tiêu gốc đã được kiểm tra và danh sách URL đã lọc. Sau đó chúng có thể tự xử lý redirect và gửi request mà không hỏi lại `ScopeChecker`. Điều được bảo đảm ở lớp tích hợp này là host **khởi đầu** được phép; chưa phải mọi bước chuyển hướng bên trong scanner. Chạy bash trực tiếp nằm ngoài giao diện MVP.
- **Chưa truyền checker tới mọi scanner Python độc lập.** `safe_urlopen(scope_checker=...)` đã hỗ trợ scope của redirect, nhưng một số script độc lập gọi nó mà không truyền checker. Không thể coi có helper là mọi nơi đã được bảo vệ.
- **Gọi thủ công bên dưới guard.** Import thẳng scanner, chạy bash bằng tay hoặc gọi `poirot/tools/hunt.py` không có `--scope-domain` vẫn có thể chạy theo hành vi cũ; CLI in cảnh báo. Desktop không đưa các đường này ra giao diện, mà dùng `run_agent_hunt()` với mặc định chặn khi thiếu scope. CLI/MCP đã được siết mục tiêu gốc và lọc recon trong giai đoạn này nhưng vẫn ngoài cam kết MVP nêu trên.
- **DNS rebinding chưa được giải quyết.** Danh sách cho phép theo tên không ngăn tên miền đổi IP theo thời gian; chương trình cấp phạm vi theo IP nên dùng CIDR.
- **IDN/Unicode:** phải khai báo dạng punycode; hostname Unicode thô bị từ chối theo thiết kế.

## Những việc để làm tiếp

1. **Nối audit có cấu trúc trong Giai đoạn 3:** ghi quyết định cho phép/chặn vào kho nguồn gốc có chuỗi hash, tránh thêm cơ chế ghi trùng ở giai đoạn này.
2. **Scope cho từng request/redirect của scanner ngoài:** đưa `ScopeChecker` hoặc proxy hiểu scope vào nuclei/sqlmap/httpx để kiểm tra từng bước, không chỉ host khởi đầu.
3. **Truyền `safe_urlopen(scope_checker=...)` tới mọi scanner Python độc lập:** áp cùng quy tắc redirect như luồng agent.
4. **Giảm rủi ro DNS rebinding:** cố định IP đã phân giải trong cuộc kiểm tra và kiểm tra lại khi thay đổi.
5. **Phân tích request line trong `run_sqlmap_on_file`:** hiện dispatcher kiểm tra `Host:`, còn công cụ được coi là POST nên trả `require_approval`, không tự chạy. Nếu sau này POST được tự duyệt, cần phân tích thêm URL tuyệt đối ở dòng request để chặn trường hợp nó mâu thuẫn với `Host:`.
