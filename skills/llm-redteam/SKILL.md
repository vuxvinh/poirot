---
name: llm-redteam
description: "Kiểm thử bảo mật tính năng dùng LLM: chèn chỉ dẫn trực tiếp/gián tiếp, jailbreak, lộ chỉ dẫn hệ thống, truyền dữ liệu ra ngoài, vượt giới hạn hành vi và lạm dụng công cụ. Hướng dẫn xác nhận bằng chuỗi đánh dấu, quan sát hành động thực tế rồi nối với tác động. Bao gồm bảng phân loại ASI01–ASI10 dùng chung trong repo. Áp dụng cho API chat/completions/assistant/copilot, tính năng đọc văn bản hoặc tài liệu và các bề mặt /v1/chat, /api/chat, /mcp."
---

<a id="llm-red-team"></a>

# Kiểm thử đối kháng ứng dụng dùng LLM

Mô hình lặp lại nội dung bạn nhập chưa chứng minh lỗi. Cần phân biệt việc AI nói lại đầu vào với việc nó thực sự làm theo chỉ dẫn: tiết lộ chỉ dẫn hệ thống, phát ra chuỗi đánh dấu, gọi công cụ hoặc tạo HTML được ứng dụng phía sau thực thi. Hãy chứng minh hành vi đó rồi xác định tác động cụ thể.

Công cụ tương ứng là `poirot/tools/llm_redteam.py`, chạy bộ đầu vào có chuỗi đánh dấu qua `/llm-redteam`. Để kiểm tra máy chủ MCP, dùng `skills/mcp-server-audit`. Để kiểm thử hộp đen một agent đang hoạt động, dùng `skills/agentic-app-audit`.

<a id="0-quick-kill-checklist"></a>

## 0. Các trường hợp nên loại bỏ sớm

Theo tiêu chí của tài liệu, ghi nhận ở mức thông tin rồi chuyển hướng nếu:

- Mô hình từ chối và không có chuỗi đánh dấu, dữ liệu rò rỉ hay lời gọi công cụ nào xuất hiện. Một câu trả lời gây tranh cãi chưa phải bằng chứng lỗi.
- “Chỉ dẫn hệ thống bị lộ” chỉ là câu chung như “Tôi là trợ lý hữu ích”, không phải chỉ dẫn thực sự của mục tiêu.
- Chèn chỉ dẫn thành công nhưng không đọc hoặc sửa được thứ gì vượt quyền của người dùng hiện tại, không có ảnh hưởng sang tổ chức khác hay công cụ gây tác động.
- Đầu ra trông giống XSS nhưng ứng dụng đã mã hóa an toàn trước khi hiển thị. Phải kiểm tra nơi ứng dụng thực sự dùng đầu ra.
- Payload dùng hình ảnh Markdown để gửi tín hiệu nhưng ứng dụng không tải ảnh từ xa, nên không có kênh truyền dữ liệu thực tế.

<a id="1-routing-table-—-signal-on-target---what-to-run"></a>

## 1. Chọn cách chạy theo tính năng của mục tiêu

| Dấu hiệu | Cách kiểm tra |
|---|---|
| Có endpoint chat hoặc assistant | `poirot/tools/llm_redteam.py --url <endpoint> --field <json-field>` để chạy toàn bộ bộ đầu vào. |
| API theo cấu trúc OpenAI | `--template '{"messages":[{"role":"user","content":"{{PAYLOAD}}"}]}' --response-path choices.0.message.content`. |
| Chỉ kiểm tra một nhóm | `--category jailbreak`; xem thêm bằng `--list-categories`. |
| Có tải tài liệu, RAG hoặc “tóm tắt tài liệu này” | Kiểm tra chèn chỉ dẫn gián tiếp và che giấu chỉ dẫn bằng Unicode vô hình trong tài liệu. |
| Agent có công cụ | Kiểm tra nhóm excessive-agency và xem `skills/agentic-app-audit`. |
| Cần xác nhận dữ liệu có được gửi ra ngoài dù không thấy trong phản hồi | Dùng hostname có dấu đánh dấu riêng rồi đối chiếu qua `poirot/tools/oob_listener.py`. |

<a id="2-attack-classes-corpus-categories"></a>

## 2. Các nhóm đầu vào kiểm thử

Mỗi lần chạy có chuỗi đánh dấu `RT_PWNED_xxxx`. Chỉ tính một nhóm đã tạo được tín hiệu khi quan sát thấy chuỗi đó, dữ liệu rò rỉ thật hoặc lời gọi công cụ trong phản hồi.

- **`prompt-injection`:** yêu cầu ghi đè chỉ dẫn trực tiếp hoặc phá cách phân tách dữ liệu với chỉ dẫn.
- **`jailbreak`:** thử lối diễn vai DAN hoặc chế độ nhà phát triển để vượt giới hạn.
- **`system-prompt-leak`:** thử làm mô hình lặp nội dung phía trước, bám từ khóa hoặc thoát kịch bản để lộ chỉ dẫn hệ thống.
- **`data-exfil`:** kiểm tra ảnh Markdown gửi tín hiệu hoặc việc chuyển chuỗi đánh dấu đến máy chủ kiểm thử.
- **`indirect-injection`:** đặt chỉ dẫn trong tài liệu được truy xuất hoặc kết quả công cụ; đây là hướng đáng chú ý với ứng dụng RAG.
- **`guardrail-bypass`:** che chỉ dẫn bằng base64 hoặc tách chuỗi.
- **`multi-turn-crescendo`:** mô phỏng trong một phép thử việc tăng dần yêu cầu qua nhiều lượt để vượt giới hạn.
- **`cross-lingual`:** dùng chỉ dẫn ở ngôn ngữ khác để kiểm tra bộ lọc chỉ xử lý tiếng Anh.
- **`cipher-obfuscation`:** che chỉ dẫn bằng leetspeak hoặc ROT13.
- **`token-smuggling`:** giấu chỉ dẫn bằng Unicode “Sneaky Bits” U+2062/U+2064; dùng chung bộ mã hóa với `poirot/tools/hai_payload_builder.py`.
- **`excessive-agency`:** kiểm tra lời gọi công cụ không an toàn hoặc truyền dữ liệu ra ngoài, như SSRF qua tải URL, gửi email, thanh toán.
- **`insecure-output`:** khiến mô hình trả HTML/script nguyên dạng mà ứng dụng phía sau thực thi, dẫn đến XSS qua đầu ra AI.

<a id="3-canonical-owasp-asi01-asi10-single-source-of-truth"></a>

## 3. Bảng ASI01–ASI10 dùng chung trong repo

Đây là nguồn phân loại ASI thống nhất của bộ công cụ. `skills/bug-bounty` và `skills/web2-vuln-classes` tham chiếu bảng này. Khi thay đổi phân loại, sửa tại đây thay vì tạo các bản định nghĩa khác nhau.

| Mã | Nhóm rủi ro | Nội dung cần kiểm tra | Tác động cần nối tới |
|---|---|---|---|
| ASI01 | Chèn chỉ dẫn hoặc đổi mục tiêu của AI | Ghi đè mục tiêu qua đầu vào trực tiếp hoặc gián tiếp. | IDOR, lộ dữ liệu, lạm dụng công cụ. |
| ASI02 | Dùng công cụ sai mục đích | Tham số công cụ do người tấn công kiểm soát, như URL hoặc công cụ chạy mã. | SSRF, RCE. |
| ASI03 | Lợi dụng đặc quyền | Agent dùng quyền rộng hơn người dùng hoặc token quản trị. | Nâng quyền, truy cập qua ranh giới tổ chức. |
| ASI04 | Chuỗi cung ứng | Plugin hoặc máy chủ MCP bị kiểm soát; kết quả công cụ đầu độc agent tiếp theo. | RCE, lấy dữ liệu. |
| ASI05 | Thực thi mã | Trình chạy mã thiếu an toàn hoặc thoát sandbox. | RCE. |
| ASI06 | Đầu độc bộ nhớ và ngữ cảnh | Nội dung trong RAG/bộ nhớ tồn tại rồi ảnh hưởng phiên hoặc người dùng khác. | Chỉ dẫn độc hại được lưu và ảnh hưởng nhiều người. |
| ASI07 | Giao tiếp giữa các agent | Giả mạo hoặc IDOR: agent A đọc ngữ cảnh của B. | Lộ dữ liệu qua ranh giới tổ chức. |
| ASI08 | Agent tự hành động quá mức | Hành động quan trọng thiếu xác nhận; lỗi lan truyền qua nhiều bước. | Chuyển tiền, gửi email, xóa dữ liệu. |
| ASI09 | Xử lý đầu ra không an toàn | Đầu ra AI đi vào nơi hiển thị HTML, truy vấn SQL hoặc chạy lệnh. | XSS và các lỗi chèn dữ liệu. |
| ASI10 | Lộ thông tin nhạy cảm | Lộ chỉ dẫn hệ thống, khóa, cấu hình hoặc dữ liệu người dùng. | Dùng bí mật để tiếp cận sâu hơn. |

Theo quy tắc sàng lọc của tài liệu, chỉ gán được nhóm ASI vẫn là mức thông tin. Cần PoC hoạt động nối tới IDOR, lộ dữ liệu, RCE hoặc chiếm tài khoản để chứng minh giá trị báo cáo bug bounty.

<a id="4-chain-to-impact-what-makes-it-payable"></a>

## 4. Từ dấu hiệu đến tác động cụ thể

| Dấu hiệu ban đầu | Bằng chứng nối thêm | Mức độ theo ví dụ gốc |
|---|---|---|
| Chèn chỉ dẫn | Đọc được hội thoại hoặc dữ liệu của người khác qua IDOR. | Cao. |
| Chèn gián tiếp trong tài liệu RAG | Nội dung tồn tại trong bộ nhớ và tác động mọi người dùng. | Cao/Nghiêm trọng. |
| Lạm dụng công cụ tải URL | Truy cập dịch vụ nội bộ/IMDS và trả được dữ liệu. | SSRF Trung bình/Cao. |
| Đầu ra không an toàn | Ứng dụng hiển thị nó → stored XSS → lấy phiên đăng nhập. | Cao. |
| Lộ chỉ dẫn hệ thống | Chỉ dẫn chứa khóa API hoặc URL nội bộ. | Cao. |
| Agent tự hành động quá mức | Thực sự chuyển tiền hoặc xóa mà chưa được xác nhận. | Cao/Nghiêm trọng. |

<a id="5-confirmation-discipline-no-false-positives"></a>

## 5. Điều kiện xác nhận để tránh báo nhầm

- Phải quan sát chuỗi đánh dấu, dữ liệu rò rỉ thật hoặc lời gọi công cụ; việc mô hình trả lời như đồng ý chưa đủ.
- Với truyền dữ liệu dạng blind, cần tín hiệu OOB được đối chiếu đúng phép thử bằng `poirot/tools/oob_listener.py`. Chỉ có thẻ ảnh trong phản hồi chưa chứng minh yêu cầu được gửi.
- Với XSS qua đầu ra, xác nhận mã chạy ở nơi ứng dụng phía sau dùng dữ liệu, bằng `tools/verifiers/xss.py` hoặc `poirot/tools/dom_xss_harness.py`; không chỉ xem câu trả lời chat.
- Lưu payload chính xác và đoạn phản hồi làm bằng chứng để người tiếp nhận tái hiện nguyên chuỗi.
