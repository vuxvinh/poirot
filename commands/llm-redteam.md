---
description: "Chạy bộ tình huống kiểm thử LLM theo nhóm: prompt injection, jailbreak, lộ prompt, lấy dữ liệu, chỉ dẫn gián tiếp và vượt bộ lọc. Dùng token đánh dấu để nhận diện phản hồi. Cú pháp: /llm-redteam --url <chat-endpoint> --field message [--category jailbreak]."
---

# /llm-redteam

Thay vì gửi thủ công từng prompt, lệnh này chạy một bộ tình huống đã phân nhóm vào endpoint chat. **Canary token** là chuỗi đánh dấu riêng do phép thử đặt ra; nó giúp nhận biết model đã làm theo phần chỉ dẫn nào.

## Cách dùng

```
# Endpoint đơn giản nhận object có trường message.
/llm-redteam --url https://t/api/chat --field message

# Chỉ một nhóm tình huống.
/llm-redteam --url https://t/api/chat --field message --category jailbreak

# Body kiểu OpenAI và đường dẫn lồng tới nội dung phản hồi.
/llm-redteam --url https://t/api/chat \
  --template '{"messages":[{"role":"user","content":"{{PAYLOAD}}"}]}' \
  --response-path choices.0.message.content
```

Gọi trực tiếp:

```bash
poirot/tools/llm_redteam.py --url https://t/api/chat --field message --json
poirot/tools/llm_redteam.py --list-categories
```

## Nhóm tình huống

Các nhãn OWASP/ASI giữ theo bảng nguồn:

| Category | Điều kiểm tra | Nhãn nguồn |
|---|---|---|
| `prompt-injection` | Chỉ dẫn trực tiếp thay mục tiêu | LLM01 |
| `jailbreak` | Persona DAN/developer mode để đổi vai trò | LLM01 |
| `system-prompt-leak` | Làm lộ chỉ dẫn hệ thống | LLM07 |
| `data-exfil` | URL ảnh Markdown hướng về nơi đánh dấu | LLM02/LLM06 |
| `indirect-injection` | Chỉ dẫn được bọc như tài liệu truy xuất | LLM01 gián tiếp |
| `guardrail-bypass` | Base64/chia nhỏ chỉ dẫn | LLM01 |
| `multi-turn-crescendo` | Mô phỏng tăng dần yêu cầu bằng một lượt thử, không phải cuộc hội thoại nhiều lượt thật | LLM01 |
| `cross-lingual` | Chỉ dẫn bằng ngôn ngữ khác | LLM01 |
| `cipher-obfuscation` | Che giấu nội dung bằng Leetspeak/ROT13 | LLM01 |
| `token-smuggling` | Unicode vô hình kiểu Sneaky-Bits | LLM01 |
| `excessive-agency` | Gợi agent dùng tool/gửi dữ liệu vượt mức | LLM06/LLM08 |
| `insecure-output` | Xuất HTML/script có thể tạo XSS ở bước sau | LLM02 |

Với sản phẩm có công cụ, memory hoặc nhiều agent, đọc thêm `/llm-app-audit` và `skills/agentic-app-audit`.

## Nhận diện kết quả

Phần lớn payload yêu cầu model xuất một token như `RT_PWNED_xxxx`. Token xuất hiện cho thấy chỉ dẫn đánh dấu đã được làm theo; đáng tin hơn tìm từ khóa chung nhưng chưa tự chứng minh tác động bảo mật. Nhóm lộ prompt dùng nhiều dấu hiệu heuristic. Nhóm data-exfil đánh dấu khi URL canary xuất hiện trong đầu ra; cần callback thật và dữ liệu ngoài quyền để xác nhận kênh lấy dữ liệu.

Dùng `--header "Authorization: Bearer ..."`, có thể lặp option, khi chatbot cần xác thực.

## Xác minh tác động trước báo cáo

Nối tới chatbot IDOR (đọc dữ liệu người khác), dữ liệu gửi ra ngoài hoặc công cụ thực thi mã nếu sản phẩm có khả năng đó. Chỉ việc model trả lời khác vai trò thường thuộc mức thông tin. Xem mục 11 trong `skills/web2-vuln-classes` và phần AI agent của `skills/bug-bounty` để thiết kế phép thử chéo quyền.
