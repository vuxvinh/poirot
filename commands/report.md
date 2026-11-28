---
description: "Tạo bản báo cáo cho HackerOne, Bugcrowd, Intigriti hoặc Immunefi, gồm PoC, tác động, CVSS 3.1 và cách sửa. Chạy /validate trước. Cú pháp: /report."
---

# /report

Viết báo cáo đủ để người sàng lọc tái hiện và đánh giá tác động. Trước đó `/validate` phải xác nhận finding qua các cửa kiểm tra; không dùng bản báo cáo trau chuốt để thay cho bằng chứng còn thiếu.

## Cách dùng và đầu vào

```
/report
```

Cung cấp nền tảng, nhóm lỗi, endpoint, hai tài khoản/ID thử nếu cần chứng minh quyền chéo, request chính xác, response thể hiện tác động và công nghệ liên quan để đề xuất sửa đúng.

## Nội dung tạo ra

Tiêu đề theo công thức **[nhóm lỗi] tại [endpoint] cho phép [vai trò] thực hiện [tác động]**; đoạn tóm tắt mở bằng kết quả; chi tiết nguyên nhân; CVSS 3.1 kèm vector; bước tái hiện có request sao chép được; định lượng dữ liệu/người dùng; cách sửa cụ thể 1–2 câu; ảnh/video/cặp request-response hỗ trợ.

## Phải lưu xuống tệp

Lưu toàn bộ báo cáo và hướng dẫn sàng lọc cuối vào thư mục finding. Checklist trước gửi, nguồn tham khảo, ghi chú giới hạn và lưu ý submission không được chỉ nằm trong terminal.

Trong `findings/<target-or-program>-<bug-class>/`, có `hackerone-report.md` hoặc `bugcrowd-report.md`/`intigriti-report.md`/`immunefi-report.md`; `submission-notes.md` giữ checklist/nguồn/lưu ý; `evidence/` giữ bằng chứng. Nếu validate đã tạo submission-notes.md thì cập nhật tệp đó, không tạo bản ghi chú thứ hai. Giữ liên kết `scanner_summary` trong validation.json để truy từ scanner hit tới finding đã xác minh.

## Điều chỉnh theo nền tảng

- **HackerOne:** Summary, Vulnerability Details, Steps to Reproduce, Impact, Recommended Fix; CVSS/vector; cách dựng hai tài khoản; nguồn gợi ý dưới 600 từ.
- **Bugcrowd:** nhóm VRT/subcategory và P1–P4; Expected/Actual Behavior; giải thích severity theo VRT.
- **Intigriti:** CVSS dễ thấy ở đầu, bước rõ và tác động nghiệp vụ.
- **Immunefi/Web3:** nguyên nhân tại mã Solidity; test Foundry chạy được; tác động kinh tế có cách tính; so chức năng tương tự có check nhưng nơi này thiếu.

## Văn phong

Viết điều đã quan sát, tránh “có thể có khả năng…” làm kết luận. Câu đầu nói người tấn công được gì. Đưa dữ liệu/hành động thật thay cho riêng 200 OK; định lượng bằng căn cứ. Ngắn gọn cho người đọc, nguồn gợi ý dưới 600 từ khi vẫn đủ tái hiện. Tách rõ giới hạn chưa xác minh thay vì phóng đại.

## CVSS trong mẫu nguồn

Các vector dưới được nguồn dùng làm ví dụ; tính lại bằng công cụ/định nghĩa CVSS thay vì sao chép điểm nếu điều kiện khác:

| Ví dụ | Vector nguồn nêu | Điểm nguồn ghi |
|---|---|---|
| IDOR đọc PII, cần tài khoản | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 Medium |
| Vượt xác thực tới admin | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 Critical |
| SSRF tới metadata | `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N` | 9.1 Critical |
| Stored XSS, scope changed trong mẫu | `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N` | 8.2 High |

Những nhãn/điểm ở bảng gốc có thể không tương ứng hoàn toàn với vector hoặc điều kiện thực tế. Giữ để đối chiếu tài liệu, không dùng làm bảng chấm tự động.

## Trao đổi khi mức độ bị hạ

Nêu bằng chứng cụ thể: chỉ cần tài khoản miễn phí; dữ liệu PII loại nào; số bản ghi và thời gian có căn cứ; truy cập từ ngoài không cần mạng nội bộ; hậu quả với tính năng/dữ liệu nào. Chỉ đề cập nghĩa vụ GDPR/CCPA khi có căn cứ phù hợp, không dùng như lời hù dọa chung.

## Rà cuối

- [ ] Tiêu đề và câu đầu nêu tác động.
- [ ] Request/response chính xác, có thể dựng lại.
- [ ] Có hai tài khoản khi cần quyền chéo.
- [ ] CVSS được tính và vector ghi đúng.
- [ ] Cách sửa cụ thể, path/tên tham số không sai.
- [ ] Độ dài vừa đủ, severity khớp phần đã chứng minh.
- [ ] Đã lưu báo cáo, notes và evidence cùng finding.
