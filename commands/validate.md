---
description: "Xác minh finding trước khi viết báo cáo bằng 7 câu hỏi, danh sách loại và 4 cửa rà soát. Kết quả PASS hoặc KILL kèm lý do. Cú pháp: /validate."
---

# /validate

Kiểm tra đầy đủ finding trước khi dành công viết báo cáo: thực tế khai thác, phạm vi, nguyên nhân/tác động, trùng lặp và chất lượng bằng chứng.

## Cách dùng

```
/validate
```

Cung cấp endpoint, nhóm lỗi, PoC thể hiện điều gì và chương trình mục tiêu. Nếu có kết quả scanner, truyền `--scanner-summary findings/<target>/summary.json` để bản ghi xác minh giữ được nguồn gốc phân loại.

## Bảy câu hỏi

1. **Tái hiện được ngay không?** Ghi điều kiện chuẩn bị; HTTP method/URL/header/body; phần response/hành động chứng minh; hậu quả thật; thời gian/vốn cần. Chưa có request mà mới dự định đọc thêm mã thì chưa là finding xác nhận.
2. **Tác động có được nhận?** Đọc nhóm lỗi/tác động được phép và các mục loại.
3. **Tài nguyên trong scope?** Đúng domain/path, môi trường và bên vận hành.
4. **Quyền ban đầu hợp lý?** User thường làm việc chỉ admin được làm là hướng hợp lệ; admin làm việc được thiết kế cho admin không tự là lỗi.
5. **Có phải known issue/hành vi thiết kế?** Tìm disclosure, changelog, API docs.
6. **Tác động vượt mức “về kỹ thuật có thể”?** Nêu dữ liệu/hành động thật. XSS cần giải thích quyền/ngữ cảnh; SSRF cần biết request/dữ liệu tới đâu; IDOR cần dữ liệu B từ phiên A. Không chỉ HTTP 200, popup hoặc lỗi chung.
7. **Có thuộc trường hợp không nhận độc lập?** Thiếu header, introspection, self-XSS, redirect, SSRF DNS-only, logout CSRF, banner, form không nhạy cảm thiếu rate limit, riêng thiếu cờ cookie… cần tác động/chuỗi được chính sách nhận.

## Chứng minh chéo danh tính

Với lỗi quyền, dùng A/B và ghi chủ dữ liệu, phiên đang dùng, kết quả bằng phiên mới và so ẩn danh/đăng nhập. Các khác biệt cần phù hợp loại lỗi; auth bypass ẩn danh có thể tự là ranh giới cần chứng minh. Không coi các trường trống là đạt.

## Chuỗi bổ sung

| Dấu hiệu đầu | Bằng chứng cần thêm |
|---|---|
| Open redirect | OAuth code/token tới bên tấn công và sử dụng được |
| SSRF DNS | Request/dữ liệu/tác động nội bộ phù hợp scope |
| Clickjacking | PoC hoàn tất hành động nhạy cảm |
| CORS rộng | Trình duyệt đọc dữ liệu có phiên từ origin ngoài |
| Prompt injection | Quyền/data chéo tài khoản hoặc hành động tool vượt mức |

Finding cùng dữ liệu tài khoản mình, SQLi chỉ lỗi chuỗi, không lockout mà chưa vượt OTP, SAML metadata chưa có signature abuse cũng chưa đủ theo bộ lọc nguồn. Chỉ nối/report khi các bước được xác nhận; chính sách chương trình quyết định tiêu chí cuối.

## Bốn cửa đều phải đạt

**Cửa 0, khoảng 30 giây:** request thật, scope đã đối chiếu, tái hiện từ đầu và đã lưu bằng chứng.

**Cửa 1, khoảng 2 phút:** người tấn công thu được gì; dữ liệu/hành động có nhạy cảm không; ai bị ảnh hưởng; có điều kiện khó xảy ra chưa nêu rõ không.

**Cửa 2, khoảng 5 phút:** tìm Hacktivity theo endpoint/nhóm lỗi, GitHub issues, 5 disclosure mới nhất nếu có, known issue trong changelog.

**Cửa 3, khoảng 10 phút:** tiêu đề có nhóm/vị trí/người khai thác/tác động; request chính xác; evidence thể hiện kết quả; tính CVSS theo tình huống; cách sửa 1–2 câu cụ thể.

## Kết luận

**PASS:** bảy câu và bốn cửa đủ bằng chứng, chuyển `/report`. **KILL:** ghi câu chưa đạt và lý do rồi chuyển hướng/giữ manh mối. **DOWNGRADE:** mức tin cậy hoặc tác động đang bị khẳng định quá bằng chứng; chỉ hạ về mức có căn cứ, nêu phép thử còn thiếu thay vì tự chọn severity tùy ý.
