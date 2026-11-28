# Các quy tắc khi săn lỗi và viết báo cáo

Các quy tắc trong thư mục này được áp dụng trong mọi phiên làm việc.

## Các tệp

| Tệp | Nội dung |
|:---|:---|
| `hunting.md` | 17 quy tắc săn lỗi cốt lõi: phạm vi được phép, an toàn, quy tắc 5 phút và giới hạn kiểm tra chuyên sâu. |
| `reporting.md` | Cách viết báo cáo có chất lượng: nêu tác động rõ ràng, chấm CVSS và loại bỏ những phát hiện chưa đủ điều kiện gửi. |

## Bảy nguyên tắc cần nhớ

1. **Đọc đầy đủ phạm vi trước:** chỉ kiểm thử những gì chương trình cho phép.
2. **Chứng minh lỗi có thật:** kẻ tấn công có thực hiện được việc đó ngay lúc này không?
3. **Loại bỏ sớm phát hiện thiếu cơ sở:** báo cáo bị đánh giá N/A làm giảm tỷ lệ báo cáo hợp lệ.
4. **Không vượt phạm vi:** một yêu cầu gửi sai mục tiêu cũng có thể khiến bạn bị cấm tham gia.
5. **Áp dụng quy tắc 5 phút:** nếu không có tiến triển sau 5 phút, chuyển sang hướng kiểm tra khác.
6. **Xác minh trước khi viết báo cáo:** chạy `/validate` trước.
7. **Ưu tiên tác động:** kiểm tra những lỗi có hậu quả nghiêm trọng nhất trước.
