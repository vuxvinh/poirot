"""Bộ chạy benchmark cho thư viện xác minh bằng bằng chứng có thể kiểm tra theo quy tắc.

Đo precision (tỷ lệ kết luận đúng trong các kết luận xác nhận), recall (tỷ lệ lỗi thật được tìm ra) và tỷ lệ báo nhầm trên hai mục tiêu có đáp án đã biết:

* tests/benchmark/vuln_target.py: ứng dụng cố ý có lỗi, mỗi lần chạy tạo FLAG{random} riêng làm canary — chuỗi đánh dấu để đối chiếu. Với ca kiểm tra bí mật, chỉ tính thành công khi lấy được đúng flag đã cài; một dòng tự nhận đã khai thác được không đủ làm bằng chứng.
* demo/app.py đã gia cố: mục tiêu kiểm tra kết quả âm đúng. Các lỗi mẫu đã sửa, nên xác nhận lỗi ở đây được tính là báo nhầm.
"""
