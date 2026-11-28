---
description: "Quét tập trung template nuclei về CVE trên host/tệp mục tiêu hoặc thư mục recon, có thể lọc theo năm. Nếu có log4j-scan thì chạy thêm cho hệ Java cũ. Cú pháp: /scan-cves <host-or-file> [--year 2024] hoặc /scan-cves --recon <recon-dir>."
---

# /scan-cves

Chạy nuclei với nhóm template `cve/` và tùy chọn log4j-scan. Đây là lượt kiểm tra lỗi đã công bố trên một tập mục tiêu cụ thể.

## Cách dùng

```
/scan-cves https://target.com
/scan-cves --recon recon/target.com
/scan-cves --year 2024 recon/target.com/live/urls.txt
```

## Vì sao có lệnh riêng

`/recon` đã có bước nuclei rộng hơn. Lệnh này tập trung vào CVE mức high/critical để giảm thời gian, kiểm tra lại một vài URL hoặc đối chiếu hệ thống cũ như Log4j mà không chạy lại cả pipeline. Nguồn mô tả có thể giảm thời gian rất mạnh; mức thực tế phụ thuộc số template/mục tiêu.

Đặt `NUCLEI_NO_UPDATE=1` để bỏ cập nhật template mỗi lần khi cần lặp nhanh trên bộ template đã chọn.

## Kết quả

Trong `findings/cve/<timestamp>/`:

- `nuclei_cve.jsonl`: mỗi dòng một kết quả với template ID, host, severity.
- `log4j.txt`: kết quả log4j-scan nếu công cụ đã cài.

## Khi có cảnh báo

1. Đối chiếu phiên bản và response thật; template hoặc banner chưa đủ chứng minh lỗi.
2. Kiểm tra scope, bảng thưởng và known issue. CVE đã công bố/đang vá có thể được chương trình loại rõ khỏi phạm vi nhận báo cáo.
3. Chọn PoC ít tác động, đủ chứng minh hành vi bị ảnh hưởng. Không cần chạy một chuỗi khai thác sâu nếu một request đối chứng đã xác nhận đúng vấn đề.
