---
description: "Xác nhận DOM XSS bằng Chromium không giao diện: chèn payload có dấu riêng vào tham số và URL fragment, phân biệt phản chiếu với mã thực sự chạy. Cú pháp: /domxss \"<url>\" [--params q,name] [--shot out.png]."
---

# /domxss

Một scanner có thể thấy payload được đưa lại vào HTML nhưng chưa biết nó có chạy hay không. CSP, cơ chế escape của framework hoặc đường dữ liệu không tới sink đều có thể ngăn thực thi. Lệnh này dùng Chromium thật ở chế độ không giao diện, đưa dấu riêng vào từng tham số và fragment rồi quan sát việc thực thi trong trình duyệt.

## Cách dùng

```
/domxss "https://app.target.com/search?q=test"
/domxss "https://app.target.com/#name=x&redirect=y" --params name,redirect
/domxss "https://app.target.com/?q=1" --shot shots/domxss.png --json
```

Gọi trực tiếp:

```bash
poirot/tools/dom_xss_harness.py "https://app.target.com/search?q=test"
```

## Phụ thuộc cần có

Playwright đã được đăng ký trong `poirot/tools/external_arsenal.sh`. Cài thư viện và Chromium theo ví dụ nguồn:

```bash
pip install playwright && playwright install chromium
```

Nếu chưa cài, lệnh in gợi ý rồi thoát; phần còn lại của toolkit vẫn dùng được.

## Hiểu kết luận

| Nhãn | Điều đã quan sát |
|---|---|
| `[CONFIRMED]` | Dấu riêng đã thực thi trong trình duyệt: qua alert/prompt/confirm, hook `window.__cbbx` hoặc console. |
| `[POSSIBLE]` | Dấu xuất hiện trong DOM nhưng chưa thực thi, có thể do CSP/escape hoặc khác biệt ngữ cảnh. Cần xem thủ công. |

Công cụ kiểm tra tham số `?query` và khóa trong `#fragment`; bổ sung tên bằng `--params`. Fragment không được gửi lên server nên scanner chỉ nhìn HTTP phía server dễ bỏ sót đường này.

## Dùng trong quy trình

DOM XSS và các luồng client như postMessage/prototype pollution cần môi trường DOM để kiểm chứng. Lệnh này cung cấp nền chạy trình duyệt; không đồng nghĩa mọi nhóm client đã có probe chuyên biệt. Nhãn CONFIRMED chứng minh thực thi ở phép thử đó; vẫn dùng `/validate` để kiểm tra scope, tài khoản bị ảnh hưởng và tác động. `--shot` lưu ảnh phục vụ báo cáo.

Chuỗi sử dụng: `/recon` → tìm JS/tham số → `/domxss "<url>" --params <candidates>` → xác minh → `/report`. Có thể ghép `/sast` để tìm sink trong mã, rồi dùng `/domxss` chứng minh đường đó thật sự chạy.
