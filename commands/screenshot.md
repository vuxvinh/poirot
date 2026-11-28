---
description: "Chụp các host đang hoạt động để sàng lọc bằng hình ảnh và lưu bằng chứng. Tạo gallery HTML xem được cục bộ. Cú pháp: /screenshot -l urls.txt -o shots/ hoặc /screenshot -u https://admin.target.com -o shots/."
---

# /screenshot

Một lưới ảnh giúp nhận ra trang đăng nhập quản trị, cài đặt mặc định, trang lỗi chi tiết hoặc dev/staging nhanh hơn đọc hàng trăm URL. Ảnh cũng có thể dùng lại trong báo cáo nếu thể hiện đúng trạng thái cần chứng minh.

## Cách dùng

```
/screenshot -l recon/target.com/live/urls.txt -o shots/
/screenshot -u https://admin.target.com -o shots/
/screenshot -l urls.txt -o shots/ --tool aquatone --json
```

Gọi trực tiếp:

```bash
poirot/tools/visual_triage.py -l recon/target.com/live/urls.txt -o shots/
```

## Công cụ được ưu tiên

1. **eyewitness:** báo cáo chi tiết theo host.
2. **aquatone:** chụp nhanh, gom trang tương tự.
3. **httpx -screenshot:** phương án khi dùng httpx có hỗ trợ và môi trường trình duyệt phù hợp.

Cả ba có trong `poirot/tools/external_arsenal.sh`. Kết quả gồm `gallery.html` tự chứa tài nguyên, có thể mở cục bộ hoặc đính kèm báo cáo. Việc có httpx chưa tự bảo đảm mọi phụ thuộc chụp trình duyệt đã sẵn sàng.

## Cấu trúc kết quả mẫu

```
shots/
├── gallery.html          # Mở gallery: lưới ảnh thu nhỏ có nhãn URL.
└── <tool output>         # Ảnh PNG đầy đủ riêng lẻ.
```

## Ghép với quy trình săn lỗi

`/recon` → danh sách URL sống → `/screenshot` → xem lưới ảnh → đưa điểm bất thường sang `/hunt`. Dùng PNG trong `/report` cùng request/response và giải thích tác động; một ảnh trang quản trị hiện ra chưa tự chứng minh đã có quyền quản trị.
