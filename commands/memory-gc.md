---
description: "Xem dung lượng và luân chuyển audit.jsonl, patterns.jsonl, journal.jsonl trong hunt-memory. Giới hạn kích thước mỗi tệp và số bản lưu cũ."
---

# /memory-gc

Quản lý dung lượng các tệp bộ nhớ chỉ ghi thêm: xem báo cáo, tách tệp vượt ngưỡng sang bản cũ hoặc xóa các bản backup. **Rotate** là luân chuyển: tệp hiện tại trở thành .1, các bản cũ tăng số, bản quá giới hạn bị bỏ.

## Vì sao cần

`audit.jsonl` ghi từng request có thể đạt trên 100 MB sau nhiều tháng; `patterns.jsonl` và `journal.jsonl` cũng tăng qua từng phiên. Lệnh cho thấy dung lượng trước khi chọn thao tác dọn.

## Cách dùng

```
/memory-gc                       # Chỉ báo cáo tình trạng.
/memory-gc --rotate              # Luân chuyển file vượt 10 MB, là trần mặc định.
/memory-gc --rotate --max-mb 5   # Đặt trần riêng.
/memory-gc --purge-backups       # Xóa các backup .1/.2/.3.
/memory-gc --dir <path>          # Xem thư mục hunt-memory khác mặc định.
```

## Hành vi

1. Duyệt đệ quy thư mục hunt-memory và tìm ba tên tệp trên ở mọi độ sâu.
2. In kích thước tệp hiện tại, tổng gồm backup, số backup và trạng thái.
3. `--rotate` đổi tên tệp quá ngưỡng thành `<file>.1`, đẩy bản trước lên tới `<file>.{keep}`, bỏ bản cũ nhất.
4. `--purge-backups` xóa các bản .1/.2/.3 và giữ tệp đang dùng. Đây là thao tác xóa backup, khác với chỉ xem báo cáo.

## Cách gọi bên dưới

Agent gọi từ gốc repo theo cách nguồn ghi:

```bash
python -m tools.memory_gc [args]
```

Đường module phụ thuộc bố trí/cài đặt phiên bản đang dùng; đối chiếu vị trí `poirot/tools/memory_gc.py` khi cần gọi thủ công.

## Mặc định và tự động hóa

Ngưỡng 10 MB/tệp; giữ 3 backup, .1 mới nhất và .3 cũ nhất; áp dụng `hunt-memory/` cùng thư mục con của target.

Nguồn mô tả tự rotate ở lúc ghi trong `AuditLog.log()`/`PatternDB.save()` nếu lần append tiếp làm vượt ngưỡng, và hook Stop ở `.claude/settings.json` gọi `python3 -m tools.memory_gc --rotate` khi phiên kết thúc. Vì vậy lệnh slash chủ yếu tiện để xem dung lượng không đối số hoặc tự dọn backup khi cần. Các hook/module cần đối chiếu đúng cấu hình cài đặt của bạn.
