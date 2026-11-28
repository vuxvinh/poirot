---
description: "Đối chiếu tài nguyên với phạm vi chương trình trước khi kiểm thử/báo cáo: danh sách cho phép, loại trừ, quyền sở hữu và đường dẫn. Cú pháp: /scope <asset>."
---

# /scope

Kiểm tra **được phép thử gì** trước request đầu tiên. Domain thuộc thương hiệu, tìm thấy qua recon hoặc nằm dưới wildcard không tự bảo đảm mọi tính năng/dịch vụ bên thứ ba trên đó được phép kiểm thử.

Nguồn đưa ví dụ City of Vienna loại `/advuew/*`: dù domain nằm trong chương trình, đường bị loại vẫn không thuộc scope. Chính sách phải đọc từ chương trình cụ thể tại lúc thực hiện.

## Cách dùng

```
/scope api.target.com
/scope https://target.com/api/v2/users
/scope target-staging.company.com
/scope *.company.com
```

## Kiểm tra cục bộ bằng quy tắc

```bash
python3 poirot/tools/scope_checker.py https://api.target.com/v2/users \
  --domain target.com \
  --domain '*.target.com' \
  --exclude-domain staging.target.com
```

Lọc danh sách URL tìm được:

```bash
python3 poirot/tools/scope_checker.py \
  --domain target.com \
  --domain '*.target.com' \
  --exclude-domain staging.target.com \
  --input-file recon/target.com/urls/all.txt \
  --output recon/target.com/urls/in_scope.txt
```

## Quy trình đối chiếu

1. **Đọc cả hai danh sách:** ví dụ *.target.com/target.com/api.target.com/mobile app được cho phép, nhưng staging, /help/* hoặc partners do bên thứ ba quản lý có thể bị loại rõ.
2. **Xác định ai vận hành tài nguyên:** đối chiếu WHOIS/DNS/CNAME và thông tin chương trình. WHOIS có thể bị ẩn hoặc chỉ thể hiện registrar/cloud, không phải chứng cứ duy nhất.

```bash
# Tra thông tin WHOIS.
whois api.target.com | grep -iE "registrant|admin|tech|org"

# DNS: có phải CNAME tới nhà cung cấp khác không?
dig +short api.target.com CNAME
# CNAME tới salesforce.com, zendesk.com,... cần kiểm quyền sở hữu/phạm vi; không tự coi tài nguyên bên thứ ba được phép.

# Đối chiếu xem có phải dịch vụ bên thứ ba đã biết không:
# Ví dụ các dịch vụ intercom.io, freshdesk.com, zendesk.com, hubspot.com.
```

3. **Hiểu wildcard:** `*.target.com` nhận subdomain theo quy tắc chương trình, không mặc nhiên gồm apex `target.com`; mục `target.com` chính xác không mặc nhiên gồm api.target.com. Tên nhiều tầng như a.api.target.com cần đối chiếu cách chương trình định nghĩa wildcard, không chỉ bộ matcher cục bộ.
4. **Đọc loại trừ theo path/tính năng:** /terms, /privacy, /help/*, /admin/*, /api/v1/* hoặc upload có thể bị loại. Không suy mọi chương trình đều loại các đường này; chỉ áp mục chính sách nói rõ.
5. **Xem dev/staging/qa/test:** xác nhận chúng có được cấp phép bởi mục cụ thể hoặc wildcard cùng ngoại lệ không. Không mặc nhiên đưa vào hoặc loại ra chỉ từ tên host.

## Ba kết luận

**IN SCOPE:** nêu quy tắc cho phép, tài nguyên/đơn vị vận hành đã đối chiếu và không có ngoại lệ áp dụng.

**OUT OF SCOPE:** trích vị trí chính sách loại domain/path/tính năng, rồi chuyển sang mục tiêu khác được phép.

**UNCLEAR:** ví dụ subdomain CNAME tới Zendesk; cần làm rõ phạm vi dịch vụ bên thứ ba. Nếu quyền kiểm thử chưa rõ, không dùng wildcard làm lý do bỏ qua điều này.

## Safe harbor

Đọc điều khoản bảo vệ người nghiên cứu khi làm đúng chính sách, thường mô tả việc không theo đuổi pháp lý với kiểm thử được ủy quyền. Nếu không có điều khoản rõ, cần bám chặt phạm vi và điều kiện cấp phép được ghi; tên “bug bounty” không thay cho nội dung ủy quyền.
