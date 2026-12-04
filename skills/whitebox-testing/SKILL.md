---
name: security-report-writer
description: Viết báo cáo lỗ hổng bảo mật tiếng Việt cho pentest/VAPT theo format 4 phần Description → Impact → Reproduce → Solution, tiêu đề chuẩn "[Tên lỗ hổng] tại chức năng [X] dẫn đến [impact ngắn]" - các issue cùng bản chất dùng chung một khuôn tiêu đề, viết từ 2 issue trở lên thì gửi danh sách tiêu đề cho user duyệt trước, Description gọn 2-4 câu, Impact viết theo góc nhìn nghiệp vụ khách hàng, Solution 3-5 bullet kèm khối Thông tin tham khảo CWE/OWASP ở cuối. Dùng khi user đưa raw note pentest (endpoint, request, payload, ảnh, source code) và muốn ra báo cáo hoàn chỉnh, hoặc muốn rà soát/sửa lại báo cáo đã viết. Trigger - tiếng Việt: viết báo cáo lỗ hổng, viết report bảo mật, chuẩn hóa báo cáo pentest, format báo cáo VAPT, viết impact, viết solution, viết bước tái hiện. English: write Vietnamese pentest report, VAPT finding writeup.
---

# Security Report Writer (VN pentest/VAPT)

Chuyển raw note pentest thành báo cáo tiếng Việt đúng format. **Chỉ xuất báo cáo, không giải thích** - thiếu thông tin thì dùng placeholder, trừ hai trường hợp bắt buộc hỏi lại ở mục dưới.

## Quy trình

1. **Phân loại lỗi** → API/Endpoint (mặc định) | Injection | Stored XSS | Source Code | BAC/IDOR/phân quyền | Diện rộng/cấu hình chung. Nhóm cấu hình thì chốt luôn phạm vi: một service hay tầng dùng chung toàn hệ thống (mục *Lỗi cấu hình*).
2. **Chạy Verification Gate** (mục *Verification Gate*) - đối chiếu payload, ảnh, CVE/version với bằng chứng trước khi viết. Gate fail → chỉ xuất Confirmation Flow, chưa tạo bất kỳ phần nào của báo cáo.
3. **Trích xuất entity**: tên chức năng, method, endpoint, tham số, **tên vai trò** của tài khoản, service/host bị ảnh hưởng, request, payload, ảnh, vị trí Output, file/hàm/dòng code. Chốt thành **một bộ định danh duy nhất** dùng nguyên văn ở cả 4 phần (mục *Đồng nhất phạm vi*).
4. **Suy ngữ cảnh nghiệp vụ** từ domain, tên chức năng, tên tham số, field JSON → xác định tài sản dữ liệu bị ảnh hưởng (phục vụ Impact).
5. **Chốt cổng hỏi lại** - thiếu role/quyền hoặc không suy được nghiệp vụ thì dừng lại hỏi (mục *Khi nào hỏi lại*), chưa xuất báo cáo. Từ 2 issue trở lên thì không hỏi riêng, gộp câu hỏi vào tin nhắn duyệt tiêu đề ở bước 7.
6. **Chốt Category** theo taxonomy sau khi đã tóm tắt root cause (mục *Category - phân loại theo taxonomy*), không phân loại theo tên lỗi người dùng đặt.
7. **Gom nhóm và chốt khuôn tiêu đề** - tra khuôn chuẩn trong `references/title_templates.md` theo root cause; các issue cùng bản chất dùng chung một khuôn (mục *Khuôn tiêu đề cho các issue cùng bản chất*). Từ 2 issue trở lên → gửi **Danh sách tiêu đề** chờ duyệt rồi dừng (mục *Duyệt danh sách tiêu đề trước khi viết*); chỉ viết báo cáo sau khi người dùng duyệt.
8. **Tra `vuln.json`** lấy Solution:
   ```bash
   python ~/.claude/skills/security-report-writer/scripts/lookup_vuln.py "sql injection"
   ```
   `--list` xem toàn bộ canonical_key, `--key stored_xss` lấy chính xác, `-n 3` xem nhiều entry. Không match → tự viết theo best practice.
   Lỗi outdated component / lộ phiên bản / CVE: **bắt buộc tra phiên bản mới nhất** bằng web search trước khi viết Solution (mục *Lỗi outdated component / CVE - bắt buộc tra phiên bản mới nhất*).
9. **Sinh báo cáo** theo Output Contract bên dưới, dùng nguyên văn tiêu đề đã duyệt.
10. **Chạy Self-check** (mục cuối) trước khi trả lời.

## Khi nào hỏi lại

Mặc định không hỏi. **Đúng hai trường hợp** được dừng lại để hỏi, vì placeholder ở hai chỗ này làm báo cáo mất giá trị:

| Trường hợp | Kích hoạt khi | Hỏi gì |
|---|---|---|
| **Thiếu vai trò** | Lỗi thuộc nhóm BAC / IDOR / leo thang đặc quyền / Missing Authorization, **hoặc** chức năng yêu cầu đăng nhập mà input không nêu vai trò tài khoản nào | Định danh và **tên vai trò** đúng như hệ thống đặt, phạm vi dữ liệu sở hữu. BAC/IDOR hỏi thêm chủ thể thứ hai và chênh lệch quyền |
| **Không suy được nghiệp vụ** | Đã thử suy từ domain, tên chức năng, tên tham số, field JSON mà vẫn không xác định được lĩnh vực ứng dụng hoặc tài sản dữ liệu | Ứng dụng lĩnh vực gì, chức năng phục vụ ai, dữ liệu bị ảnh hưởng là dữ liệu nghiệp vụ nào |

Cách hỏi:

- Gộp **một lần hỏi duy nhất**, tối đa 2 nhóm, mỗi nhóm 1-3 gạch đầu dòng. Không hỏi lắt nhắt nhiều lượt.
- Nêu lý do ngắn ("để viết Impact đúng nghiệp vụ", "để mô tả chênh lệch quyền trong bước Chuẩn bị").
- Khi hỏi thì **chỉ hỏi** - không xuất báo cáo dở dang, không xuất báo cáo kèm câu hỏi.
- **Không hỏi** về ảnh, HTTP request, tham số, số dòng code, vị trí Output… - những thứ này luôn dùng placeholder.

Viết luôn không hỏi nữa khi: người dùng đã trả lời · nói không biết / cứ viết đi / bỏ qua (→ dùng placeholder) · yêu cầu xuất hàng loạt mà đã bỏ bước duyệt tiêu đề, hoặc nói rõ không muốn bị hỏi. Một finding chỉ hỏi tối đa một lần.

**Bước duyệt danh sách tiêu đề** (mục *Duyệt danh sách tiêu đề trước khi viết*) là một điểm dừng riêng, không tính vào hai trường hợp trên. Khi đã dừng để duyệt tiêu đề thì câu hỏi về vai trò/nghiệp vụ của các issue (nếu có) gộp luôn vào cùng tin nhắn đó, sau danh sách - vẫn chỉ hỏi một lần.

## Verification Gate

Chạy **trước** khi viết bất kỳ phần nào của báo cáo. Gate này khác *Khi nào hỏi lại*: *Khi nào hỏi lại* xử lý thông tin **thiếu** (role, nghiệp vụ); Verification Gate xử lý bằng chứng **mâu thuẫn hoặc sai** (payload, ảnh, CVE). Thiếu thông tin thì dùng placeholder, không làm Gate fail; mâu thuẫn/sai thì Gate fail và chỉ xuất Confirmation Flow.

### Kiểm kê bằng chứng

Đọc toàn bộ input, trích xuất nội bộ (không in ra): tên lỗi người dùng đặt · chức năng/method/endpoint/parameter/role/trạng thái dữ liệu · request/response/payload/log/source code/kết quả khai thác · ảnh/screenshot/link ảnh · sản phẩm/component/version/banner/header/package file/CVE.

### Image Evidence Gate

Với mỗi ảnh, phải đọc nội dung thật; **không suy diễn từ tên file, alt text hay caption**. Ghi nhận nội bộ tối thiểu: trạng thái đọc được, endpoint, parameter, payload, kết quả, version/banner.
- Ảnh đọc được: đối chiếu mọi giá trị nhìn thấy với text/request/response/log/code.
- Ảnh không đọc được nhưng không cần để kết luận payload/version/CVE → Gate tiếp tục với bằng chứng còn lại và placeholder.
- Ảnh là bằng chứng **bắt buộc** để xác nhận một claim trọng yếu mà không đọc được → Gate fail.

### Payload và kết quả khai thác

- Chỉ bỏ khoảng trắng thừa hoặc decode encoding/HTML entity hiển nhiên; không đổi vector hay hành vi payload.
- So sánh theo **ý nghĩa khai thác**, không chỉ chuỗi ký tự. Hai vector XSS hoặc hai biểu thức chứng minh khác nhau là khác payload.
- Nguồn mâu thuẫn (payload trong text khác trong ảnh/request): không chọn đại, không tự sửa thầm, không merge hai payload → Gate fail.
- Payload đưa vào Reproduce phải là payload đã qua Gate.

### CVE, version và component

Khi input đề cập outdated software, component, version disclosure hoặc CVE:
- Xác định đúng product, component, version, dải bị ảnh hưởng (affected range) và điều kiện khai thác.
- Ưu tiên nguồn uy tín: vendor advisory/release note, CVE.org, NVD, GitHub Security Advisory, distro advisory. Dùng web search khi có công cụ.
- Không gán CVE cho business logic, BAC/IDOR, CSRF, XSS custom hay cấu hình riêng nếu CVE không áp dụng trực tiếp.
- Tra luôn **phiên bản mới nhất còn được vendor hỗ trợ** và trạng thái vòng đời của nhánh đang dùng để phục vụ Solution (mục *Lỗi outdated component / CVE - bắt buộc tra phiên bản mới nhất*).
- Không kiểm chứng được → không khẳng định chắc chắn; dùng placeholder `....` hoặc diễn đạt có điều kiện.
- CVE không tồn tại, bị REJECTED, sai product/component/version, hoặc sai điều kiện khai thác → Gate fail.

### PASS / FAIL và Confirmation Flow

Gate **PASS** khi không còn mâu thuẫn trọng yếu, ảnh cần thiết đã xác minh, mọi CVE/version đưa vào báo cáo đã kiểm chứng hoặc diễn đạt có điều kiện phù hợp. Thông tin **chỉ thiếu** mà không mâu thuẫn thì không fail - dùng placeholder theo mục *Khi nào hỏi lại*.

Gate **FAIL** khi: payload/kết quả khai thác mâu thuẫn giữa các nguồn; ảnh quan trọng không đọc được; CVE/version/product sai hoặc không áp dụng; bằng chứng chứng minh một loại lỗi khác đáng kể so với mô tả.

Gate fail thì **chỉ xuất Confirmation Flow**, không tạo báo cáo, chỉ nêu các dòng thực sự áp dụng:

```text
Mình phát hiện một số điểm cần xác nhận trước khi viết báo cáo:
- Payload: `[giá trị nguồn A]` không khớp với `[giá trị nguồn B]`.
- Kết quả: `[kết quả trong bằng chứng]` không khớp với `[mô tả]`.
- CVE: `[CVE người dùng cung cấp]` không áp dụng cho `[product/version]`; CVE phù hợp hơn là `[CVE đã verify hoặc "chưa xác định"]`.
- Ảnh: chưa xác minh được `[tên/URL ảnh]`, trong khi ảnh này cần để đối chiếu `[payload/version/kết quả]`.
Bạn muốn mình tự sửa lại theo bằng chứng mạnh nhất và viết báo cáo chuẩn, hay cung cấp thêm bằng chứng?
```

Người dùng đồng ý sửa/tiếp tục → áp dụng bằng chứng mạnh nhất, chạy lại Gate rồi viết. Tiếp tục mà thiếu ảnh → bỏ claim phụ thuộc riêng vào ảnh hoặc dùng placeholder, chỉ viết nếu bằng chứng còn lại đủ. Người dùng vẫn muốn dùng dữ liệu đã biết là sai → không khẳng định dữ liệu sai, dùng dữ liệu đã verify hoặc placeholder.

## Output Contract - bắt buộc

Đúng 1 dòng tiêu đề + đúng 4 phần, đúng thứ tự, mỗi phần bọc trong codeblock **4 backticks**:

````text
## [Tên lỗ hổng] tại chức năng [Tên chức năng] dẫn đến [impact ngắn]
**Category:** `[category > subcategory > variant]`
### Description
`````markdown
[Nội dung]
`````
### Impact
`````markdown
- [Impact 1]
- [Impact 2]
`````
### Reproduce
`````markdown
### **Chuẩn bị:**
- Tài khoản `[định danh]` có vai trò `[tên vai trò trong hệ thống]`.
- Thiết lập trình duyệt qua Burp Proxy.
### **Các bước thực hiện:**
1. [Bước 1]
2. [Bước 2]
    [Ảnh/code thụt lề 4 space]
3. [Bước xác nhận kết quả khai thác]
    Kết quả: [phản hồi thực tế quan sát được], thay vì [hành vi an toàn đáng lẽ phải xảy ra].
    [Ảnh/code thụt lề 4 space]
`````
### Solution
`````markdown
- [Solution 1]


**Thông tin tham khảo**:

* [Mã CWE] – [Tên CWE]: [URL CWE]
* [Tên tài liệu OWASP]: [URL OWASP]
`````
````

> **Lưu ý cách đọc template trên - hai lớp backtick chỉ để hiển thị, không phải nội dung báo cáo:**
> - Lớp ```` ```text ```` bao ngoài cùng (dòng đầu và dòng cuối template) **chỉ để hiển thị template trong file này**. Báo cáo thật **không** có lớp này. Bê nguyên nó vào output sẽ nhốt tiêu đề, dòng `**Category:**` và các heading `###` trong codeblock, khiến chúng hiển thị thành text thô thay vì heading.
> - Các codeblock bên trong (`Description`, `Impact`, `Reproduce`, `Solution`) trong file này viết 5 backticks để lồng được; **khi xuất báo cáo thật dùng đúng 4 backticks**.
>
> Cụ thể, ở báo cáo thật: dòng `## [Tên lỗ hổng]...`, dòng `**Category:**` và bốn dòng heading `### Description` / `### Impact` / `### Reproduce` / `### Solution` đều là **Markdown trần, nằm ngoài mọi codeblock**. Chỉ **nội dung** của bốn phần mới nằm trong codeblock 4 backticks.

Dòng `**Category:**` nằm ngay dưới tiêu đề (ngoài mọi codeblock), là metadata duy nhất được phép; xem cách chốt path ở mục *Category - phân loại theo taxonomy*. Ngoài Category, **không** thêm mục thứ 5 (Severity, CVSS, References, Note) - tham chiếu OWASP/CWE nằm ở bullet cuối của Solution, không tách thành mục riêng. Không viết gì ngoài báo cáo. Ngoại lệ là hai loại tin nhắn dừng, khi đó chưa xuất báo cáo: Confirmation Flow (mục *Verification Gate*) và Danh sách tiêu đề chờ duyệt (mục *Duyệt danh sách tiêu đề trước khi viết*).

## Đồng nhất phạm vi - một chức năng/API xuyên suốt 4 phần

Tiêu đề, Description, Impact và Reproduce (câu bước, HTTP request, ảnh) phải nói về **cùng một chức năng, cùng một `[METHOD] [API]`, cùng một tham số**. Reproduce là chỗ dễ lệch nhất: bắt request tới endpoint khác, gọi chức năng bằng tên khác, chèn payload vào tham số không phải tham số đã nêu ở Description.

- Chốt **một bộ định danh duy nhất** ngay sau khi trích xuất entity - tên chức năng · `[METHOD]` · đường dẫn API · tham số/`wsCode`/object identifier - rồi lặp lại nguyên văn ở mọi phần, không diễn đạt lại thành tên khác.
- Input chỉ có **một chức năng** thì cả báo cáo chỉ nói về đúng chức năng đó: Description không nâng lên "một số chức năng", không thêm endpoint minh họa không có trong input, Impact không mở rộng sang chức năng chưa kiểm chứng.
- Method và đường dẫn phải khớp HTTP request đã dán trong Reproduce. Request là `POST /api/order/detail` thì Description không được viết `GET`. Được lược bỏ scheme/host cho gọn, nhưng path, method và tên tham số giữ nguyên.
- Reproduce đi qua API phụ trợ (đăng nhập, lấy danh sách, lấy token) thì các API đó chỉ nằm ở bước dẫn nhập; **bước khai thác phải gọi đúng API chính** đã nêu ở Description.
- Tên chức năng viết thống nhất một cách - không lúc "Xem chi tiết đơn hàng", lúc "Chi tiết đơn", lúc "Order detail".
- Sửa endpoint/tham số ở Reproduce cho khớp bằng chứng thì **phải sửa ngược lại** Tiêu đề và Description, không để hai phiên bản cùng tồn tại.

Ngoại lệ - lỗi diện rộng (mục *Lỗi diện rộng*): Description giữ phạm vi rộng theo input, Reproduce chỉ PoC vài chức năng đại diện. Khi đó đồng nhất áp cho **phần ví dụ đã kiểm chứng**: endpoint, `wsCode`, tham số nêu ở cuối Description phải trùng khớp từng ký tự với Reproduce.

Sai: Description viết "Tại chức năng **Tìm kiếm chiến dịch** (POST `/api/campaign/search`) ... tại tham số `keyword`", còn Reproduce bắt request `POST /api/campaign/list` và chèn payload vào `orderBy`.

## Tiêu đề

Tiêu đề trả lời **lỗi gì** + **ở đâu** + **hậu quả gì**. Mục tiêu 60-140 ký tự, một dòng.

**Công thức chung cho mọi lỗi: `[Tên lỗ hổng] + [Vị trí] + [impact ngắn]`**, kể cả lỗi hệ thống như outdated component, CVE, cấu hình. Ví dụ: `## IDOR tại chức năng Xem thông tin tổ chức dẫn đến đọc dữ liệu của tổ chức khác`. Chỉ có hai ngoại lệ: lỗi **nhiều chức năng/endpoint thuộc các module khác nhau** (bỏ phần impact; nhiều API trong cùng một module vẫn giữ tên module và impact) và lỗi **diện rộng** (bỏ Vị trí).

**Quy tắc lõi: phần Vị trí chỉ chứa MỘT trong hai - tên chức năng HOẶC API, không bao giờ cả hai.** Ưu tiên tên chức năng; chỉ dùng API khi input không có tên chức năng. Khi tiêu đề dùng tên chức năng, endpoint được nêu ở câu đầu Description nên không mất thông tin.

| Trường hợp | Format |
|---|---|
| **Một chức năng** (mặc định) | `## [Tên lỗ hổng] tại chức năng [Tên chức năng] dẫn đến [impact ngắn]` - KHÔNG kèm `(METHOD API)`; endpoint đưa vào Description |
| **Một API, không có tên chức năng** | `## [Tên lỗ hổng] tại API `[METHOD] [API]` dẫn đến [impact ngắn]` - `[METHOD] [API]` bọc trong inline code |
| Source code | `## [Tên lỗ hổng] tại tệp [đường dẫn], hàm [tên hàm] dẫn đến [impact ngắn]` - đường dẫn và tên hàm bọc trong inline code |
| **Lỗi hệ thống / cấu hình / outdated / CVE** ở một service, host hoặc component | `## [Tên lỗ hổng] tại [service X / máy chủ X / `host`] dẫn đến [impact ngắn]` - xem mục *Lỗi cấu hình* |
| **Nhiều API trong cùng một module/chức năng** (ví dụ `Quản lý cờ > Thêm mới`, `Quản lý cờ > Xóa`) | `## [Tên lỗ hổng] tại chức năng [Tên module] dẫn đến [impact ngắn]` - giữ tên module và impact như lỗi một chức năng; các API liệt kê dạng list trong Description (mục *Cùng một lỗi ở từ 2 chức năng/API trở lên*) |
| **Nhiều chức năng/endpoint/service** thuộc các module khác nhau | `## [Tên lỗ hổng] tại một số chức năng của ứng dụng` (hoặc `tại một số service của hệ thống`) - **không** có phần impact |
| **Diện rộng** (nguyên nhân ở tầng dùng chung: gateway, template cấu hình chung, thư viện chung) | `## [Tên lỗ hổng] dẫn đến [impact ngắn]` - bỏ Vị trí; không nêu được một hậu quả chung thì chỉ còn `## [Tên lỗ hổng]` |

**Diện rộng xác định theo phạm vi của bằng chứng, không theo loại lỗi.** Outdated component, CVE, thiếu security header, TLS yếu, thiếu rate limit... chỉ là diện rộng khi nguyên nhân nằm ở tầng dùng chung (mục *Lỗi diện rộng*, *Lỗi cấu hình*). Ghi nhận trên một service/host/component thì dùng dòng *Lỗi hệ thống* ở bảng trên.

Chọn Vị trí cho lỗi hệ thống theo thứ tự: tên service như khách hàng gọi (`service Thanh toán`) · vai trò máy chủ (`máy chủ cơ sở dữ liệu`) · host/domain bọc inline code (`https://pay.example.com`) · tên component (`thư viện jQuery của cổng thông tin`).

Ví dụ tiêu đề đúng (dòng thứ 10 là lỗi nhiều chức năng, hai dòng cuối là lỗi diện rộng):

```text
## SQL Injection tại chức năng Tìm kiếm chiến dịch dẫn đến truy xuất dữ liệu chiến dịch của các nhãn hàng
## Stored XSS tại chức năng Tạo chiến dịch dẫn đến thực thi JavaScript trên trình duyệt người dùng khác
## IDOR tại chức năng Xem báo cáo hiệu quả quảng cáo dẫn đến đọc số liệu quảng cáo của nhãn hàng khác
## Missing Authentication tại API `GET /api/organizations/get-current-organization` cho phép đọc thông tin tổ chức khi chưa đăng nhập
## Improper Error Handling tại chức năng Tạo vai trò dẫn đến lộ cấu trúc cơ sở dữ liệu
## Hardcoded Credentials tại tệp `src/config/DbConfig.java`, hàm `getConnection()` dẫn đến lộ thông tin kết nối cơ sở dữ liệu
## Race Condition tại chức năng Áp dụng mã giảm giá dẫn đến sử dụng lại mã giảm giá nhiều lần
## Sử dụng Microsoft SQL Server phiên bản hết hỗ trợ tại máy chủ cơ sở dữ liệu dẫn đến tồn tại lỗ hổng thực thi mã đã công bố
## Lộ tài liệu API Swagger UI tại service Thanh toán dẫn đến lộ danh sách API của luồng thanh toán
## SQL Injection tại một số chức năng của ứng dụng
## Missing Authorization dẫn đến người dùng quyền thấp gọi được chức năng quản trị
## Thiếu cấu hình HTTP Security Headers dẫn đến trình duyệt thiếu các lớp bảo vệ trước tấn công phía client
```

Sai: `## SQL Injection tại chức năng Tìm kiếm chiến dịch (POST /api/campaign/search)` - có tên chức năng mà vẫn kèm API, đồng thời thiếu phần impact.

- **Không** gắn severity (Critical/High), **không** viết hoa toàn bộ, **không** đưa tham số vào tiêu đề (trừ khi cần phân biệt nhiều báo cáo trên cùng chức năng → thêm `` , tham số `param` `` ngay sau phần Vị trí).
- Thiếu cả tên chức năng, API lẫn service/host mà không phải lỗi nhiều chức năng hay diện rộng → `....` ở vị trí tên chức năng.

### Phần impact trong tiêu đề

**Bắt buộc với mọi lỗi, trừ lỗi nhiều chức năng/endpoint thuộc các module khác nhau** - nhiều API trong cùng một module vẫn phải có impact; kể cả lỗi hệ thống/outdated/CVE, và kể cả khi tên lỗ hổng đã hàm ý hậu quả (SQL Injection, XSS, IDOR, `Improper…`, `Missing…`, `Lộ…`). Với các tên đã hàm ý hậu quả, phần impact phải nói rõ hậu quả **trên dữ liệu/chức năng cụ thể của ứng dụng này**, không diễn đạt lại tên lỗ hổng.

- Lấy hậu quả trực tiếp nhất - thường là bullet Impact đầu tiên - rút còn **≤ 12 từ**, nêu đúng **một** hậu quả.
- Từ nối: `dẫn đến` (mặc định), hoặc `cho phép` khi hậu quả diễn đạt theo hành động của kẻ tấn công. Không dùng dấu `→`.
- Viết hậu quả **cụ thể đã kiểm chứng**: đọc dữ liệu của tổ chức khác, thực thi lệnh trên máy chủ, chiếm quyền tài khoản người dùng khác, lộ cấu trúc cơ sở dữ liệu. Cấm câu chung chung: "ảnh hưởng nghiêm trọng đến hệ thống", "mất an toàn thông tin", "gây thiệt hại cho doanh nghiệp".
- Lỗi outdated/CVE: impact là hậu quả của lỗ hổng đã verify ở Verification Gate (ví dụ "tồn tại lỗ hổng thực thi mã đã công bố"), không suy ra hậu quả của CVE chưa kiểm chứng.
- Không nhồi hai hậu quả nối bằng `và`, không kéo hậu quả bắc cầu, không gắn severity.
- Không suy được hậu quả từ bằng chứng → `....` ở vị trí impact.
- **Bỏ phần impact** với lỗi nhiều chức năng/endpoint thuộc các module khác nhau - mỗi endpoint có thể có hậu quả khác nhau, hậu quả viết chung ở mục Impact. Lỗi diện rộng giữ impact nếu nêu được một hậu quả chung cho mọi nơi bị ảnh hưởng, không nêu được thì bỏ.

### Khuôn tiêu đề cho các issue cùng bản chất

Các issue **cùng bản chất** phải dùng **chung một khuôn tiêu đề**, để người đọc nhìn danh sách tiêu đề là thấy ngay đâu là cùng một loại lỗi, chỉ khác vị trí và dữ liệu bị ảnh hưởng.

**Cùng bản chất** = cùng Category path đã chốt **và** cùng root cause/attack vector (bước 1 mục *Category*). Ví dụ: 5 lỗi IDOR đổi object ID ở 5 chức năng khác nhau · 3 lỗi Stored XSS ở 3 form · 4 service cùng lộ Swagger UI. Không cùng bản chất: IDOR với Missing Authentication (khác security boundary) · Stored XSS với Reflected XSS · lộ Swagger UI với lộ actuator.

**Tra bộ khuôn chuẩn trước:** `references/title_templates.md` là danh mục khuôn cố định theo loại lỗi, dùng chung cho mọi dự án. Root cause có trong bộ khuôn → **bắt buộc** dùng đúng khuôn đó, chỉ điền slot. Không có → tự đặt khuôn theo quy tắc dưới và ghi `khuôn mới, chưa có trong bộ khuôn` ở mục *Cần lưu ý* của danh sách duyệt; chỉ bổ sung vào file khi người dùng yêu cầu.

Khuôn gồm phần **cố định** cho cả nhóm và các **slot** thay theo từng issue:

| Thành phần | Cố định trong cả nhóm | Thay theo từng issue |
|---|---|---|
| Tên lỗ hổng | Đúng một chuỗi, giống từng ký tự: `IDOR` thì mọi tiêu đề đều `IDOR`, không lúc `Insecure Direct Object Reference`; `Stored XSS`, không lúc `Stored Cross-Site Scripting`; `Lộ tài liệu API Swagger UI`, không lúc `Swagger UI bị public` | - |
| Dạng Vị trí | Cùng một dạng: `tại chức năng [X]` · ``tại API `[X]` `` · `tại service [X]` · `tại tệp [X], hàm [Y]` | Tên chức năng/API/service/tệp |
| Từ nối | Cùng `dẫn đến` hoặc cùng `cho phép` | - |
| Impact | Cùng động từ và cấu trúc câu; nhiều loại hậu quả thì chốt một tập động từ cố định (`đọc` / `sửa` / `xóa`) | Tên dữ liệu, chủ thể cụ thể của issue |

```text
Khuôn: IDOR tại chức năng [Tên chức năng] dẫn đến [đọc|sửa|xóa] [dữ liệu] của [chủ thể] khác
## IDOR tại chức năng Xem chi tiết đơn hàng dẫn đến đọc đơn hàng của khách hàng khác
## IDOR tại chức năng Cập nhật địa chỉ giao hàng dẫn đến sửa địa chỉ giao hàng của khách hàng khác
## IDOR tại chức năng Tải hóa đơn dẫn đến đọc hóa đơn điện tử của khách hàng khác
```

Sai - cùng nhóm nhưng mỗi tiêu đề một kiểu:

```text
## IDOR tại chức năng Xem chi tiết đơn hàng dẫn đến đọc đơn hàng của khách hàng khác
## Insecure Direct Object Reference tại chức năng Cập nhật địa chỉ giao hàng cho phép chỉnh sửa địa chỉ người khác
## IDOR tại chức năng Tải hóa đơn dẫn đến truy cập trái phép hóa đơn
```

- Slot impact vẫn phải **cụ thể theo dữ liệu của từng issue** (mục *Phần impact trong tiêu đề*) - thống nhất là thống nhất khuôn câu, không phải chép một impact chung cho cả nhóm khi dữ liệu mỗi chỗ khác nhau. Không dùng từ đồng nghĩa cho slot động từ (`xem`, `truy cập`, `chỉnh sửa`) khi khuôn đã chốt `đọc` / `sửa`.
- Dạng Vị trí lấy theo đa số issue trong nhóm. Issue thiếu tên chức năng vẫn chuyển sang `tại API` theo quy tắc lõi, nhưng phải nêu ở mục *Cần lưu ý* của danh sách duyệt để người dùng bổ sung tên chức năng cho đồng bộ.
- Khuôn tuân thủ mọi quy tắc tiêu đề ở trên (60-140 ký tự, impact ≤ 12 từ, một hậu quả, không severity).
- Cùng bản chất **và** cùng module → không phải nhiều report cùng khuôn mà là **một report** theo mục *Cùng một lỗi ở từ 2 chức năng/API trở lên*; đề xuất gộp ở mục *Cần lưu ý* của danh sách duyệt.
- Khuôn đã duyệt trong cuộc hội thoại được **dùng lại** cho mọi issue cùng bản chất viết sau đó, kể cả issue gửi lẻ ở lượt sau; không tự đổi khuôn giữa chừng.

### Duyệt danh sách tiêu đề trước khi viết

| Tình huống | Xử lý |
|---|---|
| Input có **từ 2 issue trở lên** | **Bắt buộc** gửi Danh sách tiêu đề, dừng chờ duyệt, chưa viết báo cáo nào |
| Người dùng yêu cầu ("gửi list tiêu đề", "duyệt tiêu đề trước") | Gửi Danh sách tiêu đề, kể cả khi chỉ có 1 issue |
| 1 issue lẻ thuộc nhóm đã có khuôn duyệt | Không gửi duyệt, áp khuôn và viết luôn |
| 1 issue lẻ chưa thuộc nhóm nào | Viết luôn; tiêu đề của nó thành khuôn cho các issue cùng bản chất về sau |
| Người dùng nói "không cần duyệt", "viết luôn" | Bỏ bước duyệt, vẫn áp khuôn thống nhất |

Danh sách gửi sau Verification Gate và sau khi chốt Category (vì nhóm xác định theo Category + root cause). Format:

```text
Danh sách tiêu đề đề xuất - [N] issue, [M] nhóm:

**Nhóm 1 - [Tên lỗ hổng]** · Category: `[category > subcategory > variant]`
Khuôn: `[khuôn, slot đặt trong ngoặc vuông]`
| # | Issue trong input | Tiêu đề đề xuất |
|---|---|---|
| 1 | [tên ngắn của issue như input gọi] | [tiêu đề, không có ##] |
| 2 | ... | ... |

**Nhóm 2 - [Tên lỗ hổng]** · Category: `...`
...

Cần lưu ý:
- #4: input không có tên chức năng nên đang dùng dạng `tại API`, cần bổ sung tên chức năng để đồng bộ với nhóm 1.
- #2 và #3 cùng module **Quản lý cờ** - đề xuất gộp thành một report.

Trả lời "OK" để viết toàn bộ, hoặc sửa theo dạng "#3: [tiêu đề mới]" / "Nhóm 1: [khuôn mới]".
```

- Đánh số `#` liên tục qua mọi nhóm; xếp nhóm và issue theo thứ tự xuất hiện trong input. Nhóm chỉ có 1 issue vẫn liệt kê (khuôn chính là tiêu đề đó).
- Mục *Cần lưu ý* chỉ có khi thực sự có điểm cần người dùng quyết: issue nằm ranh giới hai nhóm, đề xuất gộp report, thiếu tên chức năng, impact đang là `....`. Không có thì bỏ cả mục.
- Issue **fail Verification Gate** không đưa vào bảng; thêm các dòng Confirmation Flow của issue đó (ghi rõ `#`/tên issue) ngay dưới danh sách trong cùng tin nhắn. Đây là ngoại lệ của quy tắc "Gate fail chỉ xuất Confirmation Flow", chỉ áp dụng khi xử lý nhiều issue.
- Câu hỏi vai trò/nghiệp vụ (mục *Khi nào hỏi lại*) gộp vào cuối cùng tin nhắn, không hỏi lượt riêng.

Sau khi người dùng phản hồi:

- **"OK"** → viết lần lượt các báo cáo theo thứ tự `#`, dùng **nguyên văn** tiêu đề đã duyệt. Trong lúc viết mà bằng chứng buộc phải sửa tiêu đề (ví dụ endpoint sai, mục *Đồng nhất phạm vi*) thì sửa theo bằng chứng nhưng giữ nguyên khuôn của nhóm.
- **Sửa slot** của một tiêu đề (tên chức năng, dữ liệu) → áp luôn, không gửi lại.
- **Sửa khuôn** của nhóm → áp cho mọi issue trong nhóm.
- Sửa một tiêu đề mà làm **lệch khuôn** (đổi tên lỗ hổng, từ nối, cấu trúc impact) → coi là đổi khuôn: gửi lại riêng nhóm đó đã cập nhật để xác nhận một lần, trừ khi người dùng nói rõ chỉ đổi riêng issue đó.

## Category - phân loại theo taxonomy

Dòng `**Category:**` dưới tiêu đề dùng path đọc được từ `references/vulnerability_category.json`. **Không tra Category bằng tên lỗi người dùng đặt** - tra sớm bằng tên đó là nguyên nhân chính gây phân loại sai. Làm đúng bốn bước:

**Bước 1 - Tóm tắt root cause (nội bộ, không in ra).** Trả lời năm dòng: entry point (chức năng/method/endpoint/parameter nhận dữ liệu attacker) · attack vector (attacker làm gì) · security boundary bị vượt · kết quả quan sát được · root cause (server thiếu kiểm soát gì - đây mới là thứ quyết định Category).

**Bước 2 - Rút từ khóa** từ root cause và attack vector, cả thuật ngữ tiếng Anh lẫn alias tiếng Việt (`idor`, `traversal`, `stored`, `redirect`, `rate limiting`, `phân quyền`...). Tra bằng 1-2 từ khóa cơ chế lỗi trước; quá nhiều từ khóa sẽ không ra record nào vì lệnh lọc yêu cầu mọi từ khóa cùng xuất hiện.

**Bước 3 - Tra và thu hẹp** bằng lệnh dưới:

```bash
python - "sql" "injection" <<'PY'
import json, os, sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")  # tránh lỗi cp1252 trên Windows
p = os.path.expanduser("~/.claude/skills/security-report-writer/references/vulnerability_category.json")
kws = [k.lower() for k in sys.argv[1:]]
for r in json.load(open(p, encoding="utf-8")):
    if all(k in json.dumps(r, ensure_ascii=False).lower() for k in kws):
        print(r.get("id"), "|", " > ".join(x for x in (r.get("category"), r.get("subcategory"), r.get("variant")) if x), "|", r.get("type"))
PY
```

- Không ra kết quả → bỏ bớt từ khóa, thử alias còn lại (Anh ↔ Việt), rồi thử từ khóa rộng hơn ở cấp `category`.
- Ra nhiều record **khác path** → chọn theo root cause chính, không theo impact phụ; đối chiếu `description`/`reproduce`/`solution`/`note` của từng ứng viên với tóm tắt bước 1, `name` chỉ là tín hiệu phụ.
- Ra nhiều record **trùng path khác `type`** → là một mapping duy nhất, không phải nhiều lỗi.

**Bước 4 - Chốt path.** `type` chỉ để chọn record, **không bao giờ** đưa vào path. Không lấy path chỉ có trong `vuln.json` - dùng path hợp lệ gần nhất trong `vulnerability_category.json` hoặc `Other`. Dùng mức sâu nhất được bằng chứng hỗ trợ; `variant` rỗng thì dừng ở `category > subcategory`.

### Bảng định hướng nhanh

Chỉ gợi ý hướng tra, không thay bước 3. Path cuối cùng luôn phải đọc được từ `vulnerability_category.json`.

| Bằng chứng chính | Hướng phân loại |
| --- | --- |
| Đổi object ID để xem/sửa dữ liệu của chủ thể khác | `Broken Access Control (BAC) > Insecure Direct Object References (IDOR)` |
| Truy cập chức năng/dữ liệu không cần đăng nhập | `Broken Access Control (BAC) > Insecure Direct Object References (IDOR)` - record id 2 *Missing Function Level Access Control*; đây là path của taxonomy, tên lỗ hổng trong tiêu đề vẫn là Missing Authentication |
| User đã đăng nhập gọi được chức năng ngoài role | `Broken Authentication and Session Management > Privilege Escalation` |
| Dữ liệu được lưu rồi render/thực thi ở Output | `Cross-Site Scripting (XSS) > Stored` |
| Payload phản xạ ngay, không có bằng chứng lưu | XSS Reflected hoặc cấp XSS tổng quát |
| Upload HTML/SVG làm chạy JavaScript phía client | XSS qua upload; không gọi là web-shell RCE |
| Upload web shell và thực thi lệnh server | `Server Security Misconfiguration > Unsafe File Upload` |
| Parameter điều khiển đường dẫn để vượt phạm vi file | `Server Security Misconfiguration > Path Traversal` |
| Điều hướng sang URL/domain attacker kiểm soát | `Unvalidated Redirects and Forwards > Open Redirect` |
| Trình duyệt nạn nhân bị ép gửi state-changing request | CSRF; thiếu authorization đơn thuần không phải CSRF |
| Lặp request để brute force/spam/OTP mà không bị chặn | No Rate Limiting; không suy ra Weak Password Policy |
| Component/CVE đã verify | Phân loại theo root cause kỹ thuật của CVE, không theo tên CVE |

## Description - ngắn gọn

**2-3 câu, tối đa 4.** Trả lời: lỗi gì, ở đâu, vì sao xảy ra, kẻ tấn công làm được gì. Hết.

- **Không kể lại toàn bộ bằng chứng** trong Description - package, class, câu SQL, tên cột, stack trace, danh sách trường… thuộc về Reproduce. Description chỉ nêu **1-2 ví dụ đại diện** rồi dừng, không liệt kê hết.
- **Không dùng dữ liệu của lần chạy PoC để viết Description.** Số lần lặp thao tác, tài khoản/mật khẩu thử nghiệm, giá trị payload cụ thể, ID đã thử, tên công cụ, kết quả quan sát từng bước - tất cả thuộc về Reproduce. Description mô tả **bản chất thiếu sót**, không thuật lại lần kiểm thử.
- Không lặp lại nội dung sẽ viết ở Impact và Solution.
- Khi tiêu đề dùng tên chức năng hoặc service/host thì API không có trong tiêu đề, nên **luôn nêu `[METHOD] [API]` ở câu đầu Description** (khi có endpoint) để không mất thông tin. Ngoại lệ: lỗi diện rộng, xem mục *Lỗi diện rộng* bên dưới.
- Nhóm Injection: bắt buộc nêu tên tham số. Stored XSS: theo template Input/Output (Section 6 của `references/knowledge.md`).

Đạt:

```markdown
Tại chức năng **Tạo vai trò** (POST `/msg-admin/role/create`), ứng dụng trả về nguyên vẹn thông tin exception của máy chủ thay vì thông báo lỗi tổng quát.
Response để lộ stack trace kèm tên package/class, đường dẫn mapper, câu lệnh SQL và lược đồ bảng dữ liệu, ví dụ ngoại lệ `java.sql.SQLSyntaxErrorException` và đường dẫn `com.dyne.cloud.admin.mapper.xml.UmsRoleMapper.xml`.
Kẻ tấn công dùng các thông tin này để lập bản đồ mã nguồn và cơ sở dữ liệu, phục vụ khai thác các lỗ hổng khác.
```

Không đạt: liệt kê đủ 6 mục bằng chứng, trích nguyên câu SQL và tên từng cột - đó là việc của Reproduce.

### Description mô tả bản chất lỗi, không thuật lại PoC

Reproduce là nơi ghi lại **một lần chạy cụ thể**. Description nói lỗ hổng **là gì**, nên không được dựng lại từ số liệu và dữ liệu của lần chạy đó.

| Giữ trong Description | Bỏ, chỉ để ở Reproduce |
|---|---|
| Vị trí lỗi: tên chức năng, `[METHOD] [API]`, tên tham số/trường, `wsCode`, tệp/hàm | Số lần lặp thao tác (50 lần đăng nhập sai, 1000 request) |
| Bản chất thiếu sót: không giới hạn số lần sai, không kiểm tra quyền server-side, không lọc ký tự đặc biệt | Tài khoản, mật khẩu, token, ID dùng khi kiểm thử |
| Loại dữ liệu/thông tin bị lộ hoặc bị tác động | Giá trị payload cụ thể đã gửi |
| | Tên công cụ, thứ tự thao tác, kết quả quan sát ở từng bước |

Phép thử: **chi tiết nào chỉ biết được nhờ đọc các bước trong Reproduce thì không viết vào Description.**

Ngoại lệ duy nhất: nhóm lỗi lộ thông tin, nơi **nội dung bị lộ chính là bản chất lỗ hổng**. Khi đó được nêu 1-2 ví dụ đại diện của thông tin bị lộ, không liệt kê hết.

```markdown
Đạt: Ứng dụng không giới hạn số lần đăng nhập sai và không yêu cầu captcha sau nhiều lần thất bại liên tiếp.
Không đạt: Nhóm kiểm thử gửi 50 lần đăng nhập sai liên tiếp cho tài khoản `VMY011147`, sau đó vẫn đăng nhập được bằng mật khẩu đúng.
```

Lý do sai: câu thứ hai là thuật lại bước 3 và bước 4 của Reproduce, người đọc phải suy ngược từ con số 50 mới hiểu lỗi là gì.

### Lỗi diện rộng - không viết Description bám theo Reproduce

Phân biệt hai tình huống, **không** xử lý giống nhau:

| Tình huống | Dấu hiệu | Cách viết Description |
|---|---|---|
| **Nhiều chức năng rời rạc** | Input liệt kê đích danh từng chức năng/API cùng dính lỗi | Câu dẫn + danh sách đủ các dòng (mục dưới) |
| **Lỗi diện rộng / mang tính hệ thống** | Input nói lỗi nằm ở cơ chế dùng chung (thiếu kiểm tra ở gateway/middleware/filter, cấu hình chung, thư viện chung) và ảnh hưởng "toàn bộ" hoặc "nhiều" chức năng | Mô tả ở mức **nguyên nhân + phạm vi**, PoC chỉ là ví dụ |

Với lỗi diện rộng:

- **Phạm vi lấy từ input, không lấy từ Reproduce.** Reproduce chỉ chứng minh trên một vài chức năng đại diện; không được thu hẹp Description về đúng những gì đã PoC.
- **Không lấy endpoint/tham số của PoC làm chủ ngữ câu đầu.** Câu đầu nói về cơ chế thiếu sót dùng chung, không nói "lỗi nằm ở API X".
- Chi tiết PoC (endpoint cụ thể, `wsCode`, tên tham số) nếu muốn nêu thì đặt ở **cuối**, gắn nhãn rõ đây là ví dụ đã kiểm chứng.
- Liệt kê phạm vi đúng như input mô tả (cụm chức năng/module). Input để ngỏ (`...`, "nhiều chức năng") thì dùng "trong đó có", **không** tự chốt thành danh sách đóng.

Đạt:

```markdown
Ứng dụng không kiểm tra phân quyền ở phía server mà chỉ giới hạn chức năng trên giao diện người dùng, thiếu sót nằm ở tầng xử lý dùng chung nên ảnh hưởng tới nhiều nghiệp vụ.
Người dùng đã đăng nhập với quyền thấp có thể gọi trực tiếp các chức năng chỉ dành cho vai trò cao hơn. Lỗ hổng ghi nhận trên nhiều cụm chức năng, trong đó có **Sales Management**, **Survey** và **Report Product Module**.
Nhóm kiểm thử đã kiểm chứng trên chức năng tạo câu hỏi khảo sát (`wsCode` là `WS_saveSurveyQuestion`) qua API `POST /ApigwGateway/CoreService/UserRouting`.
```

Không đạt: câu đầu viết "Ứng dụng không kiểm tra phân quyền tại API `POST /ApigwGateway/CoreService/UserRouting`" - biến lỗi diện rộng thành lỗi của một endpoint, thu hẹp phạm vi đúng bằng những gì đã PoC.

### Lỗi cấu hình - bắt buộc nêu phạm vi ảnh hưởng

Lỗi cấu hình (lộ Swagger/OpenAPI, actuator, debug mode, directory listing, lộ `.git`, thiếu security header, CORS, TLS yếu, tài khoản mặc định...) phải trả lời được: lỗi nằm ở **một service** hay ở **tầng dùng chung của cả hệ thống**. Thiếu câu này, khách hàng không biết vá một chỗ hay phải rà lại mọi service, và người đọc mặc định hiểu theo hướng rộng nhất.

Chốt phạm vi từ bằng chứng trong input - đã kiểm chứng trên host/service nào - chứ không suy đoán:

| Phạm vi | Dấu hiệu | Viết trong Description |
|---|---|---|
| **Một service/ứng dụng** | Chỉ ghi nhận trên một host, một domain, một service trong kiến trúc microservice | Gọi tên service/host đó, nêu rõ phạm vi dừng ở service này |
| **Một số service đã kiểm chứng** | Input liệt kê đích danh nhiều service cùng dính lỗi | Liệt kê đủ service đã kiểm chứng, không gom thành "toàn hệ thống" |
| **Toàn hệ thống** | Cấu hình nằm ở tầng dùng chung: gateway, reverse proxy, load balancer, base image, template cấu hình chung, thư viện chung | Nêu cơ chế dùng chung là nguyên nhân, viết theo mục *Lỗi diện rộng* |

- **Kiểm chứng tới đâu viết tới đó.** Chỉ test một service thì không viết "toàn bộ hệ thống"; ngược lại lỗi nằm ở gateway thì không thu hẹp về đúng service đã PoC.
- Input để ngỏ (mới rà một phần, còn service chưa kiểm tra) thì dùng "trong đó có" kèm danh sách đã kiểm chứng - **không** tự chốt danh sách đóng, **không** tự nâng lên toàn hệ thống.
- **Impact phải nằm trong đúng phạm vi đã nêu.** Swagger lộ ở một service thì Impact chỉ nói về bề mặt API và dữ liệu của service đó, không suy ra "kẻ tấn công nắm được toàn bộ API của hệ thống".
- Nêu thêm khả năng tiếp cận khi input có nói: truy cập được từ Internet hay chỉ từ mạng nội bộ - yếu tố này quyết định mức ảnh hưởng thực tế.
- Tiêu đề bám theo phạm vi (mục *Tiêu đề*): một service thì Vị trí là tên service kèm impact; nhiều service thì `tại một số service của hệ thống`, không có impact; toàn hệ thống thì bỏ Vị trí, giữ impact nếu nêu được.

Đạt - phạm vi một service:

```markdown
Service **Thanh toán** (`https://pay.example.com`) để lộ công khai giao diện Swagger UI tại đường dẫn `/swagger-ui/index.html` mà không yêu cầu xác thực.
Tài liệu này mô tả đầy đủ danh sách API, tham số đầu vào và cấu trúc dữ liệu của riêng service Thanh toán; nhóm kiểm thử chưa ghi nhận cấu hình tương tự trên các service còn lại.
```

Đạt - phạm vi toàn hệ thống:

```markdown
Swagger UI được bật trong template cấu hình dùng chung của các service và không bị chặn tại gateway, nên mọi service dựng theo template này đều công khai tài liệu API.
Nhóm kiểm thử đã kiểm chứng trên các service **Thanh toán**, **Đặt hàng** và **Người dùng**, trong đó có `https://pay.example.com/swagger-ui/index.html`.
```

Không đạt: "Ứng dụng để lộ tài liệu Swagger UI, kẻ tấn công nắm được toàn bộ API của hệ thống." - một service đã kiểm chứng bị nâng thành toàn hệ thống, khách hàng không biết phải vá ở đâu.

### Cùng một lỗi ở từ 2 chức năng/API trở lên

Khi input liệt kê **cùng một loại lỗi** trên từ 2 API trở lên, **luôn** viết Description dạng **một câu dẫn + danh sách gạch đầu dòng**, mỗi API một dòng - kể cả khi các API cùng thuộc một module. **Không** viết mỗi API một đoạn văn riêng, **không** gộp các API vào một câu văn kiểu "ví dụ API A và API B".

Tiêu đề và câu dẫn phụ thuộc các API nằm ở đâu:

| Trường hợp | Tiêu đề | Câu dẫn + list |
|---|---|---|
| **Cùng một module/chức năng** (input có dạng `[Module] > [Thao tác]`, hoặc các API là các thao tác thêm/sửa/xóa/xem của cùng một màn hình) | `## [Tên lỗ hổng] tại chức năng [Tên module] dẫn đến [impact ngắn]` - giữ impact | Câu dẫn nêu tên module; mỗi dòng list là một thao tác của module |
| **Nhiều module khác nhau** | `## [Tên lỗ hổng] tại một số chức năng của ứng dụng` - không có impact | Câu dẫn chung "Tại một số chức năng..."; mỗi dòng list là một chức năng |

Nhiều API trong cùng một module:

```markdown
Tại chức năng **Quản lý cờ**, ứng dụng chỉ ẩn chức năng trên giao diện mà không kiểm tra phân quyền ở phía server, cho phép tài khoản vai trò `leader` gọi trực tiếp các API quản trị vốn chỉ dành cho vai trò `admin`:
- **Thêm mới** (`POST /beegen-admin-be/flag/create`)
- **Xóa** (`DELETE /beegen-admin-be/flag/delete/{id}`)
```

Nhiều module khác nhau:

```markdown
Tại một số chức năng trong ứng dụng tồn tại lỗ hổng SQL Injection, cho phép kẻ tấn công truy xuất dữ liệu trái phép.
- **Tìm kiếm** (`POST /api/search`) - tại tham số `keyword`
- **Xuất báo cáo** (`GET /api/export`) - tại tham số `orderBy`
```

- Mỗi dòng: `**[Tên chức năng/thao tác]** ([METHOD] `[API]`)`; chỉ nhóm Injection mới thêm `- tại tham số `[param]``. Cùng module thì dòng list dùng tên thao tác (`Thêm mới`, `Xóa`), không lặp lại tên module.
- Cùng module: impact ở tiêu đề lấy theo hậu quả chung của module, hoặc hậu quả của API đã PoC trong Reproduce. Reproduce được PoC trên một API đại diện, nhưng API đó phải nằm trong list và khớp từng ký tự.
- Object ID cụ thể của lần PoC (ví dụ `af77bd22-...`) chỉ để ở Reproduce; trong list dùng dạng `{id}`.
- Liệt kê đủ mọi chức năng trong input, không gom nhóm, không bỏ sót. Giữ nguyên phân cấp nếu input có phân cấp.
- Chỉ thêm impact riêng cho từng API nếu input có cung cấp; không tự bịa.
- Impact và Solution viết chung cho cả nhóm, không lặp lại cho từng API.

## Impact - công thức nghiệp vụ

```
- [Hành động của kẻ tấn công] trên [tài sản dữ liệu/chức năng nghiệp vụ cụ thể], [từ nối] [hậu quả với khách hàng: tài chính / vận hành / pháp lý-tuân thủ / uy tín].
```

- **2-3 bullet. Lỗi ảnh hưởng nghiêm trọng: tối thiểu 2 bullet** (mục *Số lượng bullet theo mức ảnh hưởng*); lỗi tác động hẹp thì 1-2 bullet là đủ. Mỗi bullet nêu **một** hành động kỹ thuật và **một** hậu quả nghiệp vụ. Không nhồi 3-4 hậu quả nối tiếp vào cùng một bullet.
- **Quy tắc một nấc:** chỉ viết hậu quả suy ra trực tiếp từ quyền và dữ liệu mà lỗ hổng thực sự chạm tới. Nấc thứ hai trở đi (tranh chấp hợp đồng, sai lệch quyết định kinh doanh, mất khả năng quy trách nhiệm, thất thoát doanh thu...) chỉ viết khi input có căn cứ.
- Nên có đủ hai vế (kỹ thuật + nghiệp vụ), nhưng khi không có căn cứ cho vế nghiệp vụ thì **dừng ở hậu quả kỹ thuật trực tiếp** (đọc/sửa/xóa được dữ liệu gì, leo lên quyền gì). Bullet ngắn mà đúng tốt hơn bullet đủ vế nhưng bịa.
- Không dùng từ định lượng phạm vi mà input chưa chứng minh: `toàn bộ`, `mọi`, `tất cả`, `toàn hệ thống`. Input chứng minh tới đâu viết tới đó.
- Nối hai vế bằng văn xuôi tự nhiên: `dẫn đến`, `khiến`, `từ đó`, `gây ra`, `kéo theo`. **Không dùng dấu `→`** hay ký hiệu mũi tên trong nội dung báo cáo (ngoại lệ duy nhất: Solution mặc định của Stored XSS, mục *Formatting*).
- Mỗi bullet là một câu hoàn chỉnh, kết thúc bằng dấu chấm.
- Ít nhất 1 bullet nói về hậu quả nghiệp vụ chắc chắn (chiếm quyền tài khoản, rò rỉ dữ liệu người dùng, sai lệch/mất mát dữ liệu nghiệp vụ, gián đoạn vận hành).
- **Uy tín là tùy chọn, không bắt buộc.** Chỉ nêu ảnh hưởng uy tín/thương hiệu khi lỗ hổng thực sự chạm tới khách hàng, đối tác hoặc bề mặt thương hiệu (dữ liệu khách hàng, hệ thống public, kênh giao tiếp với đối tác). Lỗi kỹ thuật/hạ tầng nội bộ thì **không** chèn câu uy tín cho đủ vế - đó là câu sáo rỗng.
- **Không ghép hậu quả pháp lý/tuân thủ suy đoán** (xử phạt, vi phạm Nghị định 13/2023/NĐ-CP, GDPR, PCI-DSS…) khi input không cho biết ứng dụng thực sự xử lý dữ liệu cá nhân/dữ liệu chịu điều chỉnh. Không rõ thì viết hậu quả nghiệp vụ chắc chắn (chiếm quyền tài khoản, rò rỉ dữ liệu người dùng, gián đoạn vận hành, mất uy tín) - không đính kèm câu về xử phạt cho đủ vế pháp lý.
- Gọi tên tài sản dữ liệu đúng như nghiệp vụ (chiến dịch, ngân sách quảng cáo, số liệu impression/click, đơn hàng, hồ sơ bệnh án…).

Ví dụ đạt:

```markdown
- Kẻ tấn công xem trái phép đơn hàng, địa chỉ và số điện thoại của người mua bằng cách thay đổi `orderId`, dẫn đến rò rỉ dữ liệu cá nhân của khách hàng.
- Kẻ tấn công sửa ngân sách và trạng thái chiến dịch đang chạy, gây gián đoạn hoạt động quảng cáo của nhãn hàng.
```

Không đạt (khống lên quá bằng chứng):

```markdown
- Kẻ tấn công sửa ngân sách chiến dịch, gây gián đoạn hoạt động quảng cáo, phát sinh tranh chấp chi phí hợp đồng, làm sai lệch quyết định kinh doanh và ảnh hưởng uy tín của doanh nghiệp.
```

Lý do sai: một bằng chứng bị kéo thành chuỗi bốn hậu quả bắc cầu, ba hậu quả sau không có căn cứ trong input.
- **Cấm** các câu này khi đứng một mình: "Ảnh hưởng đến tính bí mật, toàn vẹn và sẵn sàng của hệ thống" · "Kẻ tấn công có thể truy cập dữ liệu của người dùng khác" · "Dữ liệu nhạy cảm có thể bị lộ" · "Gây ảnh hưởng nghiêm trọng đến hệ thống" · "Có thể dẫn đến chiếm quyền điều khiển".
- **Cấm** các cụm khuếch đại khi input không có căn cứ: "sai lệch quyết định kinh doanh" · "mất khả năng quy trách nhiệm" · "mất kiểm soát toàn bộ hệ thống" · "phát sinh tranh chấp/bồi thường hợp đồng" · "thất thoát doanh thu" · "ảnh hưởng uy tín thương hiệu".
- Không suy được nghiệp vụ → **hỏi lại người dùng** (xem mục *Khi nào hỏi lại*). Chỉ khi họ không cung cấp được mới dùng `....` tại vị trí tài sản dữ liệu, **không** thay bằng câu chung chung.
- `impact_bullets` trong `vuln.json` chỉ là gợi ý kỹ thuật - **phải viết lại** theo công thức trên.

### Số lượng bullet theo mức ảnh hưởng

**Lỗi ảnh hưởng nghiêm trọng bắt buộc tối thiểu 2 bullet** - một bullet không đủ để khách hàng thấy vì sao phải ưu tiên vá. Coi là nghiêm trọng khi lỗ hổng thuộc một trong các nhóm sau, hoặc tương đương về hậu quả:

| Nhóm | Ví dụ |
|---|---|
| Thực thi mã, chiếm quyền máy chủ | RCE, Command Injection, Insecure Deserialization, upload file thực thi, SSTI |
| Truy xuất/thay đổi dữ liệu diện rộng | SQL Injection, NoSQL Injection, XXE, Path Traversal đọc file hệ thống |
| Chiếm quyền tài khoản và phân quyền | Bypass xác thực/MFA, chiếm quyền tài khoản, leo thang đặc quyền, BAC/IDOR chạm dữ liệu của người dùng khác, Mass Assignment sửa được vai trò |
| Rò rỉ dữ liệu nhạy cảm | Dữ liệu cá nhân, dữ liệu thanh toán, thông tin xác thực, secret/khóa ký |
| Tác động tới tiền và luồng nghiệp vụ | Gian lận giá/thanh toán, Race Condition dùng lại mã giảm giá, sửa số dư/hạn mức |
| Lan sang người dùng khác hoặc hạ tầng nội bộ | Stored XSS ở vị trí người dùng khác xem được, SSRF chạm được hạ tầng nội bộ |

- Hai bullet phải nói **hai hậu quả khác nhau**, không diễn đạt lại cùng một ý. Chọn hai trục khác nhau: dữ liệu bị đọc · dữ liệu/luồng nghiệp vụ bị thay đổi · quyền bị leo thang · vận hành bị gián đoạn · bàn đạp mở rộng sang hệ thống khác.
- Quy tắc một nấc vẫn có hiệu lực: không có căn cứ cho vế nghiệp vụ ở bullet thứ hai thì **dừng ở hậu quả kỹ thuật trực tiếp** (đọc/sửa được dữ liệu gì, leo lên quyền gì), không bịa hậu quả tài chính hay pháp lý cho đủ bullet.
- Lỗi tác động hẹp (lộ thông tin kỹ thuật ít giá trị, thiếu header, cấu hình nhỏ) thì 1-2 bullet là đủ, không kéo dài cho đủ số.

## Reproduce

Các bước phải gọi đúng chức năng, `[METHOD] [API]` và tham số đã nêu ở Description (mục *Đồng nhất phạm vi*). Thiếu ảnh cho một bước → chèn `[Chèn hình ảnh minh họa bước X]` (đã thụt lề).

Lỗi **outdated component / CVE**: các bước phải thể hiện nơi lộ version (file JS, banner, header, package file), product/version ghi nhận được, advisory/CVE đã verify ở Verification Gate, và bước xác nhận đối chiếu version với dải bị ảnh hưởng của CVE.

### Chuẩn bị

Mức chi tiết phụ thuộc loại lỗi. **Mặc định: một dòng ngắn cho mỗi tài khoản**, gồm định danh + **tên vai trò trong hệ thống**.

```markdown
- Tài khoản `Wiinventadmin1` có vai trò `Quản trị viên`.
- Tài khoản `nv_kd01` có vai trò `Nhân viên kinh doanh`.
```

**Nêu tên vai trò, không chép lại tên chức năng.** Câu "Tài khoản có quyền truy cập chức năng Tìm kiếm chiến dịch" không cho biết phải chuẩn bị gì: người tái hiện vẫn phải đi hỏi khách hàng cấp cho tài khoản nào. Chuẩn bị là thứ người đọc mang đi xin hoặc tự tạo được, nên phải là một vai trò có tên.

| Viết thế này | Ví dụ |
|---|---|
| Tên vai trò đúng như hệ thống đặt | Tài khoản `nv_kd01` có vai trò `Nhân viên kinh doanh`. |
| Vai trò kèm quyền/menu được cấp, khi tên vai trò chưa đủ rõ | Tài khoản `nv_kd01` có vai trò `Nhân viên kinh doanh`, được cấp quyền `Quản lý chiến dịch`. |
| Ứng dụng không phân vai trò | Tài khoản người dùng thông thường đã đăng nhập (ứng dụng không phân vai trò). |

Sai: `Tài khoản có quyền truy cập chức năng Tìm kiếm chiến dịch.` · `Tài khoản có quyền xem báo cáo.` - cả hai chỉ chép lại tên chức năng đang test.

- Không viết chuỗi `định danh - role - quyền - phạm vi dữ liệu` dài dòng cho mọi lỗi. Không kèm mật khẩu trừ khi người dùng yêu cầu. Không liệt kê quyền không liên quan tới chức năng đang test.
- **Chỉ nhóm BAC / IDOR / leo thang đặc quyền** mới cần mô tả đầy đủ: ≥ 2 chủ thể (2 tài khoản khác quyền, hoặc 1 tài khoản + người dùng ẩn danh), nêu rõ **chênh lệch quyền** và **phạm vi dữ liệu sở hữu** của từng bên - vì đó chính là nội dung cần chứng minh:
    ```markdown
    - Tài khoản A `user_a@example.com` - role `Nhân viên vận hành` - sở hữu chiến dịch `campaignId = 1001`.
    - Tài khoản B `user_b@example.com` - cùng role nhưng thuộc nhãn hàng khác - sở hữu `campaignId = 2002`, không được cấp quyền trên dữ liệu của Tài khoản A.
    ```
- Chức năng cần trạng thái dữ liệu đặc biệt (đơn hàng chờ duyệt, chiến dịch đang chạy…) thì ghi thêm một dòng.
- Input không nêu vai trò → **hỏi lại người dùng** (xem mục *Khi nào hỏi lại*). Họ không cung cấp được thì để `....` ở vị trí tên vai trò, **không bịa** và không lùi về câu chép lại tên chức năng.
- Không yêu cầu xác thực → "Không yêu cầu tài khoản đăng nhập" và bỏ bước đăng nhập.

### Kết quả tại bước xác nhận

Mọi bước xác nhận việc khai thác thành công phải kèm **kết quả mong đợi**: hệ thống thực tế phản hồi gì, đối chiếu với hành vi an toàn đáng lẽ phải có. Không để bước cuối dừng ở "quan sát phản hồi từ hệ thống" - người đọc không biết dấu hiệu nào chứng minh lỗi.

Viết thành một dòng thụt lề 4 space ngay dưới bước, đặt trước ảnh minh họa:

```markdown
6. Quan sát phản hồi từ hệ thống.
    Kết quả: [phản hồi thực tế quan sát được, kèm dấu hiệu kiểm chứng], thay vì [hành vi an toàn đáng lẽ phải xảy ra].
    [Chèn hình ảnh minh họa bước 6]
```

| Loại lỗi | Kết quả |
|---|---|
| IDOR / BAC | Máy chủ trả về HTTP 200 kèm đơn hàng `orderId = 1001` thuộc sở hữu của Tài khoản A, thay vì từ chối truy cập vì Tài khoản B không sở hữu dữ liệu này. |
| SQL Injection | Response trả về tập dữ liệu ứng với điều kiện luôn đúng của payload (hoặc thời gian phản hồi kéo dài đúng 10 giây), thay vì xử lý payload như chuỗi ký tự thông thường. |
| Stored XSS | Payload JavaScript được thực thi tại vị trí Output, thay vì được encode và hiển thị dưới dạng văn bản. |
| Thiếu xác thực | API trả về dữ liệu nghiệp vụ khi không gửi token, thay vì trả về HTTP 401. |
| Leo thang đặc quyền / Mass Assignment | Tài khoản được cập nhật sang vai trò quản trị theo giá trị client gửi lên, thay vì bỏ qua trường không cho phép sửa. |
| Thiếu giới hạn số lần thử | Hệ thống tiếp tục xử lý request thứ 50 và không khóa tài khoản, thay vì chặn hoặc yêu cầu captcha sau nhiều lần sai liên tiếp. |
| Improper Error Handling / lộ thông tin | Response trả về stack trace kèm tên package và câu lệnh SQL, thay vì thông báo lỗi tổng quát. |
| Race Condition | Mã giảm giá được ghi nhận hợp lệ ở cả 5 request gửi song song, thay vì chỉ được áp dụng một lần. |
| SSRF | Máy chủ gửi request tới địa chỉ nội bộ và trả về nội dung phản hồi, thay vì từ chối địa chỉ ngoài whitelist. |
| Upload file | Tệp `.jsp` được lưu và truy cập được tại đường dẫn trả về, thay vì bị từ chối theo whitelist định dạng. |

- Nêu **dấu hiệu kiểm chứng cụ thể**: mã trạng thái, trường dữ liệu trả về, số bản ghi, thời gian phản hồi, hành vi quan sát trên giao diện. Cấm viết chung chung "kết quả: khai thác thành công", "hệ thống bị lỗi".
- Chỉ mô tả kết quả **thực tế đã quan sát**; input không nói rõ thì dùng `....`, không tự suy diễn.
- Vế "thay vì ..." nêu hành vi an toàn của hệ thống đúng chuẩn - đây là chỗ người đọc thấy ngay lỗi nằm ở đâu.
- Chuỗi khai thác nhiều chặng (nhiều tài khoản, nhiều request nối tiếp) thì mỗi bước xác nhận có một dòng Kết quả riêng.

## Solution - 3-5 bullet + khối Thông tin tham khảo

- **3-5 bullet hành động khắc phục**, mỗi bullet **một hành động**, một câu, **cộng khối `Thông tin tham khảo` ở cuối** (mục *Khối Thông tin tham khảo*).
- Ưu tiên `solution_bullets` của entry khớp trong `vuln.json`, nhưng **cắt bớt cho gọn** - không bê nguyên 6-8 bullet trùng ý.
- Gộp các bullet cùng ý thành một. Bỏ bullet chỉ là hệ quả hiển nhiên của bullet khác.
- Không nhắc lại mô tả lỗi, không giải thích lý do dài dòng.
- **Không đưa bullet ghi log / giám sát** vào Solution: ghi log, giám sát, cảnh báo, theo dõi hành vi bất thường, SIEM, audit log... Solution chỉ nêu hành động **vá root cause** và mitigation trực tiếp. Gặp bullet dạng này trong `vuln.json` thì bỏ, không tính vào 3-5 bullet. Ngoại lệ: lỗi mà bản thân việc ghi log là root cause (ghi log dữ liệu nhạy cảm, lộ file log) thì bullet sửa cách ghi log là hành động vá, được giữ.
- **Ngoại lệ Stored XSS:** dùng Solution mặc định tại Section 10.1 của `references/knowledge.md` - được giữ bullet lồng nhiều cấp và dấu `→` trong bảng encode ký tự, không áp giới hạn 3-5 bullet một câu; khối `Thông tin tham khảo` vẫn bắt buộc ở cuối.
- Lỗi **CVE/outdated component**: nêu fixed version hoặc phiên bản mới nhất còn được vendor hỗ trợ và mitigation cần thiết; chỉ dùng CVE/version đã verify ở Verification Gate, không dùng CVE chưa kiểm chứng.

### Khối Thông tin tham khảo - bắt buộc ở cuối Solution

Solution luôn kết thúc bằng khối `Thông tin tham khảo`, dẫn **mã CWE** và **mục OWASP** đúng với root cause đã chốt ở mục *Category*. Thiếu khối này, khách hàng không có nguồn chuẩn để đối chiếu khi triển khai vá. Khối tham khảo **không tính** vào giới hạn 3-5 bullet hành động.

Format cố định - dòng nhãn, một dòng trống, rồi danh sách dùng dấu `*`:

```markdown
- [Bullet hành động cuối cùng]
Thông tin tham khảo:

* CWE-352 – Cross-Site Request Forgery (CSRF): https://cwe.mitre.org/data/definitions/352.html
* OWASP Cross-Site Request Forgery Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
```

- Mỗi dòng theo mẫu `* [Mã] – [Tên đầy đủ]: [URL]` khi nguồn có mã định danh (`CWE-352`, `A01:2021`, `API1:2023`), hoặc `* [Tên tài liệu]: [URL]` khi không có mã (các cheat sheet).
- Đây là **ngoại lệ** của ba quy tắc Formatting: khối này dùng dấu `*` thay vì `-`, dùng `–` ngăn giữa mã và tên đầy đủ, và có một dòng trống ngay sau dòng nhãn `Thông tin tham khảo:`. Ngoài ba chỗ đó, phần Solution vẫn theo quy tắc chung.
- **2-4 dòng**, luôn có **ít nhất một CWE và một nguồn OWASP**. Không nhồi mọi nguồn tìm được.
- Dòng CWE xếp trước, nguồn OWASP xếp sau; nhiều CWE thì CWE của root cause chính đứng đầu.
- **Chọn nguồn OWASP theo bản chất lỗi:** OWASP Cheat Sheet Series khi có cheat sheet đúng chủ đề (ưu tiên, vì nêu biện pháp cụ thể) · OWASP API Security Top 10 khi lỗi nằm ở API (ví dụ `API8:2023 – Security Misconfiguration`) · OWASP Top 10 cho lỗi web ứng dụng (ví dụ `A01:2021 – Broken Access Control`) · OWASP ASVS hoặc WSTG khi không có mục nào ở trên sát hơn.
- **Mã CWE lấy theo root cause, không lấy theo impact phụ.** Tham chiếu nhanh: CSRF `CWE-352` · IDOR `CWE-639` · thiếu kiểm tra phân quyền `CWE-862` · lộ thông tin nhạy cảm `CWE-200` · XSS `CWE-79` · SQL Injection `CWE-89` · Path Traversal `CWE-22` · Open Redirect `CWE-601` · Unrestricted File Upload `CWE-434` · Hardcoded Credentials `CWE-798` · thiếu giới hạn số lần thử `CWE-307` · component lỗi thời `CWE-1104`. Bảng đầy đủ ở Section 10.1b của `references/knowledge.md`.
- Ưu tiên lấy từ trường `references` của entry khớp trong `vuln.json`; entry không có hoặc không sát thì tự chọn theo hai gạch đầu dòng trên.
- URL viết dạng text thô, không bọc Markdown link, không bọc `< >`, không bọc inline code.
- Lỗi CVE/outdated component: bổ sung dòng advisory của vendor hoặc trang CVE đã verify ở Verification Gate.
- **Không** tách khối này thành mục thứ 5 của báo cáo - nó nằm trong codeblock của phần Solution.
- Không xác định được mã CWE hoặc mục OWASP tương ứng → `....` tại vị trí đó, **không đoán số hiệu**.

### Lỗi outdated component / CVE - bắt buộc tra phiên bản mới nhất

Trước khi viết Solution cho lỗi outdated software, thư viện lỗi thời, lộ phiên bản hoặc CVE, **phải tra phiên bản mới nhất của sản phẩm bằng web search** (`WebSearch`/`WebFetch`; tool đang deferred thì load qua `ToolSearch` trước). Không viết khuyến nghị nâng cấp theo trí nhớ.

- Nguồn tra theo thứ tự ưu tiên: vendor advisory / release note / trang lifecycle của sản phẩm, `endoflife.date`, CVE.org và NVD, GitHub Releases hoặc Security Advisory, registry của package (npm, PyPI, Maven Central, NuGet).
- Ghi nhận: phiên bản mới nhất còn được hỗ trợ (kèm nhánh LTS nếu có), fixed version vá đúng các CVE đã verify, và trạng thái vòng đời của nhánh đang dùng (còn hỗ trợ, hay đã hết hỗ trợ kèm mốc thời gian).
- Solution nêu **số hiệu phiên bản cụ thể** để khuyến nghị nâng cấp, kèm fixed version tối thiểu làm phương án tạm thời khi chưa thể nâng cấp ngay.
- Nhánh đang dùng đã hết vòng đời hỗ trợ → khuyến nghị di trú sang nhánh còn được hỗ trợ, gọi tên nhánh đó và nêu mốc kết thúc hỗ trợ đã tra được.
- Không tra được, hoặc không có công cụ web search → dùng `....` ở vị trí số hiệu phiên bản và diễn đạt có điều kiện ("phiên bản mới nhất còn được vendor hỗ trợ"); **không đoán số phiên bản**.

## Hai phiên bản của cùng một report

Input có hai report/bộ bằng chứng cho **cùng một lỗ hổng** → chỉ xuất một report, không giải thích quá trình merge:

- Description hợp nhất thông tin không mâu thuẫn; ưu tiên endpoint, parameter, payload và bằng chứng cụ thể hơn.
- Reproduce chọn nguyên **một luồng đầy đủ nhất**; không trộn hai chuỗi thao tác.
- Impact giữ 2-3 ý, Solution giữ 3-5 bullet hành động sát thực tế nhất kèm khối `Thông tin tham khảo`, không nối toàn bộ hai bản.
- Mâu thuẫn payload/ảnh/CVE giữa hai bản → quay lại Verification Gate.
- Hai khối thực chất là **hai lỗ hổng khác nhau** → không trộn root cause; người dùng không yêu cầu nhiều report thì chọn lỗi có bằng chứng mạnh hơn, chỉ tạo nhiều report khi được yêu cầu rõ.

## Formatting

- **Dấu gạch ngang**: chỉ dùng dấu nối thường `-` làm dấu phân tách trong văn xuôi và trong danh sách. Không dùng em dash `—` hay en dash `–` (dấu gạch dài của AI) ở bất kỳ đâu trong báo cáo, kể cả khoảng số (viết `2-4 bullet`, `60-120 ký tự`). **Ngoại lệ duy nhất:** dấu `–` ngăn giữa mã định danh và tên đầy đủ trong khối `Thông tin tham khảo` ở cuối Solution.
- **Dấu mũi tên `→`**: không dùng ở bất kỳ phần nào của báo cáo (tiêu đề, Description, Impact, Reproduce, Solution), nối ý bằng văn xuôi. **Ngoại lệ duy nhất:** bảng encode ký tự trong Solution mặc định của Stored XSS (`&` → `&amp;`...).
- **Không dòng trống** giữa các đoạn trong cùng một phần. **Ngoại lệ duy nhất:** dòng trống ngay sau nhãn `Thông tin tham khảo:` ở cuối Solution.
- Khối `Thông tin tham khảo` dùng dấu `*` cho từng dòng nguồn; mọi danh sách còn lại của báo cáo dùng `-`.
- Ảnh và codeblock con thụt lề 1 tab / 4 space so với dòng mô tả phía trên.
- URL/domain/IP trong inline code hoặc codeblock giữ nguyên text thô - không auto-link, không bọc `< >`.
- Giữ nguyên URL ảnh Markdown từ input, không sửa.
- Chuẩn hóa thuật ngữ trong văn xuôi: **`JavaScript`** (không `Javascript`/`javascript`), `JSON`, `XSS`, `SQL Injection`, `IDOR`, `API`, `URL`, `HTTP`, `Burp Suite`, `server-side`, `cơ sở dữ liệu`. **Không** sửa thuật ngữ bên trong HTTP request, payload, code snippet gốc - đó là bằng chứng.
- Stored XSS: bắt buộc tách rõ **Input** (vị trí chèn) và **Output** (vị trí hiển thị) cho từng chức năng; thiếu Output → `....`.

## Placeholder chuẩn

Mọi chỗ thiếu thông tin dạng text đều điền `....`: tên chức năng, API, tham số, role/quyền, ngữ cảnh nghiệp vụ, kết quả quan sát, số dòng code, impact trong tiêu đề, ảnh đoạn code lỗi trong Description của lỗi source code.
Thiếu ảnh cho một bước trong Reproduce thì dùng đúng một dạng: `[Chèn hình ảnh minh họa bước X]`, thụt lề 4 space như ảnh thật.
Không dùng chú thích trong ngoặc nhọn kiểu `<Cần bổ sung>` - ngoặc nhọn bị nuốt khi render Markdown nên chỗ trống biến mất và dễ bị bỏ sót lúc nộp báo cáo.

## Self-check trước khi trả lời

- [ ] Verification Gate đã pass? Nếu fail thì output **chỉ** là Confirmation Flow, chưa viết bất kỳ phần nào của báo cáo?
- [ ] Dòng `**Category:**` có path hợp lệ đọc từ `vulnerability_category.json` (không chứa `type`, không đuôi thừa khi `variant` rỗng) hoặc là `Other`, chốt sau khi đã tóm tắt root cause chứ không theo tên lỗi người dùng đặt?
- [ ] Payload, CVE, version, kết quả trong báo cáo khớp bằng chứng đã verify ở Gate?
- [ ] Tiêu đề đúng công thức `[Tên lỗ hổng] + [Vị trí] + [impact ngắn]`, phần Vị trí không chứa cả tên chức năng lẫn `(METHOD API)`?
- [ ] Từ 2 issue trở lên - đã gửi Danh sách tiêu đề và được duyệt chưa (trừ khi người dùng bỏ bước duyệt)? Báo cáo có dùng nguyên văn tiêu đề đã duyệt không?
- [ ] Root cause có trong `references/title_templates.md` - tiêu đề đã dùng đúng khuôn chuẩn, chỉ thay slot chưa?
- [ ] Các issue cùng bản chất (cùng Category + root cause) có dùng chung một khuôn không - cùng chuỗi tên lỗ hổng, cùng dạng Vị trí, cùng từ nối, cùng cấu trúc impact? Issue mới có khớp khuôn đã duyệt trước đó trong hội thoại không?
- [ ] Phần impact trong tiêu đề (≤ 12 từ, một hậu quả cụ thể, không severity) đã có chưa - kể cả lỗi hệ thống/outdated/CVE? Chỉ lỗi nhiều chức năng/endpoint khác module mới bỏ impact (cùng module thì giữ); lỗi diện rộng bỏ Vị trí, giữ impact nếu nêu được?
- [ ] Description có ≤ 4 câu, không liệt kê lại toàn bộ bằng chứng không?
- [ ] Description có lọt dữ liệu của lần chạy PoC không (số lần lặp, tài khoản/mật khẩu thử, payload cụ thể, tên công cụ, kết quả từng bước)?
- [ ] Cùng một lỗi ở từ 2 API trở lên - Description đã dạng câu dẫn + list mỗi API một dòng chưa (không viết mỗi API một đoạn, không gộp vào một câu văn)? Cùng module thì tiêu đề giữ tên module + impact; khác module thì tiêu đề `tại một số chức năng của ứng dụng`, không impact?
- [ ] Tên chức năng, `[METHOD] [API]` và tham số ở Tiêu đề - Description - Reproduce có trùng khớp nhau không? Lỗi một chức năng có bị Description nói rộng hơn Reproduce (hoặc ngược lại) không?
- [ ] Chuẩn bị có gọn một dòng mỗi tài khoản không (trừ BAC/IDOR)?
- [ ] Chuẩn bị đã nêu **tên vai trò** chưa, hay vẫn viết "có quyền truy cập chức năng [tên chức năng]"?
- [ ] Solution có 3-5 bullet hành động, không trùng ý không? Đã bỏ hết bullet ghi log / giám sát / cảnh báo chưa?
- [ ] Solution đã kết thúc bằng khối `Thông tin tham khảo` chưa - đúng format `* [Mã] – [Tên]: [URL]`, có ít nhất một CWE và một nguồn OWASP đúng root cause, URL text thô, nằm trong codeblock Solution chứ không tách thành mục riêng?
- [ ] Lỗi outdated component/CVE - đã tra phiên bản mới nhất bằng web search và nêu số hiệu phiên bản khuyến nghị trong Solution chưa?
- [ ] Đúng 4 phần, đúng thứ tự, mỗi phần codeblock 4 backticks, không có mục thứ 5?
- [ ] Dòng tiêu đề `##`, dòng `**Category:**` và bốn heading `###` có đang nằm **ngoài** mọi codeblock không - output có bị bọc thêm một lớp ```` ```text ```` bao ngoài cùng không?
- [ ] Mỗi bullet Impact đủ hai vế (tài sản dữ liệu cụ thể + hậu quả nghiệp vụ), **hoặc** dừng ở hậu quả kỹ thuật trực tiếp khi không có căn cứ nghiệp vụ? Nối bằng văn xuôi, không còn dấu `→`, không dính cụm từ bị cấm?
- [ ] Impact có bullet nào kéo chuỗi 3-4 hậu quả bắc cầu, hoặc dùng `toàn bộ`/`mọi`/`toàn hệ thống` mà input chưa chứng minh không?
- [ ] Lỗi thuộc nhóm nghiêm trọng - Impact đã có tối thiểu 2 bullet, hai bullet nói hai hậu quả khác nhau chưa?
- [ ] Bước xác nhận khai thác đã có dòng `Kết quả: ... thay vì ...` với dấu hiệu kiểm chứng cụ thể chưa?
- [ ] Lỗi diện rộng - Description có bị viết bám theo phạm vi của Reproduce (một API/một chức năng đã PoC) không?
- [ ] Lỗi cấu hình - đã nói rõ phạm vi là một service hay tầng dùng chung toàn hệ thống chưa, và Impact có nằm gọn trong phạm vi đó không?
- [ ] Nếu đang dùng placeholder role/ngữ cảnh nghiệp vụ - đã hỏi người dùng một lần chưa?
- [ ] BAC/IDOR đã có ≥ 2 chủ thể và nêu rõ chênh lệch quyền chưa?
- [ ] Không có dòng trống thừa? Ảnh/codeblock con đã thụt lề?
- [ ] URL trong code không bị chuyển thành Markdown link?
- [ ] Stored XSS đã có Input và Output?
- [ ] Thuật ngữ đã chuẩn hóa (`JavaScript`…)?

## Tài liệu chi tiết

`SKILL.md` là **nguồn quy tắc gốc**. `references/knowledge.md` chỉ diễn giải chi tiết và cung cấp ví dụ; khi hai file mâu thuẫn, làm theo file này. Mỗi lần sửa quy tắc ở đây phải sửa đồng bộ section tương ứng trong knowledge.md (mỗi section ghi rõ mục gốc).

Đọc `references/knowledge.md` khi cần:
- Section 0 - giao thức hỏi lại đầy đủ, mẫu câu hỏi.
- Section 3 - toàn bộ ví dụ đúng/sai của tiêu đề; Section 3.3 - cách viết phần impact trong tiêu đề; Section 3.5 - ngoại lệ nhiều chức năng và diện rộng; Section 3.6 - khuôn tiêu đề cho issue cùng bản chất và quy trình duyệt danh sách tiêu đề.
- Section 5 - bảng xử lý thông tin thiếu, template 1 API vs nhiều API.
- Section 5.6 - quy tắc đồng nhất chức năng/API/tham số giữa các phần.
- Section 5.7 - lỗi cấu hình: cách chốt phạm vi ảnh hưởng và viết vào Description/Impact.
- Section 6/7 - template Stored XSS và Source Code.
- Section 8 - cấu trúc Reproduce đầy đủ; Section 8.2 - cách nêu vai trò ở phần Chuẩn bị; Section 8.6 - công thức và bảng kết quả tại bước xác nhận.
- Section 9 - quy trình 5 bước suy ngữ cảnh nghiệp vụ, bảng hậu quả theo loại ứng dụng, ví dụ đúng/sai; Section 9.3a - khi nào bắt buộc tối thiểu 2 bullet.
- Section 10 - cách dùng từng trường của `vuln.json`, Solution mặc định cho Stored XSS; Section 10.1a - quy trình tra phiên bản mới nhất cho lỗi outdated component/CVE; Section 10.1b - bảng tra CWE/OWASP cho khối Thông tin tham khảo.
- Section 11 - bảng thuật ngữ đầy đủ.

`references/title_templates.md` là bộ khuôn tiêu đề chuẩn theo loại lỗi (mục *Khuôn tiêu đề cho các issue cùng bản chất*); ví dụ tiêu đề trong `SKILL.md` và `knowledge.md` phải khớp khuôn trong file này, sửa khuôn thì sửa đồng bộ ví dụ.

`references/vulnerability_category.json` là nguồn duy nhất cho path của dòng `**Category:**` (xem mục *Category - phân loại theo taxonomy*). Lọc trước bằng lệnh python, chỉ đọc record cần, không đọc nguyên file.
