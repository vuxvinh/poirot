---
name: client-reverse
description: "Phân tích chữ ký yêu cầu và token chống bot khi trình duyệt/ứng dụng gửi được nhưng Burp hoặc script gửi lại bị từ chối. Bắt yêu cầu thật trước, kiểm tra khả năng gửi lại rồi mới tìm chỗ ghi chữ ký, hiểu đầu vào, khôi phục phần mã cần thiết và đối chiếu kết quả. Mục tiêu là kiểm thử được API được bảo vệ để tìm lỗi quyền hoặc logic, không coi việc hiểu thuật toán ký tự nó là một lỗ hổng."
---

# Phân tích chữ ký yêu cầu và token chống bot phía ứng dụng khách

Tình huống điển hình: ứng dụng hoạt động nhưng Burp Repeater trả `401 invalid signature` hoặc `403 bot detected`. Yêu cầu có thể chứa `sign`, `sig`, `X-Signature`, `_token`, `nonce`, `X-Acf-Sensor-Data` hoặc phần thân mã hóa do ứng dụng tính.

Chỉ cần khôi phục đủ để tái tạo một yêu cầu bên ngoài ứng dụng. Chữ ký giống khóa bảo vệ đường vào API; sau khi gửi được, mục tiêu kiểm thử là IDOR/BOLA, mass assignment hoặc logic nghiệp vụ. “Tôi đã hiểu thuật toán ký” không đủ làm báo cáo độc lập.

## Nguyên tắc: quan sát yêu cầu thật trước

1. Bắt yêu cầu bằng Burp/mitmproxy hoặc DevTools Network → Copy as cURL.
2. Gửi lại nguyên trạng. Nếu được chấp nhận, chưa cần phân tích thuật toán ký; chuyển sang kiểm tra API.
3. Gửi lại sau 5 phút. Nếu vẫn được, xem cửa sổ hiệu lực và khả năng phát lại.
4. Đổi một trường, giữ chữ ký. Nếu vẫn được thì chữ ký không bảo vệ trường đó; nếu bị từ chối mới cần tìm cách ký lại trường đã đổi.

Theo bản gốc, các bước này loại được khoảng một nửa giả định phải dịch ngược. Chữ ký bỏ qua nội dung, đường dẫn hoặc không hết hạn có thể là chính vấn đề cần chứng minh, như ví dụ CoinMate.

## Các giai đoạn và điều kiện chuyển bước

| Giai đoạn | Việc phải xác định | Khi nào chuyển tiếp? |
|---|---|---|
| locate — xác định vị trí | Dòng ghi trường chữ ký và dữ liệu đi vào nó. | Có thể lần ngược writer ← builder ← entry ← source. |
| recover — làm rõ phần mã bị che | Chỉ xử lý lớp webpack/wasm/JSVMP đang chặn việc hiểu hoặc gọi hàm. | Có hàm ký đọc được hoặc gọi được. |
| runtime — đối chiếu môi trường chạy | Vì sao trình duyệt và bản chạy cục bộ khác nhau. | Tái tạo được đầu ra như trình duyệt. |
| validation — chứng minh tương đương | So sánh các bước trung gian với đầu vào mới. | sign(input) khớp kết quả đã quan sát. |
| replay — gửi lại | Dựng yêu cầu ổn định bằng Burp/Python để thay đầu vào. | Kiểm thử được IDOR, quyền và logic ở API. |

Chọn bước theo bằng chứng kỹ thuật. Nhìn thấy chữ sign trong mã chưa chứng minh đã tìm được hàm đang chạy. Khi đổi giai đoạn, ghi điều đã chứng minh, câu hỏi còn mở và giả định bị loại bỏ; không biến suy đoán thành dữ kiện.

## Giai đoạn 1 — Lần ngược từ nơi ghi chữ ký

**Writer** là dòng cuối ghi chữ ký vào body/header/query/cookie/WebSocket. **Builder** là phép biến đổi như HMAC, MD5, AES, sắp xếp rồi nối chuỗi hoặc thứ tự JSON.stringify. **Entry** là thao tác UI, callback hoặc phản hồi kích hoạt chuỗi. **Source** là dữ liệu nguồn: phản hồi trước đó, localStorage, cookie, Date.now(), crypto.getRandomValues hoặc dữ liệu người dùng.

Các bước DevTools để tìm đúng nơi ghi:

```text
# 1. Đặt breakpoint XHR/fetch tại request đã ký.
DevTools → Sources → XHR/fetch Breakpoints → + → dán đường dẫn endpoint, ví dụ /api/order
   Thực hiện thao tác trên trang → chương trình dừng trong chuỗi hàm tạo yêu cầu
   → Đi NGƯỢC lên trong bảng Call Stack; khung hàm sửa header/body là nơi cần tìm

# 2. Tìm tên field trong bundle để tới đoạn tạo giá trị.
DevTools → Sources → Ctrl+Shift+F để tìm trong mọi script đã nạp
   Tìm các chuỗi: "sign"  "X-Signature"  ".sign ="  "headers["  "signature"
   Nhấn {} (pretty-print) để trình bày lại mã rút gọn, giúp đọc và xác định dòng dễ hơn

# 3. Dùng breakpoint DOM/event khi click kích hoạt request.
DevTools → Elements → nhấn chuột phải nút cần theo dõi → Break on → subtree modifications hoặc attribute modifications
```

Với body, quan sát JSON.stringify/submit/fetch cuối; với header, xem gán headers hoặc setRequestHeader; với cookie, xem document.cookie; với WebSocket, xem đối tượng ngay trước ws.send; với token chống bot, xem SDK init và hàm trả blob. Không giải rối toàn bộ mã trước khi chứng minh dòng đó chạy thật.

## Giai đoạn 2 — Chỉ làm rõ lớp mã đang cản trở

| Dạng mã | Cách tiếp cận tối thiểu |
|---|---|
| webpack bootstrap | Dừng trong module đích, đọc biến trong closure; không cần giải cả bundle. |
| Mảng chuỗi bị làm rối | In mảng giải mã hoặc đọc giá trị tại breakpoint. |
| Web Worker / postMessage | Dừng ở script worker, xác định cấu trúc dữ liệu trao đổi. |
| wasm | Quan sát ranh giới JavaScript↔wasm và ghi đầu vào/đầu ra. |
| JSVMP | Không mặc định phân tích cả máy ảo; quan sát đầu vào/đầu ra lúc chạy và coi hàm ký là hộp đen. |

Tác giả ước lượng cách dùng hàm có sẵn hiệu quả hơn giải biên dịch trong 90% tình huống. Thường cần biết bộ đầu vào và cách gọi hàm, không cần viết lại phép toán mật mã. Ví dụ tái sử dụng hàm của trang:

```javascript
// Tái sử dụng hàm ký có sẵn nếu lấy được tham chiếu trong phiên thử.
// Áp dụng khi trang đưa hàm ra ngoài hoặc có thể giữ reference tại breakpoint.
window.__sign = signFn;                 // Gán tham chiếu tại breakpoint bên trong hàm dựng chữ ký.
window.__sign({id: 999, ts: Date.now()})// → get a valid sig for ANY payload you want

// Hook để ghi cặp đầu vào/chữ ký thật mà ứng dụng tạo, thay vì tự đoán thuật toán.
(function(){
  const orig = CryptoSigner.prototype.sign;        // Điều chỉnh theo object và method thực tế.
  CryptoSigner.prototype.sign = function(...a){
    const out = orig.apply(this, a);
    console.log('SIGN', JSON.stringify(a), '=>', out);  // Lưu các cặp mẫu để đối chiếu ngoại tuyến.
    return out;
  };
})();
```

## Giai đoạn 3 — Phân loại đầu vào chữ ký

- `timestamp`/`ts` thay theo yêu cầu: tạo lại và kiểm tra thời hạn.
- `nonce`/`requestId` ngẫu nhiên theo yêu cầu: tạo mới, xem máy chủ có kiểm tra trùng không.
- `deviceId`/`uuid` thường ổn định trong phiên: lấy và giữ một giá trị.
- Body/path là các trường cần thay khi kiểm tra IDOR hoặc mass assignment; nếu chữ ký bao phủ chúng, phải ký lại sau khi đổi.
- `secret key`/`appSecret` là hằng số cần lấy từ ứng dụng nếu được ghi cứng; không coi nó giống trường tùy ý do người dùng nhập.

Tìm bí mật được ghi cứng trong bundle hoặc APK trước khi viết lại cơ chế phức tạp:

```bash
# Đọc JS để tìm nguồn key/secret đi vào hàm ký.
wget -q -r -l1 -A '*.js' -P /tmp/js/ "https://target.com" 2>/dev/null
grep -rnoE "appSecret|secretKey|signKey|HMAC|hmac|['\"][A-Za-z0-9+/]{24,}={0,2}['\"]" /tmp/js/ | head
# Đối chiếu thêm kết quả /secrets-hunt --js-bundle và loại dữ liệu mẫu.
```

Nếu bí mật chỉ ở máy chủ và không gọi được hàm ký, có thể chỉ gửi lại yêu cầu không đổi. Khi đó, kiểm tra chữ ký có bỏ qua path/body hoặc không hết hạn không. Nếu gọi được hàm ký của trang, ưu tiên dùng lại.

## Giai đoạn 4 — Chứng minh kết quả ký khớp ứng dụng

Kiểm tra bằng đầu vào mới. Đối chiếu body trước khi ký, bộ đầu vào, chuỗi trước hash, chữ ký, dữ liệu mã hóa, header và thay đổi cookie/storage. Hai nguyên nhân sai thường gặp là thứ tự khóa/khoảng trắng JSON và thứ tự nối các trường. So sánh chuỗi đầu vào trước hash thay vì chỉ so hai giá trị hash khác nhau.

```python
import hmac, hashlib, json, time

def sign(body: dict, ts: str, nonce: str, secret: bytes) -> str:
    # Tái hiện đúng canonicalization của JS: thứ tự, dấu phân cách và encoding.
    # Đọc đoạn builder để lấy quy tắc, không đoán.
    payload = json.dumps(body, separators=(',', ':'), sort_keys=False)  # JSON.stringify giữ thứ tự chèn; chỉ sort_keys=True nếu builder thật có sắp khóa.
    msg = f"{ts}{nonce}{payload}".encode()                            # Khớp đúng thứ tự nối chuỗi của JavaScript.
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()

# Dùng đầu vào bắt được từ browser để so chữ ký tự tính với chữ ký quan sát.
# Đối chiếu từng mốc: chuỗi body chuẩn hóa → các phần thông điệp → digest cuối.
assert sign(captured_body, captured_ts, captured_nonce, SECRET) == observed_sig
```

## Giai đoạn 5 — Dựng yêu cầu để kiểm thử API

Phải trả lời được: chữ ký được ghi ở đâu; đâu là hằng số; đâu là dữ liệu từ cookie/storage/yêu cầu trước/vòng đời; thứ tự điều hướng có ảnh hưởng không; và trường nào thay an toàn. Sau đó mới dùng mẫu Python:

```python
import requests, time, uuid

SECRET = b"extracted_from_bundle"          # Hoặc gọi hàm ký của trang qua cầu trình duyệt headless.
DEVICE = "pinned-session-device-id"

def signed_request(body):
    ts = str(int(time.time()*1000))
    nonce = uuid.uuid4().hex
    sig = sign(body, ts, nonce, SECRET)    # Hàm ký đã được kiểm chứng ở giai đoạn 4.
    return requests.post("https://target.com/api/order",
        json=body,
        headers={"X-Timestamp": ts, "X-Nonce": nonce, "X-Signature": sig,
                 "X-Device-Id": DEVICE})

# Sau khi tái hiện được ký request, mới đổi body để kiểm logic được bảo vệ.
for victim_id in range(1000, 1100):        # Đối chiếu quyền IDOR phía sau lớp chữ ký.
    r = signed_request({"orderId": victim_id})
    if r.status_code == 200 and "not authorized" not in r.text:
        print(f"IDOR: read order {victim_id}", r.json())
```

Nếu cần môi trường trình duyệt, có thể giữ trình duyệt headless và dùng cầu nối HTTP cục bộ để script gọi hàm sign của trang. Đây là tái sử dụng môi trường chạy, không cần tự viết lại thuật toán.

## Token chống bot

Akamai, DataDome, PerimeterX và cơ chế kiểu hCaptcha có thể tạo blob như `X-Acf-Sensor-Data`, `_px` hoặc cookie `datadome`. Hai hướng trong tài liệu:

- Lấy token hợp lệ từ phiên trình duyệt và gửi lại trong thời hạn ngắn để chứng minh endpoint kiểm thử được. Không cần tạo token số lượng lớn chỉ để chứng minh một lỗi.
- Dùng Selenium/Playwright tạo token rồi đưa cho script kiểm thử.

Phân tích đầy đủ SDK Akamai v3 hoặc PerimeterX có thể mất khoảng một tuần theo ví dụ gốc. Với một báo cáo, ưu tiên dùng lại token hoặc cầu nối trình duyệt. Nếu token không hết hạn, token của A dùng được cho B hoặc endpoint tương tự ở host khác không được bảo vệ, kiểm tra chính cấu hình đó. Xem thêm web2-recon về host cùng nhóm.

## Phát hiện nào đủ cơ sở để báo cáo?

| Kết quả | Đánh giá trong tài liệu |
|---|---|
| Chỉ hiểu thuật toán ký | N/A, chưa có lỗ hổng độc lập. |
| Yêu cầu ký gửi lại mãi không hết hạn | Low/Medium, cần chứng minh cửa sổ phát lại. |
| Chữ ký không bao phủ endpoint/body | Medium/High, giả mạo yêu cầu theo mẫu CoinMate. |
| Khóa HMAC ghi cứng trong JS/APK | Medium riêng lẻ; High/Critical khi nối đến tác động của API. |
| Gửi được đến API rồi chứng minh IDOR/BOLA/mass assignment | High/Critical tùy tác động; báo cáo lỗi API thực tế. |
| Token chống bot A dùng được cho B | Medium, ràng buộc token sai. |

## Chọn công cụ

Burp/mitmproxy/DevTools để bắt yêu cầu; XHR/fetch Breakpoints để dừng đúng lúc; pretty-print và Ctrl+Shift+F để đọc/tìm; console hook để ghi đầu vào/đầu ra; wget/grep hoặc `/secrets-hunt --js-bundle` để tìm bí mật; LinkFinder/jsluice để tìm endpoint; Python requests để gửi lại; Selenium/Playwright cho cầu nối. Với Android, dùng apktool/jadx rồi mới objection/Frida khi cần quan sát lúc chạy.

Không cần MCP đặc biệt. Với ứng dụng di động được phép kiểm thử, vẫn bắt lưu lượng trước; chỉ đọc APK sâu khi dữ liệu bị mã hóa hoặc không gửi lại được.

## Các ví dụ tham khảo

CoinMate: HMAC không bao phủ endpoint/body nên giả mạo được yêu cầu mà không biết đúng secret. Mẫu HMAC-SHA256 thiếu kiểm tra timestamp/nonce cho phép gửi lại sau nhiều giờ/ngày, không cần dịch ngược. Nghiên cứu PerimeterX iOS mất khoảng một tuần để tạo token, cho thấy công sức của hướng phân tích đầy đủ. Khóa HMAC ghi cứng trong Android cho phép ký yêu cầu tùy ý là mẫu cần tìm ở bước phân loại đầu vào.

Khi đã gửi được yêu cầu, chuyển sang IDOR, kiểm soát quyền, mass assignment và logic nghiệp vụ trong web2-vuln-classes; xác minh bằng bộ 7 câu hỏi trước khi báo cáo. Tham khảo thêm [quy trình chi tiết trên trình duyệt](references/browser-js-signing.md).
