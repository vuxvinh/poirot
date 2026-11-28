---
name: web3-triage-report
description: "Cách tự kiểm chứng phát hiện trước khi gửi, viết báo cáo Immunefi và học từ 20 ví dụ lỗi trong nguồn. Giải thích phạm vi, điều kiện khai thác, hậu quả, PoC, mức độ nghiêm trọng và lý do báo cáo bị từ chối."
---

# Tự thẩm định lỗi, viết báo cáo và học từ ví dụ

Triage là quá trình xác định một phát hiện có thật, có thuộc phạm vi chương trình và có gây hậu quả như người báo cáo mô tả hay không. Hãy tự làm bước này trước khi gửi. Một dấu hiệu đáng ngờ chưa phải là lỗi hợp lệ; một lỗi hợp lệ cũng chưa chắc đạt mức Critical.

Các mức thưởng, số tiền sự cố và đánh giá ví dụ trong chương là nội dung bản gốc dẫn lại. Khi gửi báo cáo, quy định của chương trình cụ thể mới là căn cứ; bảng tham khảo bên dưới không thay thế quy định đó.

## Phần 1. Kiểm tra phát hiện trước khi viết báo cáo

### Bảy câu hỏi cần trả lời theo thứ tự

**1. Có mô tả được chuỗi thao tác khai thác cụ thể không?**

Ghi rõ trạng thái cần chuẩn bị, hàm gọi và tham số chính xác, trạng thái/tài sản nhận được sau đó, vốn phải có, gas và lợi nhuận sau chi phí. Nếu chưa chỉ được lời gọi nào tạo ra kết quả sai, tiếp tục xác minh hoặc loại giả thuyết; đừng viết báo cáo như thể đã chứng minh xong.

**2. Hậu quả có được chương trình chấp nhận không?**

Đọc mục `Impacts in Scope` trên trang chương trình. Phân biệt “hợp đồng có đoạn mã xấu” với “đoạn mã đó dẫn đến hậu quả nằm trong phạm vi”. Nguồn đưa các ví dụ sau:

| Hậu quả | Mức tham khảo trong nguồn |
|---|---|
| Trực tiếp lấy tiền người dùng, đóng băng tiền vĩnh viễn, mất khả năng thanh toán | Critical |
| Lấy/đóng băng vĩnh viễn lợi nhuận chưa nhận; đóng băng tiền tạm thời | High |
| Hợp đồng không hoạt động vì thiếu token; gây hại không cần có lãi cho người tấn công | Medium |
| Không trả được lợi suất đã hứa nhưng không làm mất giá trị tài sản | Low |

Nếu hậu quả nằm ngoài phạm vi thì dừng theo đuổi hướng gửi đó, trừ khi tìm được một hậu quả khác có bằng chứng và nằm trong phạm vi. Không tự đổi tên tác động để ép vào một mục được trả thưởng.

**3. Nguyên nhân có nằm trong tài sản/hợp đồng được phép kiểm tra không?**

Đối chiếu đúng địa chỉ đã triển khai, chain, phiên bản và commit. Nguồn khuyên loại lỗi chỉ nằm ở Aave, Uniswap, OpenZeppelin hoặc dependency bên ngoài. Cần hiểu đây là hướng dẫn kiểm tra phạm vi: lỗi tích hợp trong hợp đồng được phép vẫn có thể hợp lệ, còn lỗi riêng của dependency có thể nằm ngoài phạm vi tùy chương trình.

**4. Có cần quyền admin hoặc thao tác đặc biệt của admin không?**

“Admin vốn đã có quyền rút tiền” thường là rủi ro tập trung, không phải vượt quyền. “Admin phải đặt tham số sai thì người ngoài mới gây lỗi” thường yếu hơn một lỗi xảy ra trong cấu hình vận hành bình thường. Hãy tìm xem lỗi có kích hoạt mà không cần admin làm điều bất thường không và công khai mọi điều kiện cần. Nếu bắt đầu bằng cách tự cấp quyền trong test, phải giải thích quyền đó có thực tế hay chỉ là giả định của test.

**5. Đây có phải lỗi đã biết hoặc đã được chấp nhận rủi ro không?**

Đọc báo cáo audit, danh sách known issues và các nhãn `Risk Accepted`, `Acknowledged`, `Won't Fix`. Nếu cùng nguyên nhân và cùng đường tác động đã được công bố/chấp nhận thì thường không hợp lệ. Nếu mã mới kết hợp với lỗi cũ tạo một đường tấn công mới, phải chứng minh chính phần mới đó; không chỉ đổi cách diễn đạt báo cáo cũ.

**6. Chuỗi tấn công có khả thi về kinh tế không?**

Tính vốn, phí vay, phí giao dịch, trượt giá, gas, lợi nhuận và tổn hại. Ví dụ nguồn nêu: dust harvest chỉ tốn một đơn vị nhỏ nhất USDC cộng gas nhưng làm gián đoạn lợi nhuận của khoảng 81.000 USD TVL; ngược lại, phí rút 0,1% có thể lớn hơn lợi nhuận thu được từ việc pha loãng thưởng.

Với lỗi trộm tiền, lợi nhuận âm làm suy yếu kịch bản. Với griefing/DoS, người tấn công có thể chấp nhận mất tiền; cần so chi phí gây hại với mức thiệt hại và quy định chương trình, không loại máy móc chỉ vì không có lợi nhuận.

**7. Phát hiện đã công khai chưa?**

Kiểm tra báo cáo đã công bố, mạng xã hội, lịch sử submission nếu có và dữ liệu vốn đã hiện trên giao diện. Thông tin công khai không tự nhiên trở thành rò rỉ mới. Nếu lỗi đã công khai, xem quy tắc duplicate/known issue trước khi gửi.

### Tự ước lượng mức nghiêm trọng

Nguồn dùng công thức nội bộ `điểm = tác động × khả năng xảy ra × khả năng khai thác`, mỗi yếu tố từ 1 đến 3:

| Khả năng xảy ra / khai thác | Tác động 1: lộ thông tin | Tác động 2: một phần | Tác động 3: mất/khóa tiền |
|---|---|---|---|
| 1 / 1 | 1 — Thông tin | 2 — Thấp | 3 — Thấp |
| 2 / 2 | 4 — Trung bình | 8 — Cao | 12 — Cao |
| 3 / 3 | 9 — Cao | 18 — Nghiêm trọng | 27 — Nghiêm trọng |

Đây là cách ưu tiên của tài liệu, không phải thang chính thức chung của Immunefi. Nếu còn phân vân, chọn mức có bằng chứng đủ mạnh và giải thích giới hạn; đừng nâng mức dựa vào hậu quả chưa chứng minh.

### Mẫu ghi kịch bản tấn công

- **Giao thức và hợp đồng:** tên, chain, địa chỉ, hàm.
- **Điều kiện ban đầu:** trạng thái cần có, quyền cần có, cấu hình nào liên quan.
- **Chuỗi thao tác:** từng lời gọi cụ thể, tham số, điều xảy ra trong hợp đồng và thay đổi trạng thái.
- **Kết quả:** người gọi có thêm bao nhiêu token, ai bị mất bao nhiêu, chức năng nào dừng và trong bao lâu.
- **Chi phí:** vốn cần giữ/mượn, gas, phí, slippage.
- **Khả thi:** có hay không và vì sao; cách khôi phục có tồn tại không.

Nếu chưa điền được chuỗi thao tác và kết quả bằng giá trị cụ thể, phát hiện chưa sẵn sàng để nộp.

### Đọc báo cáo bằng góc nhìn người thẩm định

- [ ] Tiêu đề nói đúng hậu quả được chấp nhận.
- [ ] Có file, hàm, dòng/commit và địa chỉ triển khai liên quan.
- [ ] Giải thích được nguyên nhân, không chỉ nói “có lỗi”.
- [ ] Có bằng chứng đối chiếu khi phù hợp: hàm A kiểm tra X, hàm B không kiểm tra.
- [ ] PoC chạy được và assertion kiểm tra đúng hậu quả.
- [ ] Mức nghiêm trọng phản ánh hậu quả đã chứng minh.
- [ ] Đã kiểm tra lỗi đã biết.
- [ ] Đề xuất sửa xử lý nguyên nhân, nếu có thể đưa ra.

Các yếu tố nguồn gợi ý có thể làm hạ mức: phụ thuộc cấu hình admin cụ thể, ảnh hưởng rất ít người, cần hơn 24 giờ chuẩn bị, giao thức có thể phát hiện/ngăn trước khi mất tiền, hoặc chỉ mất lợi nhuận thay vì vốn gốc. Nguồn ghi “giảm một mức” cho từng yếu tố, nhưng thực tế không nên cộng/trừ mức máy móc; hãy áp dụng tiêu chuẩn chương trình. Giả thuyết chưa có đường khai thác thực tế thường chỉ là thông tin hoặc chưa đủ điều kiện báo cáo.

### Đọc đúng bảng hợp lệ/không hợp lệ

| Trường hợp nguồn nêu | Cách đánh giá dễ hiểu |
|---|---|
| `DISTRIBUTOR_ROLE` chưa từng cấp nên `claimFor()` không gọi được | Có thể hợp lệ nếu chức năng cần cho người dùng thật sự bị chặn; xem tác động và cơ chế khôi phục |
| `- 1` để lại một đơn vị nhỏ nhất mỗi lần harvest | Phải định lượng; thường tác động nhỏ, không tự thành lỗi nghiêm trọng |
| Chạy trước harvest đã được audit ghi nhận | Thường là lỗi đã biết |
| Admin có thể đặt phí 100% theo quyền thiết kế | Thường là rủi ro tập trung ngoài phạm vi |
| Dust harvest gây DoS nhưng cần admin cấu hình sai | Cần chứng minh điều kiện có xuất hiện khi vận hành bình thường |
| `ecrecover` trả 0 và vẫn được chấp nhận | Chỉ Critical nếu chuỗi xử lý thực sự dẫn đến lấy tiền/quyền tương ứng |
| Hợp đồng dùng giá tức thời | Là dấu hiệu; cần chứng minh thao túng được và gây thiệt hại |
| Thiếu tham số slippage | Cần chứng minh đường sandwich và thiệt hại trong cơ chế thật |
| Bật GraphQL introspection | Thường chưa đủ hậu quả nếu chỉ lộ schema |
| Thiếu HSTS | Nguồn coi thường bị từ chối; quy định và tác động thực tế mới quyết định |

Nguồn đặt mục tiêu hơn 70% submission hợp lệ và cho rằng nhiều báo cáo sai làm giảm độ tin cậy/ưu tiên. Hãy hiểu đây là lời khuyên về chất lượng trong nguồn, không phải cam kết về cách nền tảng hiện xếp hạng. Ba báo cáo đã xác minh hữu ích hơn mười báo cáo suy đoán.

## Phần 2. Viết báo cáo để người khác tái hiện được

### Sáu phần cốt lõi

1. **Tiêu đề:** tên hàm + nguyên nhân + hậu quả đã định lượng.
2. **Bằng chứng:** chỉ ra chỗ sai và đối chiếu với chỗ đúng nếu có.
3. **Đường tấn công:** các bước có hàm, tham số và điều kiện cụ thể.
4. **Tác động:** số token/tiền bị mất hoặc khóa, người bị ảnh hưởng, thời gian và khả năng phục hồi.
5. **PoC:** assertion và log chứng minh kết quả, không chỉ dòng “test passes”.
6. **Cách sửa:** thay đổi tối thiểu hợp lý để xử lý nguyên nhân; một dòng chỉ tốt khi thực sự đủ.

### Mẫu báo cáo đầy đủ — ví dụ `_performHarvest()`

#### Tiêu đề

`_performHarvest()` trong `Ern.sol` trừ cứng một đơn vị thưởng, có thể gây revert khi đầu ra swap bằng 0.

#### Tóm tắt

Hàm trừ `1` khỏi phần thưởng người dùng sau khi tính phí. Nếu không có cơ chế xử lý phần dư, mỗi lần harvest có thể để lại một đơn vị nhỏ nhất chưa được phân phối. Với `rewardReceived = 0`, phép trừ còn gây underflow và revert trong Solidity có kiểm tra tràn số. Cần chứng minh luồng swap thực tế có thể trả 0 và điều kiện harvest vẫn cho phép đi tới dòng này.

#### Chi tiết kỹ thuật

**Hợp đồng:** `Ern.sol`. **Hàm:** `_performHarvest()`. **Dòng nguồn minh họa:** 187. **Nhóm lỗi:** số học/thiếu xử lý trường hợp biên.

```solidity
uint256 protocolFee = (rewardReceived * harvestFee) / 10000;
uint256 userRewards = rewardReceived - protocolFee - 1;  // ← LỖI: ghi cứng -1
if (protocolFee > 0) REWARD_TOKEN.safeTransfer(owner(), protocolFee);
if (totalSharesSupply > 0) {
    cumulativeRewardPerShare += (userRewards * 1e18) / totalSharesSupply;
}
```

Nguồn đối chiếu `claimYield()` ở dòng 120 có xử lý số lượng bằng 0, còn đường harvest không xử lý phần dư. Khi viết báo cáo thật, cần dẫn đúng commit thay vì dùng số dòng của ví dụ. Theo mô tả nguồn, đơn vị bị trừ không được gửi cho người nhận phí, không được cộng vào `cumulativeRewardPerShare` và chưa thấy đường thu hồi.

#### Chuỗi tái hiện cần kiểm chứng

1. Kiểm tra cấu hình `minYieldAmount` và `harvestTimePeriod`. Nguồn nêu mức tối thiểu `1 * 10^6` (1 USDC) và chu kỳ mặc định 24 giờ.
2. Chờ điều kiện thời gian, tạo tình huống chỉ có 1 đơn vị nhỏ nhất aUSDC vượt `totalSupply`.
3. Xác nhận `canHarvest()` thật sự trả `true` ở trạng thái này.
4. Gọi `harvest(0)` với `minOut = 0`; theo dõi Aave rút 1 đơn vị nhỏ nhất USDC.
5. Xác minh lời gọi Uniswap thực sự đi qua và nhận 0 WBTC, thay vì revert trước đó hoặc bị kiểm tra tối thiểu ngăn lại.
6. Khi `rewardReceived = 0` và phí bằng 0, phép `0 - 0 - 1` underflow và giao dịch revert.
7. Kiểm tra lần thử tiếp theo: trạng thái có còn chặn harvest không, ai có thể khôi phục và bằng cách nào?

Lưu ý quan trọng: điều kiện tối thiểu 1 USDC và lượng lợi nhuận chỉ 1 đơn vị nhỏ nhất cần được giải thích bằng logic thật của `canHarvest()`; không được giả sử cả hai tự tương thích. Trong Solidity 0.8 mặc định, underflow **revert**, không lưu `type(uint256).max` như cách diễn đạt trong bản gốc. “Revert lần này” cũng chưa đủ chứng minh “bị khóa vĩnh viễn”.

#### Tác động và điều kiện

Nguồn lấy TVL ernUSDC 69.300 USD và ernUSDT 12.000 USD làm bối cảnh; tổng 81.300 USD không đồng nghĩa toàn bộ vốn gốc bị khóa. Phải chỉ rõ thứ bị chặn là lợi nhuận wBTC chưa nhận hay cả quyền rút vốn. Nếu owner có thể khôi phục, mô tả thời gian gián đoạn/cách can thiệp thay vì gọi là không thể phục hồi. Nguồn gợi ý High và nhóm đóng băng tạm thời; mức cuối cùng phụ thuộc bằng chứng và quy định.

#### PoC và kết quả

Đính kèm test Foundry chạy bằng `forge test -vvv`, block fork cố định, địa chỉ thật và log trước/sau. Ví dụ log mà nguồn muốn thấy gồm: `canHarvest: true`, `yieldAmount: 1`, điểm revert do underflow và trạng thái các lần harvest tiếp theo. Đây là **kết quả kỳ vọng của ví dụ**, không phải lần thử đã được chạy trong bản dịch.

#### Đề xuất sửa

Bỏ phép trừ không có lý do, sau khi kiểm tra mục đích thiết kế:

```solidity
// Trước:
uint256 userRewards = rewardReceived - protocolFee - 1;

// Sau:
uint256 userRewards = rewardReceived - protocolFee;
```

Hoặc xử lý trường hợp không nhận được thưởng:

```solidity
if (rewardReceived == 0) {
    lastHarvest = block.timestamp;
    return;
}
```

Hai hướng trên không đương nhiên tương đương: nhánh trả sớm có thể tránh revert nhưng vẫn để lại vấn đề phần dư ở lần nhận thưởng dương. Cần kiểm tra ý nghĩa cập nhật `lastHarvest`, phần thưởng nhỏ và sổ sách ở mọi nhánh.

#### Tham chiếu

Dẫn file/dòng/commit, địa chỉ triển khai, báo cáo audit có liên quan và giải thích điểm mới của phát hiện. Có thể ghi CWE-191 cho underflow khi phù hợp; nhãn CWE không thay thế phân tích tác động.

### Đặt tiêu đề và chọn tác động

Cấu trúc dễ đọc: **[nguyên nhân] trong [hàm] cho phép [ai] gây [hậu quả]**. Ví dụ:

- Thiếu phân quyền ở `setPassword()` cho phép người bất kỳ đổi mật khẩu được lưu.
- Gọi lại `refund()` trước khi cập nhật số dư cho phép rút ETH nhiều lần.
- Giá tức thời ở `getPrice()` cho phép vốn vay tức thời làm lệch tỷ giá.
- Phép trừ cứng ở `_performHarvest()` gây revert khi đầu ra Uniswap bằng 0.

Các khoảng thưởng nguồn dùng để tham khảo, không bảo đảm khoản chi trả:

| Hậu quả | Mức nguồn gợi ý | Khoảng tiền nguồn dẫn |
|---|---|---|
| Lấy trực tiếp tiền người dùng; khóa tiền vĩnh viễn; mất khả năng thanh toán | Critical | 50.000–10 triệu USD |
| Lấy/khóa vĩnh viễn lợi nhuận chưa nhận | High | 10.000–100.000 USD |
| Khóa tiền tạm thời trên một giờ | High | 5.000–50.000 USD |
| Không vận hành vì thiếu token; griefing | Medium | 2.000–10.000 USD |
| Không đạt lợi suất hứa hẹn nhưng không mất giá trị vốn | Low | 500–2.000 USD |

### PoC cần chứng minh điều gì?

Nguồn ưu tiên test Foundry trên fork mainnet ở block cố định, dùng địa chỉ đã triển khai, có số token/giá trị trước và sau, tái hiện bằng một lệnh. Đây là cách tốt để chứng minh vấn đề deployment thực tế. Với cuộc thi hoặc chương trình chấp nhận test cục bộ, mocks/unit test vẫn có thể phù hợp; yêu cầu thật do chương trình quyết định.

PoC yếu thường chỉ có dòng PASS, không có assertion đáng kể, không biên dịch, dùng nhầm địa chỉ, dựng trạng thái không thể xảy ra hoặc không định lượng tác động. Nếu quy đổi USD, ghi giá và thời điểm sử dụng; số token chính xác vẫn cần giữ.

Các lý do dễ bị từ chối: hậu quả mơ hồ; không chỉ được nguyên nhân; PoC không chạy; nâng quá mức; bỏ qua lỗi đã biết; che điều kiện admin; chia nhiều báo cáo cho cùng một nguyên nhân. Đề xuất sửa hữu ích khi cho thấy đã hiểu nguyên nhân, nhưng không phải mọi chương trình đều bắt buộc có bản vá.

Người thẩm định cần bằng chứng có thể kiểm tra nhanh: “A có guard, B thiếu và đây là đường gọi gây thiệt hại” thuyết phục hơn nhận xét chung. Số liệu như 69.300 USD bị ảnh hưởng, chi phí một đơn vị USDC cộng gas và thời gian phục hồi giúp họ đánh giá, miễn là các số đó thật sự được chứng minh.

## Phần 3. Hai mươi ví dụ để học cách đọc mã

Nguồn gọi đây là 20 ví dụ từ báo cáo được trả thưởng; không phải mục nào cũng ghi tiền thưởng hoặc đủ chi tiết để tự tái hiện. Các mô tả dưới đây giữ bài học của nguồn, đồng thời chỉ rõ bước suy luận vẫn cần kiểm chứng.

### 1. Wormhole — khởi tạo implementation UUPS; nguồn dẫn thưởng 10 triệu USD

Nguồn mô tả implementation thiếu khóa khởi tạo, người ngoài gọi `initialize()` để nhận quyền guardian rồi đi tới thao tác nâng cấp nguy hiểm. Bài học là kiểm tra trực tiếp implementation bên cạnh proxy. Khi tái hiện phải xác định đúng phiên bản UUPS, nơi lưu quyền và đường delegatecall/nâng cấp: chiếm owner của implementation không tự động đồng nghĩa chiếm owner trong storage của proxy. Việc tìm địa chỉ implementation cũng phụ thuộc proxy, không phải proxy nào cũng có hàm public `implementation()`.

```bash
grep -rn "function initialize\b" contracts/ -A3
grep -rn "_disableInitializers()" contracts/
# Nếu initialize trên hợp đồng triển khai không được bảo vệ, cần kiểm tra ảnh hưởng; có thể nghiêm trọng tùy thiết kế
```

### 2. ZeroLend — token tồn tại khác với token thuộc về người gọi

`split()` dùng `_requireOwned(tokenId)`; helper này chỉ xác nhận token tồn tại, không xác nhận `msg.sender` được phép quản lý. Nguồn mô tả thử `split(victimTokenId, 1)`. Cách học: mở định nghĩa helper, đọc điều kiện thật, theo kết quả split tới quyền sở hữu và tài sản. Đừng suy quyền kiểm tra từ tên hàm.

```bash
grep -rn "_requireOwned\|ownerOf\b" contracts/ -B5 -A5
# Đọc mã triển khai: kiểm tra msg.sender == owner hay chỉ kiểm tra owner có tồn tại?
```

### 3. Alchemix — `poke()` thiếu giới hạn mỗi epoch

`vote()` và `reset()` có `onlyNewEpoch(tokenId)` nhưng `poke()` không có. Theo nguồn, gọi poke nhiều lần trong cùng kỳ tạo FLUX không đúng. So sánh các hàm cùng họ giúp tìm chỗ lệch; sau đó vẫn phải chứng minh poke cần giới hạn như hai hàm còn lại và lần gọi lặp thật sự tăng quyền nhận token.

```bash
grep -rn "function vote\|function poke\|function reset" contracts/ -A2
# Đối chiếu các hàm: có cùng tập modifier bảo vệ không?
```

### 4. Yeet — thưởng ảo sau `startUnstake()`

`startUnstake()` giảm `totalSupply` trong khi tài sản chưa rời `balanceOf(this)`. `harvest()` lấy hiệu hai số làm lợi nhuận, nên phần gốc đang chờ rút bị nhầm là thưởng. Hãy ghi bảng số dư/tổng cung trước và sau từng bước, rồi kiểm tra phần chênh có thực sự phân phối được hay không.

```bash
grep -rn "balanceOf(address(this)).*-.*total\|total.*-.*balanceOf(address(this))" contracts/
# Sau đó kiểm tra totalSupply có thay đổi trong khi balanceOf chưa đổi không
```

### 5. Folks Finance — ghi thêm phần tử khi số lượng bằng 0

Nguồn mô tả `increaseCollateral()` thêm pool vào `colPools` mà chưa loại trường hợp số lượng bằng 0. Lặp năm lần tạo năm mục của cùng pool và `getLoanLiquidity` đếm tài sản nhiều lần. Cần kiểm tra thêm chống trùng, đường revert và cách vòng lặp tính tổng. Nếu `require(amount > 0)` xảy ra sau push nhưng revert toàn giao dịch thì push cũng bị hoàn tác; chỉ thứ tự nhìn thấy trong mã chưa đủ chứng minh lỗi.

```bash
grep -rn "\.push(" contracts/ -B5
# TRƯỚC khi thêm vào mảng, có require(amount > 0) hoặc if (amount == 0) return; không?
```

### 6. VeChain Stargate — bỏ sót trường hợp bằng nhau

Điều kiện `endPeriod > nextClaimablePeriod` khiến trạng thái bằng nhau rơi vào nhánh nhận thưởng còn hoạt động theo mô tả nguồn. Người đã thoát vẫn có thể nhận tiếp. Bài học: thử đúng mốc, theo dõi tiến độ claim và điều kiện kết thúc, chứng minh có thể lặp và lượng rút được thay vì chỉ nêu dấu so sánh sai.

```bash
grep -rn "endPeriod\|exitPeriod\|lastPeriod" contracts/ | grep "[<>][^=]"
# Với phép so sánh nghiêm ngặt tại mốc period/epoch, thử cả trường hợp bằng nhau
```

### 7. Flare FAssets — điều kiện luôn đúng trong xác minh proof

`require(sourceAddressesRoot == sourceAddressesRoot)` không đối chiếu proof với giá trị tin cậy nào. Nguồn cho rằng kiểm tra proof không thanh toán bị vượt qua. Hãy kiểm tra các lớp xác minh khác và hậu quả sau bước này; một phép tự so sánh là dấu hiệu mạnh nhưng mức nghiêm trọng phụ thuộc nó đang bảo vệ điều gì.

```bash
grep -rn "require\|assert" contracts/ | python3 -c "
import sys, re
for l in sys.stdin:
    if re.search(r'\b(\w{4,})\b.*==.*\b\1\b', l):
        print(l.strip())
"
```

### 8. Aurora — delegatecall tới precompile; nguồn dẫn 6 triệu USD

Precompile là chức năng đặc biệt được chain triển khai ở một số địa chỉ, không phải hợp đồng Solidity thông thường. Nguồn mô tả `delegatecall` làm khoản chuyển ETH sang NEAR được ghi vào bối cảnh số dư sai, còn số dư người gọi không giảm tương ứng. Bài học là kiểm tra semantics của precompile, gas và storage trên EVM tùy biến. Đây là hướng nghiên cứu cho chain có mở rộng riêng, không có nghĩa mọi EVM-Cosmos/Substrate đều có cùng lỗi.

### 9. Polygon MRC20 — chữ ký lỗi và kiểm tra số dư; nguồn dẫn 2,2 triệu USD

Nguồn mô tả `transferWithSig()` thiếu kiểm tra số dư và không loại `address(0)` khi `ecrecover` thất bại, dẫn tới trạng thái phát hành token không hợp lệ. Thử chữ ký sai là cần thiết, nhưng chỉ nhận `address(0)` chưa đủ kết luận mint được: phải theo địa chỉ đó vào toàn bộ logic chuyển, kiểm tra số dư và thay đổi tổng cung.

```bash
grep -rn "ecrecover\|ECDSA\.recover" contracts/ -A5
# Có so sánh giá trị trả về với address(0) không?
# Có kiểm tra số dư của from trước khi chuyển không?
```

### 10. Evmos — yêu cầu cấu hình trong tài liệu; nguồn dẫn 150.000 USD

Nguồn đối chiếu tài liệu Cosmos SDK với `BlockedAddrs` trong `app.go`, thấy tài khoản module cần chặn chưa có trong danh sách. Chuyển token tới đó gây sai trạng thái và dừng chain theo mô tả. Bài học: đọc yêu cầu của đúng phiên bản framework, rồi tìm nơi mã cấu hình thực tế không thực hiện yêu cầu đó. Tương tự có thể áp dụng khi đọc Anchor hoặc Move, nhưng cần kiểm chứng tác động riêng.

### 11. Plume — allowance còn dư sau swap một phần

Wrapper gọi `safeApprove(router, amountIn)`, swap chỉ tiêu thụ một phần, lần gọi sau gặp allowance khác 0 và revert trong cách dùng thư viện được nguồn mô tả. Kiểm tra cả cơ chế hoàn tiền và đường cứu token trước khi kết luận tài sản khóa vĩnh viễn. Cách sửa phụ thuộc thư viện/token: quản lý allowance có chủ đích, đặt về 0 khi cần hoặc dùng helper phù hợp, không mặc định một thao tác cleanup áp dụng cho mọi triển khai.

```bash
grep -rn "safeApprove\b" contracts/ -A8
# Có dọn mức cấp phép bằng safeApprove(spender, 0) sau hoán đổi không?
```

### 12. Raydium — tài khoản bổ sung chưa được xác thực; nguồn dẫn 505.000 USD

Trong `increase_liquidity.rs`, nguồn mô tả `remaining_accounts[0]` bị coi là `TickArrayBitmapExtension` mà chưa xác thực đủ. Tài khoản tùy ý làm sai tick bitmap. Trên Solana cần kiểm tra owner program, discriminator/kiểu dữ liệu, PDA, địa chỉ và quan hệ với pool. Chọn đúng các kiểm tra theo loại account; chỉ một thuộc tính bất kỳ không bảo đảm đủ.

```bash
grep -rn "remaining_accounts\[" src/ --include="*.rs" -A5
# Có ràng buộc AccountInfo, kiểm tra owner và discriminator không?
```

### 13. Shardeum — đếm nhiều chữ ký của cùng validator

`validSignatures++` tăng theo từng chữ ký mà không loại người ký trùng. Nguồn mô tả một validator chèn chữ ký của mình 100 lần để đạt ngưỡng 66%. Cần đếm người ký hợp lệ duy nhất (hoặc trọng số theo quy tắc consensus), không đếm số phần tử raw. Mẫu `seen.has(signer)` chỉ có ý nghĩa sau khi xác thực danh tính và tư cách validator.

```bash
grep -rn "validSignatures++\|signatureCount++" src/ -B5
# Có loại người ký trùng theo mẫu if (seen.has(signer)) continue; seen.add(signer) không?
```

### 14. DFX Finance — làm tròn với token có 2 decimals; nguồn dẫn 100.000 USD

Nguồn dùng EURS để chỉ ra chuyển đổi đơn vị có thể làm `viewRawAmount(1)` thành 0 trong khi vẫn phát hành LP share dương. Ở đây “1 wei EURS” trong cách gọi của nguồn nên hiểu là một đơn vị nhỏ nhất của token, không phải ETH wei. Kiểm tra số lượng gần 0 với token 2/4/6 decimals và đối chiếu tài sản thực chuyển với share nhận được.

```bash
grep -rn "\.decimals()\|EURS\|2.*decimal\|decimals.*2\b" contracts/
# Với token có decimals không thông dụng, kiểm tra các giá trị rất gần 0
```

### 15. Alchemix V3 — nhánh nhanh bỏ ba cập nhật

`claimRedemption()` chuyển tiền, đốt NFT và return sớm nếu Transmuter đã đủ tiền. Nhánh còn lại sửa `cumulativeEarmarked`, `_redemptionWeight` và `totalDebt`. Theo nguồn, nhánh nhanh bỏ cả ba, tạo nợ ảo và tài sản bảo đảm mắc kẹt. Hãy lập bảng thay đổi trạng thái cho cả hai nhánh, không chỉ kiểm tra việc chuyển tiền thành công.

```bash
grep -rn "if.*sufficient\|fast.*path\|return\b" contracts/ -B3 -A10
# Với mỗi nhánh thoát sớm, tìm cập nhật có trong luồng bình thường nhưng bị bỏ qua tại đây
```

### 16. Belt Finance — tỷ giá share dùng giá trị tạm thời; nguồn dẫn 1,05 triệu USD

Nguồn mô tả `pricePerFullShare` chứa giá trị có thể tăng tạm trước khi quyết toán. Vốn vay làm tăng giá trị đó rồi một đường khác dùng tỷ giá bị nâng để nhận lợi ích. Kiểm tra liệu một giao dịch có thể thay đổi rồi đọc tỷ giá trước khi ổn định không, ai dùng tỷ giá ấy và có thu được lợi nhuận sau hoàn trả không. Chỉ đọc/ghi tỷ giá trong cùng giao dịch chưa tự là lỗi.

### 17. Belong — người gửi đầu tiên làm tăng giá share

Nguồn mô tả `convertToShares` thiếu offset ảo: gửi cực nhỏ, tặng thêm tài sản, người đến sau nhận share bị làm tròn xuống 0. Cần tính đúng decimals, chi phí donation và đường rút. Không thấy offset là đầu mối, nhưng triển khai có thể dùng biện pháp khác như seed thanh khoản, minimum hoặc accounting riêng.

```bash
grep -rn "convertToShares\|_convertToShares" contracts/ -A5
# Có phần bù như totalSupply() + 10**decimalsOffset() hoặc totalAssets() + 1 không?
```

### 18. Paradex — diễn giải số tiền trong trường hữu hạn

Nguồn gọi đây là “truyền số âm vào `felt252`” của `account_transfer_partial()` và mô tả phép trừ khoản âm làm tăng số dư. Nói chính xác hơn, `felt252` là phần tử của trường hữu hạn, không phải số nguyên có dấu thông thường; lỗi phụ thuộc cách mã diễn giải, so sánh và quy đổi phần tử đó thành số tiền. Bài học là kiểm tra miền giá trị và conversion, không áp dụng máy móc một điều kiện `amount > 0` rồi coi đã đủ an toàn.

### 19. Anvil Protocol — ép số lớn xuống `uint16`

Kết quả `(bigValue * 10_000) / collateral` bị ép sang `uint16` mà không kiểm tra miền. Giá trị 65.537 trở thành 1 khi bị cắt còn 16 bit, khiến điều kiện hệ số bảo đảm sai. Nguồn mô tả gửi 0,003 USD nhưng phát hành LOC trị giá 10.000 USD. Hãy tìm cast thu hẹp rồi dựng đầu vào vừa vượt giới hạn: `uint16` tối đa 65.535. Xem kết quả bị cắt có tham gia kiểm tra quyền/tài sản hay không.

```bash
grep -rn "uint16(\|uint8(\|as u16\|as u8" contracts/ src/
# Có kiểm tra phạm vi trước khi ép xuống kiểu số nhỏ hơn không?
```

### 20. ResupplyFi — vault gần rỗng dù đã có share ảo; nguồn nêu 1,8 triệu USD

Nguồn mô tả offset còn quá nhỏ trong trạng thái chỉ một share và tài sản rất thấp, nên tỷ giá vẫn bị thao túng theo cách có lợi. Bài học: không dừng ở việc “đã có virtual shares”; thử trạng thái gần rỗng và tính chi phí/lợi ích với đúng tham số. Tiêu đề nguồn gắn 1,8 triệu USD nhưng không giải thích rõ trong đoạn này là khoản thưởng hay thiệt hại, nên không suy diễn thêm.

## Ba kiểu giả định sai lặp đi lặp lại

**A. Tưởng nhánh nào cũng chạy bước cập nhật chung.** Early return, nhánh nhanh hoặc điều kiện đặc biệt có thể bỏ bước. So sánh mọi nhánh và giữ các quan hệ sổ sách đúng; ví dụ Alchemix V3 và Yeet.

**B. Tưởng một kiểm tra có ý nghĩa khác với mã thật.** Tồn tại không phải sở hữu, `>` không bao gồm bằng nhau, có modifier ở hai hàm không có nghĩa hàm thứ ba cũng được bảo vệ. Đọc định nghĩa và thử điều kiện biên; ví dụ ZeroLend, VeChain và Alchemix poke.

**C. Tưởng một đầu vào/trạng thái không bao giờ xuất hiện.** Chữ ký sai có thể trả địa chỉ 0, kiểu số đặc thù có miền giá trị khác trực giác, người dùng có thể gọi hàm nhiều lần. Biến giả định thành test với điều kiện thực tế; ví dụ Polygon, Paradex và Alchemix.

Tiếp theo: [Nghiên cứu và xây dựng phương pháp](06-methodology-research.md).
