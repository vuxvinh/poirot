---
name: web3-hunt-foundation
description: "Nền tảng bắt đầu một mục tiêu Web3: tư duy kiểm thử và tự bác bỏ giả thuyết, chấm ưu tiên, dựng môi trường, đọc audit, luồng tài sản và checklist recon."
---

# Nền tảng kiểm thử Web3

Đọc phần này trước khi đi sâu mã mục tiêu mới. Nguồn gộp nội dung từ các chương cũ 01-mindset, 02-recon-setup và 20-chain-complete.

## 1. Tư duy: hành động và hậu quả cụ thể

Hỏi “người có quyền ban đầu như vậy có thể gọi gì, làm mất/khóa/sửa tài sản nào và kết thúc với kết quả gì?”. Đừng chỉ tìm tên mẫu lỗ hổng. Kiểm thử hợp đồng cần gắn đường gọi với luồng giá trị và điều kiện trên chain/fork.

### Mẫu kiểm tra mỗi finding

1. **Chuẩn bị:** cần ví, vốn, whitelist hay role nào?
2. **Gọi:** hàm/giao dịch chính xác, tham số và thứ tự.
3. **Kết quả:** tài sản/quyền/trạng thái cuối khác ban đầu ra sao?
4. **Chi phí:** gas, vốn, phí flash loan và chi phí khác.
5. **Khả năng ngăn/đảo:** cơ chế nào có thể chặn hoặc khôi phục?
6. **Lợi ích ròng:** thu X, tốn Y, tác động có thực tế không?

Không điền được bước gọi và kết quả thì mới là giả thuyết, chưa nên viết như finding đã xác nhận. Tác động hợp lệ có thể là khóa tài sản/gây thiệt hại mà không tạo lãi cho người tấn công; phải theo định nghĩa chương trình.

### Mười câu hỏi cho mỗi hàm external

amount=0 có qua im lặng? Gọi hai lần cùng block thì sao? Gọi trước initialize? Bị frontrun? External call thất bại có cập nhật nửa trạng thái? Token fee-on-transfer làm lượng nhận khác lượng gửi? Truyền address(0)/hợp đồng có callback? Truyền type(uint256).max? Flash loan đổi điều kiện vốn thế nào? Và **hàm cùng nhóm có bỏ check mà hàm này có không?**

Nguồn dẫn 19% Critical cho hướng cuối. Số liệu là động lực xem xét, không thay cho chứng minh.

### Sáu câu tự bác bỏ

Có check upstream chưa đọc? Hành vi đã được mô tả trong whitepaper/NatSpec? Cần admin mà người ngoài không đạt? Chi phí có làm đường tấn công không khả thi? Đã được audit ghi nhận/chấp nhận rủi ro và chương trình loại? Dữ liệu tưởng nhạy cảm thực ra đã công khai?

Nguồn khuyên loại sớm khi điều này phá giả thuyết. Cần xem từng câu trong bối cảnh: phí cao không tự phủ nhận mọi griefing, và “acknowledged” không tự cho phép báo lại nguyên lỗi.

### Quản lý thời gian và độ sâu

Sau 5 phút một hàm chưa có đường cụ thể, đưa xuống ưu tiên thấp và đọc nơi khác. Nguồn mô tả tỷ lệ 95% loại nhanh/5% đào sâu như cách làm tham khảo. Chọn một giao thức để hiểu 3–5 ngày thường giúp thấy quan hệ trạng thái hơn đọc lướt nhiều giao thức.

Sự không nhất quán giữa A có check và B thiếu check là nơi cần hỏi “cùng điều kiện bảo mật hay chủ đích khác?”. **Nó chưa tự là bằng chứng đầy đủ** dù nguồn dùng lối nhấn mạnh như vậy; report cần đường tới B, quyền/tác động và điều kiện thiết kế.

## 2. Chấm mục tiêu để quyết định công sức

| Tiêu chí | Điểm nguồn đặt | Cách xem |
|---|---|---|
| Thưởng tối đa ≥$50K | +2 | Trang chương trình |
| TVL>$1M | +2 | DeFiLlama |
| Mở dưới 30 ngày | +2 | Danh sách chương trình mới |
| Toán tùy biến AMM/vault/lending | +1 | Hợp đồng trong scope |
| Mã mới thay | +1 | git log --oneline -20 |
| Có audit trước để đọc | +1 | Trang chương trình/GitHub |
| Scope có hợp đồng | +1 | Policy |
| Loại giao thức bạn biết | +1 | Kinh nghiệm |
| Source công khai/verified | +1 | GitHub/Etherscan |

Nguồn gọi thang 10 nhưng cộng tối đa 12. Các ngưỡng là gợi ý chưa chuẩn hóa: dưới 4 bỏ; 4–5 chỉ cân nhắc khi không có lựa chọn tốt; 6–8 dành 1–3 ngày; từ 9 tới một tuần. Mục tiêu là chọn nơi phù hợp khả năng và công sức, không đo xác suất có lỗi chính xác.

## 3. Recon giao thức theo khung thời gian

Nguồn gọi “30 phút” nhưng cộng các mốc bước là xấp xỉ; điều chỉnh theo lượng tài liệu.

### Đọc chương trình, khoảng 5 phút

Ghi toàn địa chỉ contract/GitHub trong scope, loại trừ, Primacy of Impact có áp dụng không, thưởng từng mức và ngày mở. “Primacy of Impact” cần đọc đúng chính sách, không mặc nhiên hợp thức hóa mọi tài nguyên ngoài scope.

### Clone và setup, khoảng 5 phút

```bash
git clone <target-repo>
cd <target-repo>
git log --oneline -20       # Ưu tiên xem thay đổi gần đây vì có thể phát sinh lỗi mới
forge build                 # Mã phải biên dịch thành công; xử lý lỗi biên dịch trước
forge test                  # Ghi lại kiểm thử thất bại; đó có thể là dấu hiệu của lỗi đã biết
forge coverage              # Ưu tiên rà mã chưa được kiểm thử
```

### Đọc audit trước, khoảng 15 phút

Fixed: kiểm tra phiên bản/fix đã triển khai trước khi bỏ. Partially Fixed: xem đường còn lại. Acknowledged/Risk Accepted: nguồn vừa coi là dấu hiệu đã biết ở phần tự bác bỏ, vừa gợi ý nghiên cứu biến thể. Cách áp dụng hợp lý là **không báo lại nguyên lỗi đã loại**, chỉ điều tra tác động/nguyên nhân khác chưa được công nhận nếu policy cho phép. Tìm PDF từ repo, docs, trang chương trình hoặc truy vấn protocol audit report.

### Xác định nơi giá trị nằm, khoảng 2 phút

Mất deposit→withdraw và quyền transfer; mint quá mức→mọi đường mint và cap; khóa tiền→emergency/timelock/role; lấy reward→distributor/harvest. Đi ngược từ hậu quả tới hàm giữ điều kiện đó.

### Luồng tiền/kiến trúc, khoảng 3 phút

User gửi USDC qua deposit→vault→giao thức ngoài Aave/Compound/Uniswap; yield tích lũy→reward distributor→claim/harvest cho người dùng. Xem hợp đồng nào tập trung giá trị để ưu tiên.

Map total deposits/assets/shares, số dư từng user, accumulator/index/per-share/per-second, role owner/admin/governance/distributor, timestamp/epoch/cooldown và quan hệ gọi ngoài.

### Phân tích tĩnh, khoảng 5 phút

```bash
# Slither: nguồn ghi 93 detector ở thời điểm viết, dùng cho lượt phân tích nhanh.
slither . --exclude-low --filter-paths "test|lib|node_modules"
slither . --detect reentrancy-eth,unprotected-upgrade,arbitrary-send-eth

# Aderyn: triển khai Rust, tích hợp dự án Foundry theo nguồn.
aderyn . --output report.md

# Đọc kết quả và ghi nhận phát hiện HIGH/CRITICAL để kiểm chứng
# Công cụ chỉ tìm được một phần lỗi; vẫn cần rà soát thủ công phần logic nghiệp vụ.
```

## 4. Checklist trước đọc sâu

- [ ] Địa chỉ/name tất cả contract, scope/exclusion, thưởng, Primacy và ngày mở.
- [ ] Đọc các audit PDF, ghi status từng finding và nơi bắt đầu nghiên cứu biến thể được phép.
- [ ] Clone/build đúng; xem git log; forge coverage và đường chưa test; Slither/Aderyn để có danh sách cần xác minh.
- [ ] Vẽ dòng tài sản, nơi giá trị tích lũy, phụ thuộc Chainlink/Uniswap/Aave…; tìm mọi role và proxy/nâng cấp.
- [ ] Liệt kê external/public không-view; mint/burn; withdraw/emergency; upgrade/migrate; oracle; chữ ký/permit; mọi tương tác giữa contract.

## Bề mặt theo loại giao thức

| Loại | Hướng ưu tiên |
|---|---|
| DEX/AMM | Giá reserve/slot0, làm tròn một wei qua flash swap, slippage/sandwich, token thu phí |
| Lending | Định giá thế chấp/vay quá, thanh lý/nợ xấu/tự thanh lý, làm tròn lãi, flash loan bơm giá |
| Vault/yield | ERC4626 người gửi đầu tiên, donation từ balanceOf, strategy độc hại, thời điểm vào/ra nhận thưởng |
| Bridge | Message nonce/nullifier, chữ ký chainId, tập validator, reentrancy ở đích |
| Staking/restaking | Phân phối reward, slashing, role trống làm khóa chức năng, queue rút tiền có nhiều trường lệch |

## Khi cần đọc lại chương nào

Bắt đầu target: file này. Cần grep: 03. Có manh mối làm PoC: 04. Chuẩn bị gửi: 05. Mẫu nhóm lỗi: 02. Phương pháp nghiên cứu: 06. Case role: 07-case-study-role-misconfiguration.md. AI: 08. Các tên 05-triage-report/06-methodology/07-live-hunt-ern trong nguồn cũ tương ứng các file hiện tại ở mục lục.

→ ĐỌC TIẾP: [02-bug-classes.md](02-bug-classes.md)
