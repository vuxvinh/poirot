---
description: "Rà hợp đồng theo mười nhóm: kế toán lệch trạng thái, quyền, đường xử lý thiếu, biên, oracle, ERC4626, reentrancy, flash loan, replay chữ ký và proxy. Có bước chọn mục tiêu và mẫu PoC Foundry. Cú pháp: /web3-audit <contract.sol>."
---

# /web3-audit

Audit hợp đồng bằng mười nhóm câu hỏi để tìm sự khác biệt giữa bất biến thiết kế và hành vi mã. Sau khi xác nhận nguyên nhân, tạo test Foundry chứng minh tác động.

## Cách dùng

```
/web3-audit VulnerableContract.sol
/web3-audit https://github.com/protocol/contracts
/web3-audit [paste contract code]
```

## Bước 0: Chọn mục tiêu trước khi đọc sâu

Nguồn ưu tiên bỏ mục tiêu TVL dưới $500K; giao thức đơn giản đã có hai audit lớn; dưới 500 dòng với một luồng ít tương tác; hoặc `min(10% × TVL, program_cap)` dưới $10K. Đây là cách cân đối công sức/khả năng thưởng, không phải đánh giá chắc chắn không có lỗi.

Bảng nguồn gọi thang 10 và yêu cầu từ 6 điểm: TVL trên $10M +2; thưởng Critical từ $50K +2; phiên bản hiện tại chưa có audit lớn +2; deploy chưa quá 30 ngày +1; loại giao thức quen +1; có proxy nâng cấp +1. Tổng các mục thực tế là 9, nên hiểu đây là gợi ý ưu tiên chưa chuẩn hóa. So thời gian dự kiến với giá trị nghiên cứu/thưởng theo chương trình.

## 1. Kế toán và trạng thái không đồng bộ

Nguồn dẫn 28% Critical cho nhóm này như thống kê tham khảo.

```bash
# Tìm biến ghi sổ tài sản/nghĩa vụ.
grep -rn "totalSupply\|totalShares\|totalAssets\|totalDebt\|cumulativeReward" contracts/

# Tìm mọi return sớm trong hàm quan trọng.
grep -rn "\breturn\b" contracts/ -B3 | grep -B3 "if\b"
```

Ở mỗi early return trong claim/redeem/withdraw, liệt kê biến được cập nhật ở đường bình thường rồi đối chiếu đường trả sớm. Nếu A đổi mà B liên quan không đổi, hãy kiểm tra bất biến kế toán bị phá thế nào.

## 2. Quyền truy cập

Nguồn dẫn 19% Critical.

```bash
# So các hàm cùng họ: có cùng bộ modifier cần thiết không?
grep -rn "function vote\|function poke\|function reset\|function update\|function claim\|function harvest" contracts/ -A2

# Phân biệt token tồn tại với quyền sở hữu/quyền gọi.
grep -rn "_requireOwned\|ownerOf\|_isApprovedOrOwner" contracts/ -B5

# Modifier dùng if mà không revert có thể im lặng bỏ qua thân hàm.
grep -rn "modifier\b" contracts/ -A8 | grep -B3 "if (" | grep -v "require\|revert"

# Proxy chưa được khởi tạo.
grep -rn "function initialize\b" contracts/ -A3
grep -rn "_disableInitializers()" contracts/
```

Các hàm cùng nhóm có modifier/điều kiện quyền tương đương không? Khác modifier chỉ là dấu hiệu; xác định chức năng nào lẽ ra cần cùng quyền.

## 3. Đường xử lý thiếu bước

Nguồn dẫn 17% Critical. So hàm A deposit/place/create với B withdraw/update/cancel: thay đổi trạng thái của A có bước đảo/thu hồi ở B không; chuyển token vào có hoàn lại đúng nơi không?

```bash
grep -rn "safeApprove\b" contracts/    # safeApprove có cần đặt allowance về 0 trước không?
grep -rn "delete\b" contracts/ -B5     # Có xóa trạng thái trước khi thao tác hoàn tất không?
grep -rn "function deposit\|function mint\|function withdraw\|function redeem" contracts/ -A10
```

## 4. Sai lệch biên một đơn vị

Nguồn dẫn 22% High. Với mọi `if (A > B)`, thử lý luận và test `A == B`; giới hạn đầu/cuối vòng lặp có đúng theo thiết kế không?

```bash
# So sánh tại điều kiện biên.
grep -rn "Period\|Epoch\|Deadline\|period\|epoch\|deadline" contracts/ -A3 | grep "[<>][^=]"

# Điều kiện thoát vòng lặp.
grep -rn "\bbreak\b" contracts/ -B10

# Giới hạn chỉ số mảng.
grep -rn "\.length\s*-\s*1\|i\s*<=\s*.*\.length\b" contracts/
```

## 5. Oracle và giá

```bash
# Thiếu kiểm tra dữ liệu giá đã cũ.
grep -rn "latestRoundData" contracts/ -A5 | grep -v "updatedAt\|timestamp"

# Khoảng tin cậy giá Pyth.
grep -rn "getPriceUnsafe\|getPrice\b" contracts/ -A8 | grep -v "conf\|confidence"

# Cửa sổ TWAP, giá trung bình theo thời gian.
grep -rn "secondsAgo\|TWAP\|cardinality" contracts/ -A5
```

Có giới hạn giá cũ như `require(block.timestamp - updatedAt <= MAX_AGE)` không; có kiểm tra confidence Pyth như ví dụ `require(conf * 10 <= price)` không; cửa sổ TWAP có đủ dài cho thị trường không (nguồn gợi ý trên 1800 giây/30 phút)? Ngưỡng phải phù hợp đơn vị/định dạng và mô hình từng giao thức.

## 6. Vault ERC4626

```bash
grep -rn "function deposit\|function mint\|function withdraw\|function redeem" contracts/ -A10
grep -rn "function transfer\|function transferFrom" contracts/ -A15
```

mint và deposit có kiểm tra tương đương không; transfer share có chuyển bản ghi lock cần thiết không; có virtual share qua _decimalsOffset hoặc phòng vệ phù hợp trước người gửi đầu tiên không?

## 7. Reentrancy

```bash
# Cập nhật trạng thái sau tương tác ngoài.
grep -rn "\.call{value\|safeTransfer\|transfer(" contracts/ -B10 | grep -v "require\|revert"

# Thiếu nonReentrant; vẫn cần chứng minh có đường gọi lại gây hại.
grep -rn "function withdraw\|function redeem\|function claim" contracts/ -A2 | grep -v "nonReentrant"
```

Các đường chuyển ETH/ERC20 có giữ CEI: **kiểm tra → cập nhật trạng thái → gọi ra ngoài**? Xem cả hàm khác dùng chung trạng thái và callback, không chỉ một hàm.

## 8. Flash loan thao túng oracle

```bash
grep -rn "getReserves\|getAmountsOut\|slot0\b" contracts/ -A5
```

Giá spot từ reserve/slot0 có bị dịch chuyển rồi dùng trong cùng giao dịch không? Flash loan là nguồn vốn cho chuỗi, tự nó không phải lỗi.

## 9. Phát lại chữ ký

```bash
grep -rn "ecrecover\|ECDSA\.recover" contracts/ -B20
grep -rn "nonce\|_nonces\|nonces\[" contracts/
```

Hash ký có nonce, chainId và địa chỉ hợp đồng/miền sử dụng phù hợp không? Nonce có bị tiêu thụ đúng và chữ ký có dùng được chéo chuỗi/hợp đồng không?

## 10. Proxy và nâng cấp

```bash
grep -rn "function initialize\b\|_disableInitializers\|initializer" contracts/
grep -rn "delegatecall\b" contracts/ -B3
grep -rn "0x360894\|_IMPLEMENTATION_SLOT\|EIP1967" contracts/
```

Implementation khóa initializer bằng _disableInitializers trong constructor khi cần; không cho người ngoài initialize trái ý định; layout storage tương thích giữa phiên bản và quyền nâng cấp đúng.

## Xác nhận finding

Có test Foundry tái hiện không? Tác động kinh tế là bao nhiêu và tính thế nào? Nằm trong scope Immunefi/chương trình không? Có phải known issue/hành vi đã công bố không? PoC có chạy thành công với `forge test -vvvv` không? Chỉ đọc mã chưa thay cho các câu trả lời này.

## Mẫu PoC Foundry

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
import "forge-std/Test.sol";
import "../src/VulnerableContract.sol";

contract ExploitTest is Test {
    VulnerableContract target;
    address attacker = makeAddr("attacker");

    function setUp() public {
        vm.createSelectFork("mainnet", BLOCK_NUMBER);
        target = VulnerableContract(TARGET_ADDRESS);
        deal(address(token), attacker, INITIAL_BALANCE);
    }

    function test_exploit() public {
        uint256 before = token.balanceOf(attacker);
        vm.startPrank(attacker);
        // Thực hiện chuỗi tái hiện trong test.
        vm.stopPrank();
        assertGt(token.balanceOf(attacker), before, "Exploit failed");
    }
}
```

Chạy `forge test --match-test test_exploit -vvvv`. Dùng assertion và trạng thái trước/sau để chứng minh sai lệch; không coi test không revert là tự đủ tác động.
