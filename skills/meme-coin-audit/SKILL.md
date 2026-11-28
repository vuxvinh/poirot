---
name: meme-coin-audit
description: "Kiểm tra token và meme coin trên EVM/Solana: quyền tạo thêm token, đóng băng chuyển tiền, thay phí, rút thanh khoản, đường cong giá và quyền quản trị còn giữ. Có mẫu tìm kiếm mã, công cụ token_scanner.py, PoC Foundry và checklist đọc trạng thái on-chain. Bao gồm SPL, Token-2022, pump.fun, Raydium và Jupiter."
---

<a id="meme-coin--token-security-audit"></a>

# Kiểm tra bảo mật meme coin và token

Tài liệu kết hợp sàng lọc nhanh nguy cơ rug pull với phân tích mã. **Rug pull** là tình huống bên kiểm soát dự án lợi dụng quyền hoặc thanh khoản để gây thiệt hại cho người giữ token. Phải tìm quyền nào còn tồn tại và ai sử dụng được quyền đó.

<a id="pre-dive-kill-signals"></a>

## Sàng lọc trước khi đọc sâu

<a id="hard-kills-skip-immediately"></a>

### Những dấu hiệu mà tài liệu yêu cầu dừng ngay

- Mã hợp đồng chưa được xác minh trên Etherscan/Solscan, không đủ cơ sở đối chiếu mã nguồn.
- Ví triển khai từng liên quan rug pull.
- Token chưa đến 1 giờ tuổi và không có đội ngũ được biết đến; chờ thêm dữ liệu.
- Trên Solana, còn mint authority và không có giới hạn cung.
- Meme coin còn freeze authority: quyền có thể làm người dùng không chuyển token được.
- Token-2022 có transfer hook mà chương trình hook còn thay đổi được.
- Có permanent delegate: bên được ủy quyền thường trực có khả năng thao tác token của người giữ.

<a id="soft-kills-proceed-with-extreme-caution"></a>

### Dấu hiệu cần hết sức thận trọng

Ví lớn nhất giữ hơn 20% cung, không tính pool DEX; LP chưa được đốt hoặc khóa trong hợp đồng xác minh; proxy còn admin nâng cấp; thanh khoản dưới 5.000 USD; hoặc không có hiện diện xã hội và người triển khai ẩn danh không có lịch sử.

Đây là tiêu chí sàng lọc của tài liệu gốc, cần được đọc cùng trạng thái thực tế của token.

<a id="the-one-rule"></a>

## Quy tắc trọng tâm

Kiểm tra toàn bộ authority và hàm dành cho owner. Các hướng rug pull đều cần một quyền nào đó: mint, blacklist, đổi phí, rút LP hoặc lạm dụng authority. Xác định quyền và người giữ quyền giúp tìm đúng đường rủi ro.

<a id="bug-classes-8-token-specific"></a>

## Tám nhóm lỗi đặc thù của token

<a id="1-hidden-mint--unlimited-supply"></a>

### 1. Tạo thêm token bị che giấu hoặc không giới hạn

Người triển khai mint sau khi mở bán rồi bán vào pool. Bản gốc gán nhóm này 35% vụ rug meme coin. Tìm trên cả EVM và Solana:

```bash
grep -rn "function mint\|_mint(\|_balances\[.*\] +=" src/ --include="*.sol" | grep -v "test\|lib\|node_modules"
```

```bash
grep -rn "MintTo\|mint_to\|mint_authority" src/ --include="*.rs" | grep -v "test\|target"
```

Loại bỏ hướng nghi ngờ này nếu mọi đường mint đều thực thi MAX_SUPPLY hoặc hoàn toàn không còn chức năng mint.

<a id="2-honeypot--transfer-restriction"></a>

### 2. Mua được nhưng không bán được — honeypot

Kiểm tra blacklist, giới hạn chuyển, bật/tắt giao dịch hoặc can thiệp approve. Bản gốc nêu 25% vụ lừa đảo meme coin thuộc dạng này.

```bash
grep -rn "blacklist\|isBlacklisted\|_bots\|maxTxAmount\|approve.*override\|tradingEnabled" src/ --include="*.sol"
```

Trên Solana, xem freeze authority, transfer hook và permanent delegate:

```bash
grep -rn "freeze_authority\|transfer_hook\|TransferHook\|permanent_delegate" src/ --include="*.rs"
```

Có thể loại bỏ hướng này nếu không có blacklist, transfer hook hay freeze authority như các mẫu đang kiểm tra.

<a id="3-fee-manipulation"></a>

### 3. Thay đổi phí sau khi có người mua

Ví dụ là tăng phí bán lên 99%; bản gốc nêu tỷ lệ 20% vụ rug. Tìm setter phí và xem giới hạn có thực sự được áp dụng không:

```bash
grep -rn "setFee\|setSellFee\|_taxFee\|_sellFee" src/ --include="*.sol"
grep -rn "function set.*Fee" -A5 src/ --include="*.sol" | grep -v "require\|MAX\|<="
```

Dấu hiệu loại bỏ trong tài liệu là setter có `require(fee <= MAX_FEE)` và MAX_FEE không vượt 10%.

<a id="4-liquidity-pool-drain"></a>

### 4. Rút hoặc chuyển thanh khoản làm giá sụp

Xem các hàm di chuyển LP, rút khẩn cấp, thay pair/router hoặc gọi sync:

```bash
grep -rn "migrateLP\|emergencyWithdraw\|\.sync()\|setPair\|setRouter" src/ --include="*.sol"
```

Loại bỏ hướng này khi LP token đã đốt vào địa chỉ chết, không có migration và không có hàm đổi pair.

<a id="5-bonding-curve-manipulation"></a>

### 5. Thao túng đường cong giá bonding curve

Với mô hình kiểu pump.fun, xem virtual reserve, tham số curve và bước “graduate”, tức chuyển sang giai đoạn tiếp theo của cơ chế thanh khoản.

```bash
grep -rn "virtualReserve\|setCurve\|graduate\|bonding_curve" src/ --include="*.sol" --include="*.rs"
```

Dấu hiệu loại bỏ là tham số bất biến và bước graduation không phụ thuộc quyền độc quyền của một bên.

<a id="6-authority-retention-solana"></a>

### 6. Solana vẫn còn các quyền quản trị token

Kiểm tra mint/freeze/update/close authority và xem có thực sự thu hồi bằng set_authority None không:

```bash
grep -rn "mint_authority\|freeze_authority\|update_authority\|close_authority" src/ --include="*.rs"
grep -rn "set_authority.*None" src/ --include="*.rs"  # Dấu hiệu tốt: có thu hồi authority tương ứng.
```

Chỉ loại bỏ hướng này khi mọi authority cần xét đều là None và đã đối chiếu trạng thái on-chain.

<a id="7-fake-renounce--hidden-ownership"></a>

### 7. Tuyên bố bỏ ownership nhưng còn quyền ẩn

Kiểm tra renounceOwnership bị override, admin dự phòng và selfdestruct:

```bash
grep -rn "renounceOwnership.*override\|_shadowAdmin\|_backupOwner\|selfdestruct" src/ --include="*.sol"
```

Loại bỏ hướng này nếu renounceOwnership không bị thay hành vi, không có vai trò admin thứ hai và không có selfdestruct.

<a id="8-sandwich-amplification-by-design"></a>

### 8. Thiết kế làm tăng nguy cơ sandwich

Sandwich là kiểu giao dịch kẹp trước/sau để hưởng chênh lệch. Kiểm tra auto-swap dùng mức đầu ra tối thiểu bằng 0, ngưỡng swap, rebase và pool bắt buộc:

```bash
grep -rn "swapExactTokensForETH" -A5 src/ --include="*.sol" | grep "0,"
grep -rn "swapThreshold\|_rebase\|mandatoryPool" src/ --include="*.sol"
```

Dấu hiệu loại bỏ là auto-swap có giới hạn trượt giá phù hợp và không có cơ chế rebase thuộc hướng đang xét.

<a id="automated-scanner"></a>

## Công cụ quét tự động

```bash
# Ví dụ token EVM.
python3 poirot/tools/token_scanner.py contracts/Token.sol

# Program Solana.
python3 poirot/tools/token_scanner.py programs/token/ --chain solana --recursive

# Quét cả thư mục và xuất báo cáo.
python3 poirot/tools/token_scanner.py src/ --recursive --output findings/token-report.md
```

Công cụ dùng mẫu regex để tìm tám nhóm: mint/sửa balance trực tiếp; blacklist và chặn chuyển; setter phí không giới hạn; di chuyển LP/rút khẩn cấp; giả renounce; auto-swap không bảo vệ trượt giá; authority Solana; và phần mở rộng Token-2022 nguy hiểm.

Nó **không tự kiểm tra** trạng thái on-chain, phân bố người giữ, LP có khóa không hay lịch sử ví triển khai. Dùng Etherscan/Solscan cho authority; DEXTools/Birdeye cho phân bố; Unicrypt/PinkLock/Solscan cho khóa LP; và tự xem lịch sử ví triển khai.

<a id="foundry-poc-template-token-exploits"></a>

## Mẫu PoC Foundry

Mẫu minh họa ba tình huống: owner mint rồi bán; blacklist khiến người mua không chuyển được; và phí bán đổi từ 3% lên 99%. Đây là khung kiểm thử, cần hoàn thiện thao tác mua/bán và điều kiện kiểm tra theo hợp đồng thực tế.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "forge-std/Test.sol";
import "../src/Token.sol";

contract TokenExploitTest is Test {
    Token token;
    address owner = makeAddr("owner");
    address victim = makeAddr("victim");
    address attacker = makeAddr("attacker");

    // Router Uniswap V2 trong bản fork mainnet của test.
    address constant ROUTER = 0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D;
    address constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;

    function setUp() public {
        vm.createSelectFork("mainnet");
        // Triển khai token bằng tài khoản owner trong test.
        vm.startPrank(owner);
        token = new Token();
        // Thêm thanh khoản cho môi trường tái hiện.
        vm.stopPrank();
    }

    function test_hiddenMint_rug() public {
        // Bước 1: tài khoản thử nạn nhân mua token.
        vm.startPrank(victim);
        // Thực hiện lệnh mua trên Uniswap trong môi trường test.
        vm.stopPrank();

        // Bước 2: owner mint thêm rồi bán.
        vm.startPrank(owner);
        uint256 supplyBefore = token.totalSupply();
        token.mint(owner, 1_000_000_000e18);
        assertGt(token.totalSupply(), supplyBefore, "Supply should increase");
        // Bán phần token vừa mint trong test.
        vm.stopPrank();

        // Bước 3: đối chiếu thiệt hại giá trị token của tài khoản thử.
        // Assert mức biến động giá thực tế, không chỉ một dòng kết luận.
    }

    function test_honeypot_blacklist() public {
        // Bước 1: tài khoản thử mua.
        vm.startPrank(victim);
        // Thực hiện mua token.
        vm.stopPrank();

        // Bước 2: owner thêm tài khoản thử vào blacklist.
        vm.startPrank(owner);
        token.blacklist(victim);
        vm.stopPrank();

        // Bước 3: kiểm việc bán bị chặn.
        vm.startPrank(victim);
        vm.expectRevert("Blacklisted");
        token.transfer(address(1), 100e18);
        vm.stopPrank();
    }

    function test_fee_manipulation_rug() public {
        // Bước 1: xác nhận mức phí ban đầu thấp.
        assertEq(token.sellFee(), 3); // 3%

        // Bước 2: owner đặt phí bán 99% trong ví dụ.
        vm.prank(owner);
        token.setFees(3, 99); // Phí mua 3%, phí bán 99%.

        // Bước 3: đối chiếu tài sản nhận sau khi chịu phí 99%.
        vm.startPrank(victim);
        uint256 balanceBefore = address(victim).balance;
        // Thực hiện bán token trong môi trường tái hiện.
        // Assert lượng tài sản nhận và mức phí thật.
        vm.stopPrank();
    }
}
```

<a id="solana-quick-checks-no-source-code-needed"></a>

## Kiểm tra nhanh Solana khi không có mã nguồn

1. Đọc mint bằng `solana account <MINT> --output json`. Kiểm tra mint_authority: tài liệu mong giá trị null; Some(pubkey) là tín hiệu quyền mint cần xem kỹ.
2. Kiểm tra freeze_authority tương tự: null nghĩa đã bỏ quyền; Some(pubkey) cho thấy còn khả năng đóng băng.
3. Đối chiếu pool Raydium/Orca: LP đã gửi vào địa chỉ `1111...1111`, khóa trong locker xác minh không có cửa hậu, hay vẫn do ví triển khai giữ? Bản gốc xem trường hợp cuối là nguy cơ rug tức thời.
4. Xem tab holder của Birdeye/Solscan: tác giả dùng ngưỡng top 10 dưới 30% cung, không tính pool; nhận diện ví của người tạo qua giao dịch đầu.
5. Chương trình có nâng cấp được không? Nếu cần bất biến, upgrade authority phải là None.
6. Xem phần mở rộng Token-2022: transfer hook là đường cần kiểm tra honeypot; permanent delegate được bản gốc đánh giá Critical.

<a id="full-reference-files"></a>

## Tài liệu tham khảo chuyên sâu

- `web3/10-meme-coin-bugs.md`: tám nhóm lỗi với mã mẫu và biến thể.
- `web3/11-solana-token-audit.md`: quyền SPL, Token-2022, pump.fun, Raydium và Jupiter.
- `web3/12-dex-lp-attacks.md`: sandwich, pool sniping và tấn công vị thế thanh khoản tập trung.
