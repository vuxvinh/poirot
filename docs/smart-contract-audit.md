<a id="smart-contract-audit-—-web3-bug-bounty-hunting"></a>

# Kiểm tra hợp đồng thông minh và săn lỗi Web3

Quy trình trong tài liệu đi từ **chọn mục tiêu → đọc mã → tạo PoC → viết báo cáo Immunefi**, đồng thời tham khảo các chương trình/cuộc thi trên Code4rena, Sherlock, Cantina và CodeHawks. Chỉ kiểm tra trong phạm vi được chương trình cho phép.

Các mốc 2024–2025, mức thưởng, số liệu thiệt hại, phiên bản công cụ và quy định nền tảng bên dưới được giữ như **nội dung của bản gốc**. Chúng giúp hiểu tài liệu đã được viết trong bối cảnh nào; trước khi áp dụng cần đối chiếu chương trình và phiên bản thực tế.

<a id="target-evaluation-scorecard-score-≥-610-to-proceed"></a>

## Chấm điểm để chọn mục tiêu

Bản gốc dùng ngưỡng từ 6/10 để cân nhắc tiếp tục. Đây là cách phân bổ thời gian, không phải đánh giá mục tiêu có chắc có lỗi hay không.

| Tiêu chí | Điểm | Cách xem |
|---|---|---|
| Thưởng tối đa từ $50K | +2 | Trang chương trình Immunefi |
| Tổng giá trị khóa trong giao thức (TVL) trên $1M | +2 | DeFiLlama |
| Chương trình mở chưa quá 30 ngày | +2 | Bộ lọc chương trình mới của Immunefi |
| Có phép toán tùy biến trong AMM/vault/lending | +1 | Mã hợp đồng trong scope |
| Mã vừa thay đổi | +1 | `git log --oneline -20` |
| Có báo cáo audit cũ để đọc | +1 | Trang chương trình/GitHub |
| Phạm vi gồm cả hợp đồng lẫn web/app | +1 | Phần scope |
| Ít báo cáo trước đó | +1 | Thống kê chương trình |
| Thuộc loại giao thức bạn hiểu rõ | +1 | Kinh nghiệm chuyên môn |
| Mã nguồn công khai, đọc được | +1 | GitHub/Etherscan |

Bản gốc khuyên bỏ qua nếu dưới 4 điểm, dành 1–2 ngày nếu 6–8 điểm và tối đa một tuần nếu 9–10 điểm. **Lưu ý:** cộng toàn bộ các dòng có thể vượt 10; tài liệu không đưa cách chuẩn hóa hoặc hướng xử lý riêng cho mức 4–5. Vì vậy nên hiểu đây là bảng gợi ý ưu tiên, không phải thang chấm chính xác.

<a id="hard-kill-signals-check-these-first-—-10-min"></a>

## Dấu hiệu nên dừng sớm: kiểm tra trong 10 phút đầu

Các ngưỡng dưới thể hiện cách cân đối công sức/khả năng nhận thưởng của tác giả:

1. **TVL dưới $500K:** tác giả ước lượng mức Critical theo 10% TVL, tức khoảng $50K trở xuống, rồi so `P(critical) × min(10% × TVL, mức trần)` với công sức. Công thức thực tế phụ thuộc chính sách chương trình.
2. **Đã có ít nhất hai audit của đơn vị lớn** như Trail of Bits, Halborn, Cyfrin, OpenZeppelin: tác giả cho rằng phần lớn lỗi kinh điển đã được tìm. Ngoại lệ đáng xem là audit đã quá một năm và mã có thay đổi lớn. Con số 70–80% trong bản gốc là nhận định của tác giả, không phải bảo đảm chất lượng.
3. **Giao thức quá đơn giản:** ví dụ dưới 500 dòng, một luồng xử lý đơn và ít khả năng kết hợp với thành phần khác; bề mặt cần kiểm tra nhỏ hơn.
4. **Mức thưởng thực tế dưới ngưỡng kỳ vọng:** tác giả dùng `max_realistic_payout = min(10% × TVL, program_cap)` và thường bỏ qua khi dưới $10K, trừ mục tiêu rất mới.

<a id="attack-surface-mindmap-by-protocol-type"></a>

## Chọn bề mặt kiểm tra theo loại giao thức

| Loại | Các hướng đặt giả thuyết |
|---|---|
| **DEX/AMM** | Thao túng giá oracle qua flash loan; sai số làm tròn nhân lên qua flash swap; thiếu giới hạn trượt giá dẫn tới sandwich/frontrun; token thu phí khi chuyển làm lệch kế toán; tăng bất thường số phần LP qua người gửi đầu tiên/donation |
| **Cho vay/vay** | Định giá tài sản thế chấp sai dẫn tới vay quá mức; thanh lý tạo nợ xấu/tự thanh lý; làm tròn lãi có lợi sai phía; flash loan để bơm giá thế chấp rồi vay; thao túng phần sở hữu vault ERC4626 |
| **Bridge/cross-chain** | Phát lại message do thiếu nonce/nullifier; sửa tập validator/guardian; proxy chưa khởi tạo sau nâng cấp; chữ ký thiếu chainId; reentrancy khi thực thi ở chuỗi đích |
| **Vault/yield** | Donation làm đổi giá share; người gửi đầu tiên thao túng ERC4626; sai thời điểm/snapshot/phân phối thưởng; thao túng hàng đợi rút tiền |
| **Stablecoin** | Tài sản thế chấp mất neo gây thanh lý dây chuyền; giá cũ làm thiếu thế chấp; sai số làm tròn trong thanh lý |
| **Governance/DAO** | Vay token để bỏ phiếu rồi trả trong một giao dịch; thao túng quorum; vượt timelock; lợi dụng thời điểm snapshot |
| **ZK rollup/circuit** | Ràng buộc bằng chứng không đủ chặt; biến witness không được ràng buộc; thiếu kiểm tra miền giá trị; chế độ thoát khẩn cấp bỏ qua xác minh |

“Oracle” trong DeFi là nguồn dữ liệu mà hợp đồng tin dùng, thường là giá. “Invariant” là điều kiện phải luôn đúng dù người dùng gọi các thao tác theo thứ tự nào, chẳng hạn tài sản và số dư được hạch toán nhất quán.

<a id="audit-methodology-10-step-process"></a>

## Quy trình audit

Bản gốc đặt tên “10 bước” nhưng thực tế liệt kê bước 1–9; phần viết PoC được trình bày riêng bên dưới. Bản dịch giữ các bước thực sự có trong tài liệu.

<a id="step-1-read-documentation"></a>

### Bước 1: Đọc thiết kế

Đọc whitepaper, README, chú thích NatSpec và tài liệu kiến trúc. Hỏi “giao thức hứa phải làm gì?” rồi so với mã. Khoảng cách giữa ý định và cách triển khai là nơi đáng đặt giả thuyết lỗi.

<a id="step-2-scope-and-line-count"></a>

### Bước 2: Chốt phạm vi và lượng mã

```bash
git clone <target-repo>
cloc src/ --include-lang=Solidity
```

<a id="step-3-local-setup"></a>

### Bước 3: Dựng môi trường cục bộ

Mã phải build được; chạy test sẵn có để hiểu hành vi được kỳ vọng và những đường chưa được kiểm thử.

```bash
forge build          # Mã cần biên dịch được.
forge test           # Chạy test hiện có và ghi phần chưa được bao phủ.
forge coverage       # Tìm đường mã chưa được test.
```

<a id="step-4-static-analysis"></a>

### Bước 4: Phân tích tĩnh

Kết quả công cụ là danh sách cần đọc lại trong ngữ cảnh, chưa tự thành finding.

```bash
# Slither: nguồn ghi 93 detector ở thời điểm viết, dùng cho lượt phân tích nhanh.
slither . --exclude-low --filter-paths "test|lib|node_modules"
slither . --detect reentrancy-eth,unprotected-upgrade,arbitrary-send-eth

# Aderyn: triển khai Rust, tích hợp dự án Foundry theo nguồn.
aderyn . --output report.md

# Mythril: thực thi ký hiệu, có thể chậm hơn và cần giới hạn tài nguyên.
myth analyze src/Contract.sol --max-depth 6
```

<a id="step-5-architecture-visualization"></a>

### Bước 5: Vẽ kiến trúc và luồng giá trị

Xác định quan hệ giữa các hợp đồng, luồng tài sản và tích hợp bên ngoài. Ghi rõ quyền của owner, multisig, governance; ghi các nguồn giá như Chainlink, Uniswap TWAP hoặc giá giao ngay.

<a id="step-6-grep-surface-map"></a>

### Bước 6: Tìm nhanh các điểm nhạy cảm trong mã

```bash
# Dùng kho mẫu grep bên dưới cho lượt rà khoảng 15 phút theo phương pháp nguồn.
# Lập bản đồ external call, quyền, nguồn giá và số học unchecked.
# Ưu tiên dấu hiệu gần đường xử lý tài sản.
```

<a id="step-7-checklist-review"></a>

### Bước 7: Đối chiếu checklist

Tìm finding của loại giao thức tương tự trên Solodit (`solodit.cyfrin.io`), checklist `transmissions11/solcurity` và `Cyfrin/audit-checklist`. Dùng chúng để đặt câu hỏi, không suy rằng cùng từ khóa thì cùng lỗi.

<a id="step-8-line-by-line-manual-review"></a>

### Bước 8: Đọc thủ công từng dòng

Lượt đầu đọc toàn bộ để hiểu hệ thống, chưa sa vào từng manh mối. Lượt sau điều tra các vùng đáng ngờ. Ưu tiên hàm public/external, chỗ đổi trạng thái, phép toán và kiểm tra quyền.

<a id="step-9-invariant-testing"></a>

### Bước 9: Kiểm thử invariant

Ví dụ dưới kiểm tra tài sản vault khai báo có khớp số dư token hay không; invariant thực tế phải phù hợp thiết kế giao thức.

```solidity
function invariant_totalAssetsMatchBalance() public {
    assertEq(vault.totalAssets(), token.balanceOf(address(vault)));
}
function invariant_noUserCanWithdrawMoreThanDeposited() public {
    // ...
}
```

```bash
forge test --match-test invariant_ -vvv
echidna test/EchidnaTest.sol --contract EchidnaTest
```

<a id="bug-classes-—-owasp-smart-contract-top-10"></a>

## Các nhóm lỗi trong danh sách OWASP Smart Contract của bản gốc

Danh sách gốc đánh số SC01–SC08 rồi SC10, không có phần SC09. Bản dịch giữ số để tiện đối chiếu.

<a id="sc01-access-control-953m-lost-in-2024-—-1-priority"></a>

### SC01: Kiểm soát quyền

Bản gốc coi đây là ưu tiên số 1 và dẫn số thiệt hại $953M trong năm 2024.

- Với từng hàm `external`/`public`: ai được gọi, và điều kiện/modifier nào thực thi quyền đó?
- `initialize()` trên implementation của proxy có được bảo vệ không?
- Có `selfdestruct`, `delegatecall`, `upgrade`, `mint`, `withdraw`, `setOwner` không kiểm tra quyền không?

Ví dụ bản gốc nêu: khoản thưởng Wormhole $10M cho implementation UUPS chưa khởi tạo.

```bash
slither . --detect missing-protection,unprotected-upgrade
```

<a id="sc02-business-logic--incorrect-calculations"></a>

### SC02: Logic nghiệp vụ và tính toán sai

- Chia trước khi nhân làm mất độ chính xác.
- Sai lệch một đơn vị ở vòng lặp hoặc điều kiện biên.
- Nhận cùng phần thưởng nhiều lần.
- ERC4626 bị người gửi đầu tiên thao túng tỷ lệ đổi share.

<a id="sc03-price-oracle-manipulation"></a>

### SC03: Thao túng nguồn giá oracle

- Đọc giá AMM tức thời qua `getReserves()`/`slot0()`: có thể bị dịch chuyển trong một giao dịch dùng flash loan.
- Dùng Chainlink mà không kiểm tra giá cũ, chẳng hạn giới hạn dựa trên `updatedAt + MAX_STALENESS`.
- Cửa sổ TWAP quá ngắn; bản gốc lấy dưới 30 phút làm dấu hiệu cần xem, không phải ngưỡng đúng cho mọi giao thức.

Ví dụ được nêu: Mango Markets $117M, thao túng giá token dùng làm đầu vào oracle.

<a id="sc04-flash-loan-attacks"></a>

### SC04: Flash loan trong chuỗi tấn công

Tìm hàm vừa đọc giá vừa hành động theo giá trong cùng block, và governance không có độ trễ/snapshot phù hợp. Flash loan là nguồn vốn tức thời để khai thác logic khác, tự nó không phải lỗi. Bản gốc dẫn thống kê 83,3% trong một tập vụ khai thác đủ điều kiện năm 2024; không nêu đủ phương pháp thống kê để áp dụng rộng hơn.

<a id="sc05-lack-of-input-validation"></a>

### SC05: Thiếu kiểm tra đầu vào

- Không chặn địa chỉ zero khi thiết kế yêu cầu.
- Hai mảng liên quan có độ dài khác nhau nhưng không bị từ chối.
- Swap thiếu `minAmountOut`, mở điều kiện cho sandwich.
- Chữ ký thiếu chainId hoặc nonce, có thể bị phát lại.
- `delegatecall` tới target/calldata do người dùng điều khiển.

<a id="sc06-unchecked-external-calls"></a>

### SC06: Không kiểm tra kết quả gọi bên ngoài

`.call{value:}` không có `require(success, ...)`; gọi `ERC20.transfer()` nhưng bỏ qua giá trị trả về, đặc biệt với token không revert khi thất bại. Xem xét `safeTransfer` phù hợp.

<a id="sc07-arithmetic-errors"></a>

### SC07: Lỗi số học

Với Solidity trước 0.8.0, xem kỹ khả năng tràn số. Từ 0.8.0 trở lên, đọc thủ công mọi khối `unchecked {}` để chứng minh điều kiện an toàn.

<a id="sc08-reentrancy-357m-lost-in-2024"></a>

### SC08: Reentrancy — gọi ngược trước khi trạng thái ổn định

Bản gốc dẫn mức thiệt hại $35.7M năm 2024 và chia ba dạng:

1. **Cổ điển:** gọi ra ngoài trước khi cập nhật trạng thái.
2. **Qua nhiều hàm:** A gọi B, rồi B quay vào một hàm khác của A dùng cùng trạng thái.
3. **Read-only:** hàm view trả giá trị chưa cập nhật trong lúc callback, khiến thành phần khác ra quyết định sai. Bản gốc gắn ví dụ Curve $70M với nhóm này; đây là tóm tắt của nguồn gốc, chưa thay cho phân tích nguyên nhân từng sự cố.

```bash
slither . --detect reentrancy-eth,reentrancy-no-eth
```

<a id="sc10-proxy--upgradeability"></a>

### SC10: Proxy và nâng cấp

Kiểm tra implementation chưa khởi tạo có gọi trực tiếp `initialize()` được không; implementation mới có làm lệch thứ tự/storage slot không; UUPS có bảo vệ `_authorizeUpgrade()` không.

```bash
slither . --detect uninitialized-local,unprotected-upgrade
```

<a id="new-in-2024-2025-high-value-bug-classes"></a>

## Những nhóm được nhấn mạnh trong giai đoạn 2024–2025

<a id="1-erc4626-near-empty-vault-manipulation"></a>

### 1. Thao túng vault ERC4626 gần như rỗng

- [ ] Có virtual share qua `_decimalsOffset()` của OpenZeppelin hoặc biện pháp tương đương không?
- [ ] Có mức gửi tối thiểu phù hợp không?
- [ ] Chuyển token trực tiếp vào vault có làm lệch tỷ lệ đổi share không?
- [ ] `mint()` gọi `_deposit()` với kiểm tra lượng nhận được giống `deposit()` không?

```bash
grep -rn "totalAssets\|convertToShares\|convertToAssets" src/
grep -rn "deposit\|mint\|withdraw\|redeem" src/ | grep -v "virtual\|dead"
```

<a id="2-eip-2612-permit-frontrun-dos"></a>

### 2. Frontrun permit EIP-2612 gây từ chối dịch vụ

Xem trường hợp permit bị sử dụng trước, làm luồng ghép permit với deposit/stake/borrow thất bại dù hành động chính lẽ ra còn hợp lệ.

```bash
grep -rn "permit\|IERC20Permit\|ERC20Permit" src/
grep -rn "permitAndDeposit\|permitAndStake\|permitAndBorrow" src/
```

<a id="3-signature-replay-across-chains"></a>

### 3. Phát lại chữ ký trên chuỗi khác

```bash
grep -rn "ecrecover\|ECDSA\.recover" src/
grep -rn "chainId\|block\.chainid\|DOMAIN_SEPARATOR" src/
# Có ecrecover nhưng thiếu chainId là đầu mối kiểm replay, chưa tự xác nhận lỗi.
```

<a id="4-zk-proof-verifier-bypass"></a>

### 4. Bỏ qua bộ xác minh bằng chứng ZK

- [ ] Bằng chứng sai có thật sự làm giao dịch revert không?
- [ ] Có đường `verifyProof()` trả true mà chưa gọi verifier không?

```bash
grep -rn "verifyProof\|verify(" src/
grep -rn "return true" src/ | grep -i "verify\|proof"
```

<a id="5-incorrect-access-control-modifier-if-vs-require"></a>

### 5. Modifier kiểm tra quyền dùng `if` thay vì từ chối rõ ràng

Đọc toàn bộ đường thực thi: `if (condition) { _; }` thiếu nhánh revert có thể chỉ âm thầm bỏ qua thao tác, tạo kết quả khác với điều ứng dụng mong đợi. Cần chứng minh tác động cụ thể, không coi mọi `if` là lỗi quyền.

```bash
grep -A5 "modifier only" src/**/*.sol
# Xem modifier dùng if (condition) { _; } mà không có nhánh revert.
# Mẫu chặn rõ: require(condition, ...), sau đó mới chạy thân hàm qua _;.
```

<a id="6-donation-attack"></a>

### 6. Donation làm lệch hạch toán

Kiểm tra chuyển token trực tiếp có làm thay đổi share/giá trị kế toán mà không qua luồng gửi tiền dự kiến hay không.

```bash
grep -rn "balanceOf(address(this))" src/
grep -rn "totalAssets\|totalSupply" src/ | grep -v "virtual"
```

<a id="7-deploy-script--initializer-bugs"></a>

### 7. Lỗi script triển khai và initializer

```bash
grep -rn "initialize\|__init\|constructor" script/ deploy/
grep -rn "reinitializer\|_disableInitializers" src/
```

<a id="grep-quick-hits-run-these-first-on-any-new-codebase"></a>

## Các mẫu tìm kiếm nên chạy ở lần đọc đầu

```bash
# Dấu hiệu cần xem về kiểm soát truy cập.
grep -rn "tx\.origin" src/                          # Không dùng làm căn cứ xác thực quyền.
grep -rn "msg\.sender == owner" src/                # Owner có phải một EOA đơn lẻ không?
grep -rn "onlyOwner\|onlyAdmin\|onlyRole" src/ | wc -l  # Đếm các hàm đặc quyền.

# Dấu hiệu cần xem về reentrancy.
grep -rn "\.call{value\|\.call(" src/               # Lời gọi ra hợp đồng bên ngoài.
grep -rn "\.transfer(\|\.send(" src/                # Chuyển ETH.
grep -rn "nonReentrant\|ReentrancyGuard" src/       # Những nơi đã có guard.

# Dấu hiệu cần xem ở oracle giá.
grep -rn "slot0\b" src/                             # Giá tức thời Uniswap V3 có thể bị thay đổi trong giao dịch.
grep -rn "getReserves()" src/                       # Giá tức thời Uniswap V2 có thể bị thay đổi trong giao dịch.
grep -rn "latestRoundData\|latestAnswer" src/       # Chainlink: kiểm tuổi và tính hợp lệ của giá.
grep -rn "updatedAt" src/                           # Có kiểm giá quá cũ không?

# Số học trong unchecked.
grep -rn "unchecked {" src/                         # Đối chiếu thủ công từng vị trí.
grep -rn "/ \|/=" src/ | grep -v "//\|test"        # Phép chia có nguy cơ mất chính xác/làm tròn.

# Kiểm tra đầu vào.
grep -rn "address(0)\|== address(0)" src/           # Điều kiện địa chỉ 0.
grep -rn "require.*length\|\.length ==" src/         # Điều kiện độ dài mảng.
grep -rn "delegatecall" src/                        # Người dùng có kiểm soát giá trị này không?

# Chữ ký và dùng lại thông điệp.
grep -rn "ecrecover\|ECDSA\.recover" src/
grep -rn "chainId\|block\.chainid" src/
grep -rn "nonces\[" src/                            # Chống replay bằng nonce dùng đúng miền/hành động.

# Các hàm vault ERC4626.
grep -rn "totalAssets\|convertToShares\|previewDeposit" src/
grep -rn "balanceOf(address(this))" src/            # Đọc số dư thô để định giá có thể chịu ảnh hưởng của donation.

# Proxy có thể nâng cấp.
grep -rn "_authorizeUpgrade\|upgradeTo\|upgradeToAndCall" src/
grep -rn "initialize(" src/ | grep -v "//\|test"

# Bộ xác minh proof ZK.
grep -rn "verifyProof\|verify(" src/
grep -rn "return true" src/ | grep -i "verify\|proof"

# Ví dụ Solana/Rust.
grep -rn "remaining_accounts" src/ --include="*.rs"
grep -rn "invoke\|invoke_signed" src/ --include="*.rs"
grep -rn "as u64\|as u128\|as u32" src/ --include="*.rs"  # Ép kiểu thu hẹp có thể cắt mất bit.
```

<a id="audit-checklist"></a>

## Checklist audit

<a id="access-control"></a>

### Quyền truy cập

- [ ] Đã xác định người được phép gọi từng hàm `external`/`public` và chỗ thực thi điều kiện đó?
- [ ] `initialize()` được bảo vệ bởi `initializer` hoặc cơ chế tương đương?
- [ ] Có thao tác `selfdestruct`, `upgrade`, `mint`, `withdraw`, `setOwner` thiếu quyền không?
- [ ] Modifier từ chối rõ khi điều kiện sai, hay chỉ bỏ qua bằng `if`?

<a id="math--logic"></a>

### Toán và logic

- [ ] Chia trước nhân có mất chính xác theo hướng người dùng khai thác được?
- [ ] Đã chứng minh an toàn cho `unchecked {}`?
- [ ] ERC4626 có virtual/dead share hoặc cơ chế chống người gửi đầu tiên phù hợp?

<a id="reentrancy"></a>

### Reentrancy

- [ ] Trạng thái cập nhật trước lời gọi bên ngoài theo mẫu CEI?
- [ ] Chỗ cần chống gọi lại có `ReentrancyGuard` hoặc biện pháp tương đương?
- [ ] Hàm view có trả trạng thái cũ trong callback và bị dùng để định giá/tính quyền không?

<a id="oracle--price"></a>

### Oracle và giá

- [ ] Có phụ thuộc duy nhất một nguồn giá không?
- [ ] Có kiểm tra độ mới của giá?
- [ ] Giá spot có bị flash loan dịch chuyển?
- [ ] Cửa sổ TWAP có đủ cho mô hình rủi ro? Bản gốc nhắc mốc 30 phút.

<a id="token-handling"></a>

### Xử lý token

- [ ] Token fee-on-transfer có được tính theo chênh số dư thực nhận trước/sau?
- [ ] Token rebasing như stETH có làm sai snapshot/kế toán?
- [ ] Giá trị trả về của `transfer()` được xử lý?

<a id="proxy--upgrades"></a>

### Proxy và nâng cấp

- [ ] Có xung đột storage slot giữa proxy/implementation?
- [ ] Gọi trực tiếp implementation chưa khởi tạo được không?
- [ ] `_authorizeUpgrade()` của UUPS có kiểm tra quyền?

<a id="governance"></a>

### Governance

- [ ] Có thể dùng token vay tức thời để bỏ phiếu?
- [ ] Có timelock giữa thông qua đề xuất và thực thi?

<a id="foundry-poc-writing"></a>

## Viết PoC bằng Foundry

<a id="quick-start"></a>

### Khởi tạo nhanh

```bash
forge init --template immunefi-team/forge-poc-templates --branch flash-loan my-poc
cd my-poc
echo "MAINNET_RPC_URL=https://eth-mainnet.g.alchemy.com/v2/YOUR_KEY" > .env
```

<a id="standard-poc-structure"></a>

### Cấu trúc mẫu

PoC cần dựng điều kiện, ghi trạng thái trước/sau và có assertion chứng minh tác động. Test “không revert” chưa đủ chứng minh lấy được tiền/quyền.

```solidity
// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;
import "forge-std/Test.sol";
import "forge-std/console.sol";

contract ExploitTest is Test {
    address constant TARGET = 0xVULNERABLE;
    address constant TOKEN = 0xTOKEN;

    function setUp() public {
        vm.createSelectFork(vm.envString("MAINNET_RPC_URL"), 18000000);
        vm.label(TARGET, "VulnerableProtocol");
        vm.deal(address(this), 1 ether);
    }

    function testExploit() public {
        console.log("=== BEFORE ===");
        console.log("Attacker balance:", IERC20(TOKEN).balanceOf(address(this)));
        console.log("Protocol balance:", IERC20(TOKEN).balanceOf(TARGET));

        // Phần logic tái hiện lỗi.

        console.log("=== AFTER ===");
        console.log("Attacker balance:", IERC20(TOKEN).balanceOf(address(this)));
        assertGt(IERC20(TOKEN).balanceOf(address(this)), 0, "Exploit failed");
    }

    receive() external payable {}
}
```

<a id="essential-cheatcodes"></a>

### Các cheatcode thường dùng

```solidity
vm.prank(address who);              // Lời gọi tiếp theo dùng danh tính who.
vm.deal(address who, uint256 eth);  // Cấp ETH trong môi trường test.
vm.warp(uint256 timestamp);         // Đặt block.timestamp trong test.
vm.roll(uint256 blockNum);          // Đặt block.number trong test.
vm.store(addr, slot, value);        // Ghi storage trực tiếp bằng cheatcode của test.
vm.mockCall(addr, data, retval);    // Giả lập kết quả một lời gọi.
vm.sign(privateKey, digest);        // Ký một hash trong test.
vm.createSelectFork(rpc, block);    // Fork mainnet ở block cố định.
```

<a id="run"></a>

### Chạy test trên fork cục bộ

Lệnh dưới đọc trạng thái qua RPC để mô phỏng cục bộ; không phải chỉ dẫn gửi giao dịch khai thác lên mainnet.

```bash
forge test --match-test testExploit -vvvv --fork-url $MAINNET_RPC_URL
```

<a id="non-evm-chains"></a>

## Các hệ ngoài EVM

<a id="solana-rust--anchor-—-key-vuln-classes"></a>

### Solana, Rust/Anchor

1. **Thiếu kiểm tra owner:** xác minh `.owner == program_id` theo loại account.
2. **Thiếu signer:** dùng `Signer<'info>` ở nơi cần người ký, không chỉ `AccountInfo`.
3. **Giả loại account:** account sai loại được chấp nhận khi không kiểm tra discriminator.
4. **PDA không chuẩn:** bump do người dùng cung cấp có thể tạo PDA khác với PDA chuẩn mong đợi.
5. **CPI tùy ý:** không xác minh program ID trước khi gọi chương trình khác.
6. **Tràn số:** kiểm tra cấu hình Rust release và dùng `.checked_add()`/các phép checked thích hợp; bản gốc nhấn mạnh nguy cơ wrap khi không bật kiểm tra tràn.
7. **Giả sysvar:** Clock/Instructions giả được tin dùng. Bản gốc dẫn Wormhole $320M.

Công cụ được gợi ý: sec3 X-Ray để phân tích tĩnh và Trident để fuzz.

<a id="cosmwasm-rust-—-key-vuln-classes"></a>

### CosmWasm, Rust

1. Đọc/sửa storage bằng `load()` nhưng có đường quên `save()`.
2. Handler `execute` thiếu kiểm tra `info.sender`.
3. Chuỗi địa chỉ người dùng chưa qua `deps.api.addr_validate()`.

<a id="move-aptos--sui-—-key-vuln-classes"></a>

### Move, Aptos/Sui

1. Ability sai có thể phá bất biến: `copy` trên tài nguyên kiểu token, `drop` trên nghĩa vụ trả nợ.
2. Hàm `public` thiếu kiểm tra resource/capability cần thiết.
3. Phép dịch bit `<<`/`>>` và mất bit/điền zero cần được đối chiếu với điều kiện biên của logic; không mặc nhiên trông chờ chúng revert như mong muốn.

<a id="cross-chain-bridges-28b-stolen"></a>

### Bridge giữa các chuỗi

Bản gốc dẫn tổng thiệt hại trên $2.8B và khuyên kiểm tra: quản lý khóa validator/ngưỡng multisig; khả năng hạ ngưỡng xác minh chữ ký về 0; chấp nhận root zero/mặc định như hợp lệ (Nomad $200M); cùng message được xử lý hai lần; dùng hàm sysvar cũ (Wormhole $320M).

<a id="immunefi-rules"></a>

## Những quy định Immunefi được bản gốc liệt kê

Đây là bản ghi nội dung nguồn, không phải xác nhận quy định hiện hành của mọi chương trình:

1. Không thử trên mainnet/public testnet; chỉ mô phỏng ở local fork. Nguồn ghi vi phạm có thể bị cấm vĩnh viễn.
2. Không gửi hàng loạt báo cáo do AI tạo mà chưa có xác minh; nguồn ghi có thể bị cấm ngay.
3. Nguồn nêu giới hạn 5 báo cáo mỗi 48 giờ.
4. PoC phải là mã Foundry/Hardhat chạy được, không chỉ mô tả bước hoặc pseudocode.
5. Trao đổi qua dashboard Immunefi thay vì liên hệ trực tiếp dự án.
6. Một lỗi mỗi báo cáo, không tách các biến thể cùng nguyên nhân thành nhiều báo cáo.

<a id="immunefi-severity-v23"></a>

## Bảng mức nghiêm trọng Immunefi v2.3 trong bản gốc

| Mức | Tác động được nguồn mô tả | Mức thưởng nguồn nêu |
|---|---|---|
| **Critical** | Trộm tài sản trực tiếp, khóa vĩnh viễn, mint trái phép | 10% TVL, tối thiểu $10K |
| **High** | Khóa tạm quá 24 giờ, lấy phần lợi nhuận chưa nhận | $5K–$100K |
| **Medium** | Chiếm chỗ block, gây thiệt hại/quấy phá (griefing) | $1K–$5K |
| **Low** | Hợp đồng không tạo lợi nhuận như cam kết | $200–$1K |

Chọn mức theo tác động nằm trong scope và chính sách chương trình thực tế; bảng này không bảo đảm một mức thưởng chung.

<a id="immunefi-report-format"></a>

## Cấu trúc báo cáo Immunefi

- **Tiêu đề:** [nhóm lỗi] trong [`Contract::function()`] dẫn tới [tác động].
- **Mô tả:** nguyên nhân, tệp/hàm/dòng chính xác, điều kiện để lỗi xảy ra.
- **Tác động:** chọn đúng mục trong “Impacts in Scope”; định lượng tài sản có nguy cơ và trình bày cách tính.
- **PoC:** test Foundry trên fork chạy được; cố định block; log trước/sau; assertion như `assertGt` chứng minh kết quả. Nguồn yêu cầu dán mã vào trường PoC thay vì chỉ đính kèm.
- **Khắc phục:** đề xuất thay đổi cụ thể, gắn với nguyên nhân.

<a id="what-immunefi-rejects-dont-waste-time"></a>

## Những trường hợp nguồn khuyên không gửi

- Chỉ khai thác được sau khi đã lộ private key hoặc đã chiếm quyền admin.
- Chỉ nêu rủi ro tập trung, như “owner có thể rút hết”, trong khi đó là quyền được thiết kế và chương trình không nhận loại tác động này.
- DoS mà chi phí gas của người tấn công lớn hơn giá trị tác động theo tiêu chí nguồn nêu.
- Tác động chỉ do thiếu thanh khoản.
- Lỗi ở phụ thuộc bên thứ ba như Chainlink/OpenZeppelin, không thuộc phạm vi chương trình.
- Vấn đề đã công bố trong audit trước.

<a id="payout-benchmarks-2024-2025"></a>

## Khoảng tiền thưởng tham khảo 2024–2025 của bản gốc

| Loại lỗi | Khoảng nguồn ghi |
|---|---|
| Thiếu quyền dẫn tới lấy tiền trực tiếp | $50K–$15M, Critical |
| Flash loan kết hợp thao túng oracle | $50K–$5M, Critical |
| Reentrancy lấy tiền | $50K–$3M, Critical |
| Vượt verifier ZK | $50K–$10M, Critical |
| Thao túng tỷ lệ tài sản/cổ phần ERC4626 | 10.000–500.000 USD, mức cao/nghiêm trọng theo ví dụ gốc |
| Thao túng giá oracle | $10K–$2M, High/Critical |
| Phát lại chữ ký | $5K–$50K, High |
| Gọi lại chỉ đọc (read-only reentrancy) | 10.000–500.000 USD, mức cao theo ví dụ gốc |
| Thiếu kiểm tra giá cũ | $1K–$20K, Medium |

<a id="notable-real-exploits-study-these"></a>

## Các sự cố được nguồn chọn để nghiên cứu

Các dòng dưới giữ số liệu và tóm tắt của bản gốc; muốn hiểu nguyên nhân đầy đủ cần đọc phân tích sự cố tương ứng.

| Giao thức | Thiệt hại nguồn nêu | Nguyên nhân nguồn tóm tắt | Năm |
|---|---|---|---|
| Wormhole | $320M | Sysvar giả vượt kiểm tra chữ ký Solana | 2022 |
| Ronin Bridge | $625M | Lộ 5/9 khóa validator | 2022 |
| Nomad Bridge | $200M | Hash zero được tin như root hợp lệ | 2022 |
| Beanstalk | $182M | Chiếm governance bằng flash loan | 2022 |
| Curve Finance | $70M | Reentrancy liên quan compiler Vyper; nguồn gọi read-only reentrancy | 2023 |
| Mango Markets | $117M | Thao túng oracle qua giá token của mình | 2022 |
| Cetus DEX, Sui | $223M | Kiểm tra tràn số bị bỏ sót | 2025 |
| Loopscale, Solana | $5.8M | Oracle chỉ dựa một nguồn giá spot | 2025 |
| ResupplyFi | $9.8M | Thao túng tỷ lệ đổi ở vault ERC4626 gần rỗng | 2025 |

<a id="real-paid-bounty-writeups-—-top-payouts"></a>

## Các báo cáo nhận thưởng được nguồn nêu

| Giao thức | Thưởng | Lỗi | Điều đáng học |
|---|---|---|---|
| Wormhole | $10M | UUPS chưa khởi tạo | Bất kỳ ai cũng gọi `initialize()` trên implementation |
| Aurora | $6M | DelegateCall tới precompile | Số dư không bị trừ trong ngữ cảnh delegatecall |
| Polygon MRC20 | $2.2M | Thiếu kiểm tra số dư/chữ ký | `ecrecover` trả zero nhưng không bị kiểm tra |
| Optimism | $2M | Lặp lại giá trị qua SELFDESTRUCT | Hoàn tiền mà không xóa khoản IOU ngoài chuỗi |
| Balancer | $1M | Làm tròn ERC4626 một wei | Làm tròn có lợi cho người dùng cộng flash swap |
| Raydium | $505K | Bỏ qua kiểm tra `remaining_accounts` | Đưa sai account cho tick array |
| Redacted Cartel | $560K | Vượt approval trong ERC-20 tùy biến | `transferFrom()` không kiểm tra allowance |
| VeChainThor | $50K | Self-destruct cộng flash loan để mint VTHO | Vốn tức thời khuếch đại lỗi logic |

<a id="tools-reference"></a>

## Tra cứu công cụ

<a id="static-analysis"></a>

### Phân tích tĩnh

| Công cụ | Cài đặt theo nguồn | Cách dùng/mục đích |
|---|---|---|
| Slither | `pip3 install slither-analyzer` | `slither .`; nguồn ghi 93 detector |
| Aderyn | cyfrinup | `aderyn .`, tích hợp với Foundry |
| Mythril | `pip3 install mythril` | `myth analyze src/X.sol` |

<a id="fuzzing"></a>

### Fuzzing và kiểm thử ký hiệu

| Công cụ | Cài đặt theo nguồn | Mục đích |
|---|---|---|
| Foundry fuzz | Tích hợp sẵn | Tự sinh giá trị cho tham số của hàm test |
| Echidna | `brew install echidna` | Fuzz các chuỗi thao tác có trạng thái |
| Medusa | Bản phát hành GitHub | Fuzzer của Trail of Bits |
| Halmos | `pip install halmos` | Kiểm thử ký hiệu |

<a id="on-chain-investigation"></a>

### Điều tra giao dịch trên chuỗi

| Công cụ | Địa chỉ | Mục đích |
|---|---|---|
| Phalcon | blocksec.com | Xem và debug trace giao dịch |
| Tenderly | tenderly.co | Tạo fork và mô phỏng giao dịch |
| Dedaub | dedaub.com | Dịch ngược bytecode chưa có source được xác minh |
| Solodit | solodit.cyfrin.io | Tìm báo cáo audit; nguồn ghi hơn 50K finding |

<a id="defi-hack-reproduction"></a>

### Tái hiện sự cố DeFi để học

```bash
git clone https://github.com/SunWeb3Sec/DeFiHackLabs
cd DeFiHackLabs && git submodule update --init --recursive
forge test -vvv --contracts src/test/2025-01/SomeHack_exp.sol
# Nguồn ghi hơn 572 bản tái hiện sự cố ở thời điểm tài liệu được viết.
```

<a id="key-github-repos"></a>

## Các repo tham khảo

- [DeFiHackLabs](https://github.com/SunWeb3Sec/DeFiHackLabs): tái hiện sự cố bằng Foundry; nguồn ghi hơn 572 trường hợp.
- [DeFiVulnLabs](https://github.com/SunWeb3Sec/DeFiVulnLabs): test chạy được cho các nhóm lỗi; nguồn ghi 48 nhóm.
- [forge-poc-templates](https://github.com/immunefi-team/forge-poc-templates): mẫu PoC của Immunefi.
- [building-secure-contracts](https://github.com/crytic/building-secure-contracts): hướng dẫn từ Trail of Bits.
- [not-so-smart-contracts](https://github.com/crytic/not-so-smart-contracts): mẫu lỗi trong hợp đồng.
- [solcurity](https://github.com/transmissions11/solcurity): danh sách kiểm tra khi kiểm toán.
- [Awesome-web3-Security](https://github.com/Anugrahsr/Awesome-web3-Security): tổng hợp tài nguyên Web3.

<a id="audit-contest-platforms"></a>

## Nền tảng chương trình/cuộc thi audit

Thông tin mô tả và số tiền ở đây thuộc nguồn gốc, không phải điều kiện hiện hành đã xác minh.

| Nền tảng | Địa chỉ | Ghi chú của nguồn |
|---|---|---|
| Immunefi | immunefi.com/bug-bounty/ | Hơn $100M đã trả, hơn $190B giá trị được bảo vệ |
| Code4rena | code4rena.com | Audit cạnh tranh, nhiều báo cáo để nghiên cứu |
| Sherlock | sherlock.xyz | Sàng lọc bởi chuyên gia; nguồn nêu stake $250 mỗi submission |
| Cantina | cantina.xyz | Nền tảng của Spearbit |
| CodeHawks | codehawks.cyfrin.io | Của Cyfrin, có First Flights cho người mới |

<a id="community--staying-current"></a>

## Theo dõi kiến thức mới

- [Rekt News](https://rekt.news): phân tích sau các sự cố lớn.
- [DeFiLlama Hacks](https://defillama.com/hacks): theo dõi sự cố.
- [Solodit](https://solodit.cyfrin.io): tìm finding để học theo loại giao thức.
- Các tài khoản Twitter/X nguồn gợi ý: `@immunefi`, `@samczsun`, `@bytes032`, `@0xOwenThurm`, `@PatrickAlphaC`.
