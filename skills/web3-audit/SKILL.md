---
name: web3-audit
description: "Hướng dẫn kiểm tra hợp đồng Solidity/Rust theo 10 nhóm lỗi DeFi: sai lệch số liệu, kiểm soát quyền, thiếu nhánh xử lý, điều kiện biên, oracle, ERC4626, reentrancy, flash loan, phát lại chữ ký và proxy. Có tiêu chí chọn mục tiêu, ví dụ mã, mẫu tìm kiếm và khung PoC Foundry để chứng minh tác động."
---

# Kiểm tra bảo mật hợp đồng thông minh Web3

Tài liệu giúp chọn mục tiêu phù hợp, tìm nguyên nhân lỗi theo 10 nhóm và viết phép thử tái hiện bằng Foundry. Các tỷ lệ, số tiền thưởng và ví dụ sự cố dưới đây được giữ theo bản gốc để hiểu cách tác giả ưu tiên kiểm thử.

## Sàng lọc trước khi đọc sâu mã nguồn

Bản gốc dẫn kinh nghiệm ZKsync: TVL 322 triệu USD, đã được OZ kiểm toán, 750.000 dòng mã và 5 phiên kiểm tra nhưng không tìm được lỗi. Ý chính là hệ thống lớn, đã kiểm toán kỹ có thể tốn rất nhiều thời gian.

Cân nhắc bỏ qua khi TVL dưới 500.000 USD; giao thức đơn giản đã có ít nhất hai đợt kiểm toán hàng đầu như Halborn/ToB/Cyfrin/OpenZeppelin; hoặc mã dưới 500 dòng chỉ có một luồng A→B→C. Công thức sàng lọc của tác giả là `max_realistic_payout = min(10% × TVL, program_cap)`; dưới 10.000 USD thì không ưu tiên.

Nếu phiên bản hiện tại đã được OZ/ToB/Cyfrin kiểm toán và mã trên 500.000 dòng, tác giả ước lượng có thể cần hơn 40 giờ cho một phát hiện. Chỉ cân nhắc nếu mức thưởng tối thiểu trên 50.000 USD và đã hiểu riêng giao thức đó.

Chấm điểm mục tiêu, từ 6/10 thì tiếp tục: TVL trên 10 triệu USD +2; thưởng Critical trên Immunefi ít nhất 50.000 USD +2; phiên bản hiện tại chưa có kiểm toán hàng đầu +2; triển khai chưa đến 30 ngày +1; đã từng kiểm thử giao thức +1; có mã nguồn và chú thích NatSpec +1; có proxy nâng cấp được +1.

## Quy tắc quan trọng nhất: so sánh các hàm cùng nhóm

Nếu `vote()` có modifier kiểm soát, kiểm tra cả `poke()`, `reset()`, `harvest()`. Hàm tương tự nhưng thiếu cùng bước bảo vệ có thể là nơi phát sinh lỗi. Bản gốc liên hệ quy tắc này với 19% phát hiện Critical.

## 1. Các biến kế toán không được cập nhật đồng bộ

Hai biến phải phản ánh cùng một trạng thái nhưng một nhánh chỉ sửa A mà quên B. Mã phía sau dùng B đã cũ để tính giá trị, tạo số dư hoặc lợi nhuận không có thật. Ví dụ `Real Value = A - B`: A thay đổi nhưng B không đổi khiến giá trị nhìn có vẻ lớn hơn thực tế. Bản gốc xếp nhóm này đầu bảng, 28% lỗi Critical trên Immunefi.

Ba dạng: Yeet cập nhật totalSupply trước khi số dư aToken thay đổi, tạo “lợi nhuận ảo” và có 35 báo cáo trùng; Alchemix V3 có nhánh trả về sớm bỏ cập nhật cumulativeEarmarked/redemptionWeight/totalDebt; và tính shares trước khi cập nhật assets khiến tỷ giá sai.

```solidity
function startUnstake(uint256 amount) external {
    totalSupply -= amount;  // Giảm giá trị TRƯỚC khi chuyển token
    // aToken.balanceOf(this) vẫn phản ánh giá trị cũ
    // yieldAmount = aToken.balanceOf - totalSupply → lợi nhuận không có thật
}
```

```solidity
function claimRedemption(uint256 tokenId) external {
    if (transmuter.balance >= amount) {
        transmuter.transfer(user, amount);
        _burn(tokenId);
        return;  // THOÁT SỚM — cumulativeEarmarked, _redemptionWeight, totalDebt không được cập nhật
    }
    // Nhánh xử lý đầy đủ cập nhật đúng mọi biến trạng thái
    alchemist.redeem(...);
}
```

```solidity
function deposit(uint256 amount) external {
    _shares = (amount * totalShares) / totalAssets;  // Tính toán TRƯỚC khi nhận tiền gửi
    totalAssets += amount;   // Tài sản được thêm SAU khi tính cổ phần → tỷ lệ sai
}
```

Tìm tất cả biến kế toán và lệnh return sớm; đối chiếu xem những cập nhật ở nhánh thông thường có bị bỏ qua không:

```bash
# Tìm mọi biến dùng để ghi nhận số dư, nguồn cung và nghĩa vụ thanh toán
grep -rn "totalSupply\|totalShares\|totalAssets\|totalDebt\|cumulativeReward\|rewardPerShare" contracts/

# Tìm mọi lệnh thoát sớm trong các hàm claim/redeem
grep -rn "\breturn\b" contracts/ -B3 | grep -B3 "if\b"

# Với mỗi nhánh thoát sớm, xác định cập nhật trạng thái nào của nhánh bình thường bị bỏ qua
```

## 2. Kiểm soát quyền truy cập

Bản gốc nêu 19% lỗi Critical thuộc nhóm này và dẫn thiệt hại 953 triệu USD trong năm 2024. Các mẫu cần phân biệt:

- Hàm cùng nhóm thiếu modifier, như poke không có onlyNewEpoch.
- Kiểm tra một token tồn tại nhưng không kiểm tra người gọi sở hữu nó, như split chỉ dùng _requireOwned.
- Modifier dùng if rồi im lặng bỏ qua thay vì require/revert, khiến lời gọi không bị từ chối đúng cách.
- Hàm initialize thiếu bảo vệ khởi tạo; cần xem initializer và _disableInitializers.

```solidity
function vote(uint256 tokenId) external onlyNewEpoch(tokenId) {  // Có cơ chế bảo vệ
function reset(uint256 tokenId) external onlyNewEpoch(tokenId) { // Có cơ chế bảo vệ
function poke(uint256 tokenId) external {                         // KHÔNG CÓ BẢO VỆ → có thể phát hành FLUX không giới hạn
}
```

```solidity
function split(uint256 tokenId, uint256 amount) external {
    _requireOwned(tokenId);  // Chỉ kiểm tra token TỒN TẠI, không kiểm tra người gọi SỞ HỮU token
    _burn(tokenId);
    _mint(msg.sender, amount);  // Kẻ tấn công lấy token không thuộc mình
}
```

```solidity
// CÓ LỖI — người không phải quản trị viên vẫn đi qua mà không bị từ chối:
modifier onlyAdmin() {
    if (msg.sender == admin) {
        _;  // Phần thân modifier chỉ chạy cho quản trị viên, nhưng trường hợp khác không bị revert
    }
}
// SỬA: require(msg.sender == admin, "Not admin"); _;
```

```solidity
function initialize(address _owner) public {  // THIẾU modifier initializer
    owner = _owner;  // Bất kỳ ai gọi cũng có thể trở thành chủ sở hữu
}
// Cách sửa: constructor() { _disableInitializers(); }
```

```bash
# Tìm các hàm cùng nhóm: TẤT CẢ có dùng cùng tập modifier bảo vệ không?
grep -rn "function vote\|function poke\|function reset\|function update\|function claim\|function harvest" contracts/ -A2

# Kiểm tra quyền sở hữu: chỉ kiểm tra tồn tại hay thực sự kiểm tra chủ sở hữu?
grep -rn "_requireOwned\|ownerOf\|_isApprovedOrOwner\|_checkAuthorized" contracts/ -B5

# Modifier bỏ qua kiểm tra mà không báo lỗi
grep -rn "modifier\b" contracts/ -A8 | grep -B3 "if (" | grep -v "require\|revert"

# Hàm khởi tạo chưa được bảo vệ/khởi tạo đúng
grep -rn "function initialize\b" contracts/ -A3
grep -rn "_disableInitializers()" contracts/
```

Các ví dụ được nêu: Wormhole — proxy UUPS chưa khởi tạo, thưởng 10 triệu USD; ZeroLend — split kiểm tra tồn tại thay vì sở hữu; Alchemix — poke thiếu onlyNewEpoch; Parity — initWallet trong thư viện thiếu kiểm soát, khiến 150 triệu USD bị đóng băng. Hai ví dụ giữa không ghi số thưởng.

## 3. Một nhánh xử lý thiếu thao tác cần thiết

Theo bản gốc, nhóm này chiếm 17% lỗi Critical. So sánh các cặp hàm tạo/cập nhật/hủy hoặc deposit/mint/withdraw/redeem: thao tác A thay đổi trạng thái hoặc nhận token thì thao tác đối ứng B có hoàn tác, hoàn tiền hoặc kiểm tra tương đương không?

Ba ví dụ: ThunderNFT cập nhật giá lệnh nhưng quên hoàn tiền khi giá giảm; Plume khớp một phần nhưng chỉ hoàn ETH, không hoàn ERC20; MetaPool mint bỏ qua kiểm tra nhận tài sản vốn có trong deposit.

```solidity
function place_order(OrderInput calldata order) external {
    token.safeTransferFrom(msg.sender, address(this), order.price);  // Nhận token vào hợp đồng
    orders[orderId] = order;
}
function update_order(OrderInput calldata updatedOrder) external {
    // LỖI: không hoàn token cho lệnh bán khi giá giảm → token bị kẹt vĩnh viễn
    orders[orderId] = updatedOrder;
}
```

```solidity
function swapForETH(uint256 amountIn) external {
    token.safeTransferFrom(msg.sender, address(this), amountIn);
    uint256 filled = dex.swap(amountIn);  // Lệnh có thể chỉ được khớp một phần
    _refundExcessEth(amountIn - filled);  // LỖI: chỉ hoàn ETH, không hoàn ERC20
}
```

```solidity
function deposit(uint256 assets, address receiver) public override {
    shares = _deposit(assets, receiver);  // Có kiểm tra tài sản thực nhận
}
function mint(uint256 shares, address receiver) public override {
    assets = convertToAssets(shares);
    _mint(receiver, shares);  // THIẾU kiểm tra của _deposit() → phát hành token mà không nhận tài sản
}
```

```bash
grep -rn "function place_\|function create_\|function add_\|function open_" contracts/ -A5
grep -rn "function update_\|function modify_\|function cancel_" contracts/ -A5
grep -rn "safeApprove\b" contracts/    # Gọi safeApprove mà chưa đưa mức cấp phép về 0
grep -rn "delete\b" contracts/ -B5 -A5  # Xóa dữ liệu trước khi thao tác hoàn tất
grep -rn "function deposit\|function mint\|function withdraw\|function redeem" contracts/ -A10
```

Ngoài các cặp hàm, xem safeApprove có đặt về 0 trước không và thao tác delete có xảy ra trước khi toàn bộ công việc hoàn tất không.

## 4. Sai một đơn vị hoặc sai điều kiện biên

Bản gốc liên hệ nhóm này với 22% lỗi High. Với mọi so sánh `A > B`, hỏi riêng trường hợp `A == B`. Ví dụ VeChain Stargate dùng dấu so sánh sai ở chu kỳ nhận thưởng, dẫn đến tính phần thưởng sau lúc thoát.

```solidity
// VeChain Stargate — rút phần thưởng sau khi đã thoát:
function _claimableDelegationPeriods(address delegator) internal view returns (uint256) {
    if (endPeriod > nextClaimablePeriod) {  // LỖI: phải dùng >=
        return 0;  // Người đã thoát không nhận được gì
    }
    return nextClaimablePeriod - lastClaimedPeriod;  // Phần thưởng của giai đoạn SAU khi thoát
}
```

Sáu vị trí cần kiểm tra: ranh giới period/epoch; thời điểm bằng deadline; điều kiện break; chỉ số mảng bằng array.length; số dư vừa đủ rút hết; và làm tròn khiến đầu ra bằng 0 dù lẽ ra phải khác 0.

```bash
# Kiểm tra giá trị biên trong phép so sánh
grep -rn "Period\|Epoch\|Round\|Deadline\|period\|epoch\|deadline" contracts/ -A3 | grep "[<>][^=]"

# Điều kiện thoát vòng lặp.
grep -rn "\bbreak\b" contracts/ -B10

# Lỗi lệch một đơn vị khi truy cập mảng
grep -rn "\.length\s*-\s*1\|i\s*<=\s*.*\.length\b" contracts/
```

## 5. Nguồn giá oracle và khả năng thao túng giá

Oracle là nguồn dữ liệu giá mà hợp đồng tin cậy. Bản gốc nêu nhóm này chiếm 12% báo cáo, dẫn Mango 117 triệu USD và Curve 70 triệu USD.

- **Giá quá cũ:** đọc latestRoundData nhưng không xét updatedAt; kiểm tra tuổi giá và giá phải dương.
- **Độ bất định của Pyth:** dùng getPriceUnsafe nhưng bỏ qua p.conf. Ví dụ yêu cầu khoảng bất định không vượt 10% giá.
- **Cửa sổ TWAP quá ngắn:** bản gốc đối chiếu cửa sổ 60 giây với 1.800 giây, yêu cầu xem khả năng thao túng bằng thanh khoản ngắn hạn.
- **Chỉ có một nguồn:** dùng giá spot Uniswap làm nguồn duy nhất. Mẫu sửa được nêu là Chainlink chính, Uniswap TWAP dự phòng và kiểm tra độ lệch giữa nguồn.

```solidity
// CÓ LỖI:
(, int256 price,,,) = priceFeed.latestRoundData();
return uint256(price);  // Nếu node Chainlink ngừng cập nhật, hàm tiếp tục trả giá cũ không giới hạn thời gian

// CÁCH SỬA:
(, int256 price,, uint256 updatedAt,) = priceFeed.latestRoundData();
require(block.timestamp - updatedAt <= MAX_PRICE_AGE, "Stale price");
require(price > 0, "Invalid price");
```

```solidity
// CÓ LỖI:
PythStructs.Price memory p = pyth.getPriceUnsafe(priceFeed);
return p.price;  // Bỏ qua p.conf, tức khoảng tin cậy của giá

// CÁCH SỬA:
require(p.conf * 10 <= uint64(p.price), "Price too uncertain");
// Trong ví dụ này, conf lớn hơn 10% giá được coi là không đáng tin cậy
```

```solidity
// CÓ RỦI RO: TWAP chỉ có cửa sổ 60 giây
uint32[] memory secondsAgos = new uint32[](2);
secondsAgos[0] = 60; secondsAgos[1] = 0;
// Khoản vay nhanh có thể hỗ trợ thao túng giá; cần xem khả năng duy trì biến động trong cửa sổ 60 giây

// Ví dụ sửa: dùng TWAP tối thiểu 1800 giây (30 phút); thông số thực tế cần phù hợp thị trường
```

```solidity
// CÓ LỖI: chỉ dùng giá tức thời của Uniswap
uint price = getUniswapSpotPrice(token);  // Có thể bị thao túng bằng khoản vay nhanh

// Ví dụ sửa: ưu tiên Chainlink, dự phòng bằng TWAP Uniswap và kiểm tra hai nguồn không chênh lệch quá mức
```

```bash
# Thiếu kiểm tra dữ liệu giá đã cũ.
grep -rn "latestRoundData" contracts/ -A5 | grep -v "updatedAt\|timestamp"

# Khi dùng giá Pyth, có kiểm tra khoảng tin cậy không?
grep -rn "getPriceUnsafe\|getPrice\b" contracts/ -A8 | grep -v "conf\|confidence"

# Đánh dấu TWAP có cửa sổ quá ngắn để xem xét
grep -rn "secondsAgo\|TWAP\|cardinality" contracts/ -A5
```

## 6. Vault ERC4626

Với vault gần rỗng, người gửi đầu tiên có thể nhận share, chuyển thêm tài sản trực tiếp rồi làm tỷ lệ quy đổi thay đổi. Tiền gửi sau có thể bị làm tròn thành 0 share. Ví dụ dùng virtual shares của OpenZeppelin v4.9+ và decimalsOffset 9 để giảm hướng thao túng này.

```solidity
// CÓ LỖI — tấn công người gửi tiền đầu tiên:
// 1. Kẻ tấn công gửi 1 wei → nhận 1 cổ phần
// 2. Chuyển thẳng một lượng lớn tài sản vào hợp đồng bằng transfer thay vì deposit
// 3. Tỷ lệ lúc này: 1 cổ phần = (1 + tài sản chuyển thêm)
// 4. Nạn nhân gửi tiền → bị làm tròn xuống 0 cổ phần → tài sản có thể rơi vào tay kẻ tấn công

// Cách phòng vệ: cổ phần ảo, ví dụ cơ chế trong OpenZeppelin v4.9+
function _decimalsOffset() internal view virtual override returns (uint8) {
    return 9;  // Ví dụ thêm 1e9 cổ phần ảo và phần tài sản ảo tương ứng trong công thức để giảm khả năng thao túng
}
```

Một hướng khác là chuyển share nhưng không chuyển bản ghi stake/lock tương ứng, khiến người nhận không redeem được và tài sản bị kẹt, như mẫu Belong.

```solidity
// CÓ LỖI: cổ phần được chuyển nhưng bản ghi khóa vẫn thuộc chủ cũ
// → Cổ phần bị kẹt, không thể đổi lại tài sản → đóng băng vĩnh viễn theo mẫu lỗi Belong
function transfer(address to, uint256 amount) external override {
    _transfer(msg.sender, to, amount);  // Chuyển cổ phần
    // THIẾU: chuyển bản ghi khóa từ msg.sender sang to
}
```

```bash
grep -rn "function transfer\|function transferFrom" contracts/ -A15
grep -rn "function deposit\|function mint\|function withdraw\|function redeem" contracts/ -A10
```

## 7. Gọi lại trước khi trạng thái được cập nhật — reentrancy

Các biến thể gồm gọi lại cùng hàm, hàm khác trong cùng hợp đồng, thông qua hợp đồng khác hoặc chỉ gọi hàm view nhưng đọc trạng thái đã cũ. Mẫu CEI là kiểm tra điều kiện → cập nhật trạng thái → tương tác bên ngoài.

```solidity
// CÓ LỖI: cập nhật trạng thái sau khi tương tác bên ngoài
function withdraw(uint256 amount) external {
    require(balances[msg.sender] >= amount);
    (bool success,) = msg.sender.call{value: amount}("");  // TƯƠNG TÁC trước
    require(success);
    balances[msg.sender] -= amount;  // CẬP NHẬT sau → tạo cơ hội gọi lại vào hợp đồng
}

// CÁCH SỬA theo CEI: kiểm tra, cập nhật trạng thái, rồi tương tác bên ngoài
function withdraw(uint256 amount) external {
    require(balances[msg.sender] >= amount);  // KIỂM TRA
    balances[msg.sender] -= amount;            // CẬP NHẬT TRẠNG THÁI
    (bool success,) = msg.sender.call{value: amount}("");  // TƯƠNG TÁC ở cuối
    require(success);
}
```

Tìm lời gọi ngoài trước cập nhật trạng thái, kiểm tra nonReentrant trên withdraw/redeem/claim và nơi lưu khóa bảo vệ reentrancy:

```bash
# Tìm lời gọi bên ngoài xảy ra trước khi cập nhật trạng thái
grep -rn "\.call{value\|safeTransfer\|transfer(" contracts/ -B10 | grep -v "require\|revert"

# Tìm hàm quan trọng thiếu modifier nonReentrant
grep -rn "function withdraw\|function redeem\|function claim" contracts/ -A2 | grep -v "nonReentrant"

# Vị trí lưu trữ của khóa chống gọi lại
grep -rn "nonReentrant\|ReentrancyGuard\|_notEntered" contracts/
```

## 8. Tác động của flash loan

Flash loan cho mượn và hoàn trả trong cùng giao dịch. Ví dụ gốc: vay 100 triệu USD từ Aave, thay đổi giá spot trong Uniswap, khiến giao thức chấp nhận khoản vay thiếu thế chấp, vay tối đa rồi trả flash loan. Điểm cần kiểm tra là giao thức có tin giá tức thời dễ thay đổi không.

```solidity
// Luồng tấn công minh họa:
// 1. Vay nhanh 100 triệu USD từ Aave
// 2. Bán mạnh token vào pool Uniswap → làm giảm giá tức thời
// 3. Giao thức đọc giá tức thời Uniswap → có thể chấp nhận khoản vay thiếu tài sản bảo đảm
// 4. Vay tối đa theo mức định giá tài sản bảo đảm đã bị thao túng
// 5. Trả khoản vay nhanh và giữ chênh lệch
```

Xem getReserves, getAmountsOut và slot0; giá spot lấy trực tiếp từ reserve hoặc slot0 là tín hiệu cần kiểm tra kỹ:

```bash
grep -rn "getReserves\|getAmountsOut\|slot0\b" contracts/ -A5
# Giá tức thời lấy từ số dư dự trữ có thể bị thao túng bằng khoản vay nhanh
# slot0 chứa giá tức thời Uniswap V3 → có thể bị thao túng
```

## 9. Phát lại chữ ký

Nếu dữ liệu ký thiếu nonce, cùng chữ ký có thể được dùng nhiều lần. Nếu thiếu chain ID, nó có thể còn hợp lệ ở mạng khác hoặc fork. Khi đọc ecrecover/ECDSA.recover, kiểm tra dữ liệu ký có nonce, chainId và địa chỉ hợp đồng không.

```solidity
// CÓ LỖI:
function permit(address owner, address spender, uint256 value,
                uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
    bytes32 hash = keccak256(abi.encodePacked(owner, spender, value, deadline));
    // THIẾU nonce → một chữ ký có thể được dùng nhiều lần
    require(ecrecover(hash, v, r, s) == owner);
}
```

```solidity
// CÓ LỖI: chữ ký hợp lệ trên mainnet, testnet và các bản fork
bytes32 hash = keccak256(abi.encodePacked(params));
// THIẾU block.chainid trong dữ liệu băm → chữ ký có thể dùng lại trên chain khác
```

```bash
grep -rn "ecrecover\|ECDSA\.recover" contracts/ -B20
# Kiểm tra dữ liệu băm được ký có gồm nonce, chainId và địa chỉ hợp đồng không

grep -rn "nonce\|_nonces\|nonces\[" contracts/
```

## 10. Proxy và nâng cấp

Ba hướng được nêu: layout storage va chạm khiến một trường ghi đè trường khác; implementation có thể bị initialize trực tiếp; hoặc delegatecall đến địa chỉ do người gọi kiểm soát. Đối chiếu cách dùng EIP-1967, _IMPLEMENTATION_SLOT, initializer và _disableInitializers.

```solidity
// Hợp đồng triển khai và proxy dùng chung bố cục lưu trữ khi delegatecall
// Ô lưu trữ số 0 của proxy: _owner
// Ô lưu trữ số 0 của hợp đồng triển khai: _initialized
// → Ghi _initialized có thể ghi đè _owner nếu bố cục xung đột
```

```solidity
// Nếu hợp đồng triển khai cho phép khởi tạo trực tiếp, người bất kỳ có thể chiếm quyền sở hữu nó
// Luồng minh họa: initialize() trên hợp đồng triển khai → upgradeTo() → thay logic nếu cấu hình cho phép
```

```solidity
function execute(address target, bytes calldata data) external onlyOwner {
    target.delegatecall(data);  // target đã được kiểm tra, nhưng điều gì xảy ra nếu khóa của owner bị chiếm?
}
```

```bash
# Bảo vệ bước khởi tạo UUPS
grep -rn "function initialize\b\|_disableInitializers\|initializer" contracts/

# Kiểm tra delegatecall
grep -rn "delegatecall\b" contracts/ -B3 -A5

# Bố cục lưu trữ: proxy có dùng các ô theo EIP-1967 không?
grep -rn "0x360894\|EIP1967\|_IMPLEMENTATION_SLOT" contracts/
```

## Khung PoC Foundry

PoC dùng fork tại block xác định, nạp hợp đồng mục tiêu và số dư kiểm thử, chạy chuỗi thao tác dưới danh tính người tấn công rồi kiểm tra kết quả. Các phần giữ chỗ trong mẫu phải được thay bằng dữ kiện của phép thử.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "forge-std/Test.sol";
import "../src/VulnerableContract.sol";

contract ExploitTest is Test {
    VulnerableContract target;
    address attacker = makeAddr("attacker");
    address victim = makeAddr("victim");

    function setUp() public {
        // Tạo bản fork mainnet tại block cụ thể
        vm.createSelectFork("mainnet", BLOCK_NUMBER);

        // Triển khai hoặc nạp hợp đồng đích
        target = VulnerableContract(TARGET_ADDRESS);

        // Cấp số dư cho tài khoản thử nghiệm
        deal(address(token), attacker, INITIAL_BALANCE);
        deal(address(token), victim, VICTIM_BALANCE);
    }

    function test_exploit() public {
        console.log("Attacker balance before:", token.balanceOf(attacker));

        vm.startPrank(attacker);

        // Bước 1: Thiết lập điều kiện
        // Bước 2: Thực hiện khai thác minh họa
        // Bước 3: Xác minh ảnh hưởng

        vm.stopPrank();

        console.log("Attacker balance after:", token.balanceOf(attacker));
        assertGt(token.balanceOf(attacker), INITIAL_BALANCE, "Exploit failed");
    }
}
```

### Các cheatcode thường dùng

prank/startPrank đổi danh tính lời gọi; deal đặt số dư; warp/roll đặt thời gian và block; createSelectFork chọn trạng thái mạng; expectRevert kiểm tra lỗi mong đợi; label đặt tên cho trace; assume loại đầu vào fuzz không phù hợp.

```solidity
vm.prank(address)           // Lời gọi tiếp theo đến từ địa chỉ này
vm.startPrank(address)      // Mọi lời gọi đến từ địa chỉ này cho tới stopPrank()
vm.deal(address, amount)    // Đặt số dư ETH
deal(token, address, amount) // Đặt số dư ERC20
vm.warp(timestamp)          // Đặt block.timestamp
vm.roll(blockNumber)        // Đặt block.number
vm.createSelectFork("mainnet", blockNumber)  // Tạo bản fork mainnet
vm.expectRevert(bytes)      // Lời gọi tiếp theo phải revert
vm.label(address, "name")   // Đặt nhãn cho kết quả truy vết
vm.assume(condition)        // Fuzz: loại đầu vào không thỏa điều kiện
```

### Chạy kiểm thử

```bash
# Chạy một kiểm thử cụ thể
forge test --match-test test_exploit -vvvv

# Chạy với bản fork
forge test --match-test test_exploit -vvvv --fork-url $MAINNET_RPC

# Báo cáo gas
forge test --gas-report

# Đo độ bao phủ kiểm thử
forge coverage --report summary
```
