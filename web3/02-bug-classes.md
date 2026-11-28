---
name: web3-bug-classes
description: "Tra cứu 10 nhóm lỗi hợp đồng DeFi: sai lệch sổ sách, phân quyền, nhánh xử lý thiếu, điều kiện biên, nguồn giá, vault ERC4626, gọi lại, vay tức thời, dùng lại chữ ký và nâng cấp proxy. Mỗi nhóm giải thích nguyên nhân, cách đọc mã, cách kiểm chứng và dấu hiệu loại trừ."
---

# 10 nhóm lỗi thường gặp trong hợp đồng DeFi

Chương này giúp bạn đi từ một dấu hiệu trong mã đến giả thuyết có thể kiểm tra. Mỗi nhóm gồm nguyên nhân, ví dụ, lệnh tìm kiếm và điều kiện khiến giả thuyết không còn phù hợp. Kết quả grep chỉ là điểm bắt đầu; cần theo toàn bộ luồng xử lý và chứng minh hậu quả.

Các tỷ lệ, tiền thưởng và thiệt hại bên dưới là số liệu được bản gốc dẫn lại tại thời điểm viết, không phải thống kê đã được kiểm chứng lại trong lần dịch này. Tiền thưởng cho người báo lỗi và tiền thiệt hại của sự cố là hai loại số khác nhau.

## 1. Các biến ghi sổ không còn khớp nhau

Bản gốc xếp nhóm này đầu bảng, với 28% lỗi Critical trong tập số liệu được dẫn. Hình dung giao thức có hai sổ: một sổ ghi tài sản đang giữ, một sổ ghi nghĩa vụ phải trả. Một nhánh sửa sổ thứ nhất nhưng bỏ quên sổ thứ hai; phép tính sau đó coi phần chênh lệch là lợi nhuận hoặc tài sản bảo đảm thật.

Ví dụ, nếu lợi nhuận được tính bằng `A - B`, cập nhật riêng `B` có thể làm xuất hiện “lợi nhuận ảo” dù tài sản thực tế không tăng:

```solidity
// TRƯỚC: trạng thái chính xác
// aToken.balanceOf(this) = 1000 (gốc + lợi nhuận)
// totalSupply = 1000 (chỉ phần gốc)
// yield = 1000 - 1000 = 0 → đúng

// Kẻ tấn công gọi startUnstake:
totalSupply -= amount;  // Giảm giá trị TRƯỚC khi chuyển token
// totalSupply lúc này = 900
// aToken.balanceOf vẫn = 1000
// Lợi nhuận hiển thị = 1000 - 900 = 100, nhưng đây là lợi nhuận KHÔNG CÓ THẬT

// Sau đó gọi harvest():
yieldAmount = aToken.balanceOf(this) - totalSupply;
// = 1000 - 900 = 100: lợi nhuận ảo, thực tế không có khoản lãi này
// Giao thức lấy 100 từ tiền gốc rồi phân phối như lợi nhuận
```

### Bốn dạng cần đối chiếu

**Giảm tổng cung trước khi chuyển tài sản.** Trong lúc khoản tiền chưa rời hợp đồng, một phép tính khác lại dùng tổng cung đã giảm. Cần xem trạng thái trung gian này có bị đọc hoặc dùng trong cùng giao dịch hay ở giao dịch tiếp theo không.

```solidity
// Giao thức Yeet: ví dụ được tài liệu gốc ghi nhận có 35 báo cáo trùng:
function startUnstake(uint256 amount) external {
    totalSupply -= amount;  // Giảm giá trị tại đây, nhưng chuyển tài sản xảy ra sau
    // balanceOf(this) - totalSupply lúc này thể hiện lợi nhuận ảo
}
```

**Nhánh xử lý nhanh bỏ qua cập nhật.** Nhánh `return` sớm trả tiền được, nhưng có thể quên giảm nợ, giảm tài sản bảo đảm hoặc đánh dấu yêu cầu đã hoàn thành.

```solidity
// Ví dụ claimRedemption của Alchemix V3:
function claimRedemption(uint256 tokenId) external {
    if (transmuter.balance >= amount) {
        transmuter.transfer(user, amount);
        _burn(tokenId);
        return;  // THOÁT SỚM — cumulativeEarmarked, _redemptionWeight, totalDebt không được cập nhật
    }
    // NHÁNH ĐẦY ĐỦ: cập nhật đúng mọi biến trạng thái
    alchemist.redeem(...);
}
```

**Cộng thưởng vào sai bộ đếm.** Số dư thực tăng mà tổng vốn dùng để tính phần thưởng không tăng tương ứng; phép trừ sau đó có thể sai hoặc bị underflow.

```solidity
// Ví dụ Liquid Staking của Folks Finance:
function addRewards(uint256 amount) external {
    algoBalance += amount;        // Phần thưởng được đưa vào đây
    // THIẾU: TOTAL_ACTIVE_STAKE += amount
}
function withdraw(uint256 shares) external {
    uint256 myAmount = (shares * TOTAL_ACTIVE_STAKE) / totalSupply;
    // TOTAL_ACTIVE_STAKE chưa cộng phần thưởng → phép trừ có thể bị underflow → chức năng bị đóng băng
}
```

**Cập nhật không đúng thứ tự.** Phải xác định tỷ lệ quy đổi dùng trạng thái trước hay sau lần gửi tiền, rồi áp dụng nhất quán. Không thể kết luận lỗi chỉ vì nhìn thấy phép tính nằm trước một phép cộng.

```solidity
// Ví dụ Alchemix:
function deposit(uint256 amount) external {
    _shares = (amount * totalShares) / totalAssets;  // Tính toán TRƯỚC khi nhận tiền gửi
    totalAssets += amount;   // Tài sản được cộng SAU khi đã tính cổ phần
    totalShares += _shares;  // Phép tính cổ phần dùng totalAssets cũ → sai tỷ lệ
}
```

Tìm tất cả biến ghi sổ, sau đó liệt kê từng nơi ghi vào chúng:

```bash
# Liệt kê mọi biến số dư và nguồn cung
grep -rn "totalSupply\|totalShares\|totalAssets\|totalDebt\|totalCollateral\|cumulativeReward\|rewardPerShare" contracts/ | grep -v "//\|test"

# Tìm TẤT CẢ vị trí ghi vào biến quan trọng
grep -rn "totalSupply\s*[-+*]=[^=]\|totalSupply\s*=" contracts/
grep -rn "cumulativeRewardPerShare\s*[-+*]=" contracts/

# Tìm mọi lệnh thoát sớm trong các hàm claim/redeem
grep -rn "\breturn\b" contracts/ -B3 | grep -B3 "if\b"
# Với mỗi nhánh thoát sớm, tìm cập nhật có ở nhánh bình thường nhưng bị thiếu tại đây
```

### Khi nào nên loại giả thuyết?

- Không tồn tại cặp biến hoặc quan hệ bất biến cần giữ đồng bộ.
- Mọi nhánh đều cập nhật đầy đủ, theo cùng quy tắc.
- Trạng thái được sửa trước khi trao quyền điều khiển ra ngoài, và không còn đường đọc trạng thái dở dang.
- Trạng thái trung gian không thể bị quan sát hay sử dụng. Tính nguyên tử của giao dịch chỉ giúp khi không có callback hoặc phép tính nội bộ dùng ngay trạng thái sai.

Các trường hợp bản gốc dẫn: Yeet giảm `totalSupply` trong `startUnstake` trước khi chuyển tiền; Alchemix V3 có nhánh nhanh của `claimRedemption` bỏ ba cập nhật; Folks Finance cộng thưởng vào `algoBalance` mà bỏ `TOTAL_ACTIVE_STAKE`; ResupplyFi liên quan tỷ giá vault gần rỗng; MetaPool có `mint()` bỏ kiểm tra đã có ở `_deposit()`.

## 2. Kiểm soát quyền truy cập

Đây là trường hợp người gọi làm được việc vượt quá quyền của họ: rút tài sản người khác, đổi cấu hình, cấp quyền hoặc nâng cấp hợp đồng. Bản gốc dẫn tỷ lệ 19% lỗi Critical và 953 triệu USD thiệt hại trong năm 2024.

**Một hàm trong cùng nhóm thiếu kiểm tra quyền.** So sánh `vote`, `reset`, `poke` thay vì đọc riêng từng hàm:

```solidity
function vote(uint256 tokenId) external onlyNewEpoch(tokenId) {  // Có cơ chế bảo vệ
function reset(uint256 tokenId) external onlyNewEpoch(tokenId) { // Có cơ chế bảo vệ
function poke(uint256 tokenId) external {                         // KHÔNG CÓ BẢO VỆ
    // Bất kỳ ai cũng gọi poke() không giới hạn trong mỗi epoch
    // poke() phân phối thưởng FLUX → phát hành không giới hạn
}
```

**Kiểm tra tồn tại thay cho kiểm tra chủ sở hữu.** “Token này tồn tại” không đồng nghĩa “người gọi sở hữu token này”.

```solidity
// ZeroLend split() — người bất kỳ có thể lấy token của nạn nhân:
function split(uint256 tokenId, uint256 amount) external {
    _requireOwned(tokenId);  // Chỉ kiểm tra token TỒN TẠI, không kiểm tra người gọi SỞ HỮU token
    _burn(tokenId);
    _mint(msg.sender, amount);  // Kẻ tấn công nhận token không thuộc mình
}
```

**So sánh một giá trị với chính nó.** Điều kiện luôn đúng nên không xác thực được dữ liệu:

```solidity
// Flare FAssets — kiểm tra bằng chứng luôn thành công:
require(
    sourceAddressesRoot == sourceAddressesRoot,  // Luôn đúng vì so sánh giá trị với chính nó!
    "Invalid"
);
```

**Modifier dùng `if` và im lặng bỏ qua.** Trong ví dụ sau, thân hàm chỉ chạy với admin; người khác không được chạy thân hàm, nhưng giao dịch cũng không revert. Vì vậy vấn đề là hành vi trả về/luồng gọi có thể bị hiểu sai, không phải mặc nhiên người ngoài được thực hiện quyền admin như chú thích bản gốc gợi ý.

```solidity
// CÓ LỖI — người không phải quản trị viên vẫn đi qua mà không bị từ chối:
modifier onlyAdmin() {
    if (msg.sender == admin) {
        _;  // Chỉ chạy phần thân modifier khi là quản trị viên
    }
    // Không phải quản trị viên: bỏ qua phần thân modifier nhưng hàm VẪN CHẠY
}

// CÁCH SỬA:
modifier onlyAdmin() {
    require(msg.sender == admin, "Not admin");
    _;
}
```

**Khởi tạo không được bảo vệ.** Nếu bất kỳ ai cũng có thể đặt lại chủ sở hữu, hoặc chiếm lần khởi tạo đầu tiên, họ có thể giành quyền quản trị:

```solidity
contract Vault {
    address public owner;
    function initialize(address _owner) public {  // THIẾU modifier initializer
        owner = _owner;  // Bất kỳ ai cũng có thể gọi và trở thành chủ sở hữu
    }
}
// Cách sửa: constructor() { _disableInitializers(); }
```

```bash
# Tìm các hàm cùng nhóm: TẤT CẢ có dùng cùng tập modifier bảo vệ không?
grep -rn "function vote\|function poke\|function reset\|function update\|function claim\|function harvest" contracts/ -A2

# Mẫu kiểm tra quyền sở hữu: chỉ kiểm tra tồn tại hay kiểm tra đúng chủ sở hữu?
grep -rn "_requireOwned\|ownerOf\|_isApprovedOrOwner\|_checkAuthorized" contracts/ -B5 -A5

# Modifier dùng if nhưng không revert khi điều kiện sai
grep -rn "modifier\b" contracts/ -A8 | grep -B3 "if (" | grep -v "require\|revert\|else.*revert"

# Hàm khởi tạo chưa được bảo vệ/khởi tạo đúng
grep -rn "function initialize\b" contracts/ -A3
grep -rn "_disableInitializers()" contracts/

# Hàm quan trọng thiếu kiểm soát quyền truy cập
grep -rn "function mint\b\|function burn\b\|function emergencyWithdraw\b\|function upgradeTo\b" contracts/ -A3
```

Với từng vai trò đặc quyền, hãy kiểm tra ai cấp, ai thu hồi, địa chỉ nhận quyền ban đầu, khả năng tự cấp thêm quyền, thời gian chờ khi chuyển quyền và trường hợp địa chỉ bằng `address(0)`. Đối chiếu tất cả hằng vai trò dùng trong `onlyRole` với nơi chúng thực sự được cấp.

Có thể loại giả thuyết khi kiểm tra quyền thật sự bao phủ mọi đường vào, hàm nâng cấp được bảo vệ, và quy trình khởi tạo đúng. Chỉ thấy `onlyOwner` hoặc `_disableInitializers()` ở một chỗ chưa chứng minh toàn hệ thống an toàn.

Ví dụ trong nguồn: Wormhole được dẫn với tiền thưởng 10 triệu USD do vấn đề khởi tạo UUPS; ZeroLend nhầm tồn tại với sở hữu; Alchemix thiếu `onlyNewEpoch` ở `poke()`; Flare có điều kiện tự so sánh; Parity có 150 triệu USD bị đóng băng liên quan thư viện `initWallet()`. Con số Parity là tài sản bị đóng băng, không phải tiền thưởng.

## 3. Nhánh xử lý thiếu bước

Nhánh “bình thường” có thể đúng trong khi cập nhật, hủy, xử lý một phần, số lượng bằng 0 hoặc đường tắt lại sai. Hai câu hỏi chính: tài sản đã chuyển thì sổ sách có đổi chưa, và sổ sách đã đổi thì tài sản có thật sự chuyển chưa?

**Sửa lệnh nhưng không hoàn phần chênh lệch:**

```solidity
// ThunderNFT — place_order nhận token nhưng update_order không hoàn lại:
function place_order(OrderInput calldata order) external {
    token.safeTransferFrom(msg.sender, address(this), order.price);  // Nhận token vào hợp đồng
    orders[orderId] = order;
}
function update_order(OrderInput calldata updatedOrder) external {
    if (updatedOrder.price < existingOrder.price) {
        uint256 refund = existingOrder.price - updatedOrder.price;
        // LỖI: không hoàn token cho lệnh bán → token bị kẹt vĩnh viễn
    }
    orders[orderId] = updatedOrder;
}
```

**Khớp một phần nhưng chỉ hoàn ETH, bỏ ERC20:**

```solidity
// Plume — phần hoàn tiền chỉ xử lý ETH, bỏ sót ERC20:
function swapForETH(uint256 amountIn) external {
    token.safeTransferFrom(msg.sender, address(this), amountIn);
    uint256 filled = dex.swap(amountIn);  // Lệnh có thể chỉ được khớp một phần
    _refundExcessEth(amountIn - filled);  // LỖI: chỉ hoàn ETH
    // Nếu dùng ERC20, số token còn lại KHÔNG được hoàn
}
```

**Xóa yêu cầu khỏi hàng đợi dù thực thi thất bại:**

```solidity
// Puffer — xóa trước khi chạy; một phần tử thất bại có thể làm sai trạng thái cả lô:
function executeTransaction(bytes32 txHash) external {
    Transaction memory tx = queue[txHash];
    delete queue[txHash];  // Bị xóa TRƯỚC khi thực hiện
    (bool success,) = tx.target.call{value: tx.value}(tx.data);
    // Trong xử lý theo lô, lỗi một phần tử làm sai trạng thái của cả lô
}
```

**Lần approve tiếp theo không tương thích với allowance còn dư.** Cần xem phiên bản thư viện, hành vi token và việc dùng `forceApprove`/đặt allowance về 0; không phải mọi token đều có cùng yêu cầu.

```solidity
// Plume — mức cấp phép còn dư chặn lần hoán đổi thứ hai:
function executeSwap(uint256 amount) external {
    token.safeApprove(router, amount);    // Cấp phép toàn bộ amount
    uint256 used = router.swap(amount);   // Chỉ khớp một phần: used < amount
    // Mức cấp phép còn dư (amount - used) chưa được xóa
    // Lần gọi sau: safeApprove(router, newAmount) → REVERT vì mức cấp phép hiện tại khác 0
}
// Cách sửa với mẫu này: token.safeApprove(router, 0); trước khi cấp phép mới
```

**`mint()` bỏ bước kiểm tra của `deposit()`:**

```solidity
// MetaPool — mint() bỏ qua kiểm tra mà _deposit() thực hiện:
function deposit(uint256 assets, address receiver) public override returns (uint256 shares) {
    shares = _deposit(assets, receiver);  // Có kiểm tra tài sản thực nhận
}
function mint(uint256 shares, address receiver) public override returns (uint256 assets) {
    assets = convertToAssets(shares);
    _mint(receiver, shares);  // LỖI: phát hành trực tiếp mà không qua kiểm tra của _deposit()
    // _deposit() có kiểm tra: require(actualReceived >= expectedAmount, "Insufficient")
    // mint() bỏ qua bước này → phát hành dù chưa nhận đủ tài sản thực
}
```

### Cách so sánh các hàm cùng họ

1. Ghi lại mọi thay đổi trạng thái của hàm tạo/gửi/mở lệnh.
2. Làm tương tự với hàm sửa/hủy/rút.
3. Ghép từng thay đổi với thao tác hoàn tác hoặc điều chỉnh tương ứng.
4. Đối chiếu từng lần chuyển tiền với xử lý hoàn tiền, kể cả thất bại và khớp một phần.
5. Kiểm tra sự kiện có mô tả đúng kết quả thật không. Thiếu sự kiện không tự động tương đương mất tiền, nhưng có thể khiến hệ thống ngoài chuỗi hiểu sai trạng thái.

```bash
# Tìm cặp hàm tạo/thêm và cập nhật: create/place/add so với update/modify
grep -rn "function place_\|function create_\|function add_\|function open_" contracts/ -A5
grep -rn "function update_\|function modify_\|function edit_\|function change_" contracts/ -A5

# Tìm logic hoàn tiền: có xử lý cả ETH và ERC20 không?
grep -rn "_refundExcess\|refundTokens\|refundAmount\|remainder" contracts/ -A10

# Gọi safeApprove mà chưa đưa mức cấp phép về 0
grep -rn "safeApprove\b" contracts/

# Xóa dữ liệu trước khi thao tác hoàn tất
grep -rn "delete\b" contracts/ -B5 -A5

# ERC4626: đối chiếu deposit() với mint(), withdraw() với redeem()
grep -rn "function deposit\|function mint\|function withdraw\|function redeem" contracts/ -A10
```

Loại giả thuyết nếu các nhánh đều xử lý đủ tài sản và trạng thái, hoàn cả ETH/ERC20, quản lý allowance phù hợp, hoặc thực sự dùng chung logic nội bộ. Các trường hợp nguồn dẫn: Plume bỏ hoàn ERC20 và vướng allowance; ThunderNFT thiếu hoàn tiền khi sửa lệnh bán; Puffer xóa yêu cầu thất bại; LI.FI bỏ kiểm tra danh sách được phép trong thư viện với sự cố 1,7 triệu USD; MetaPool có hai đường gửi tiền kiểm tra khác nhau. Nguồn xếp nhóm này ở 17% lỗi Critical.

## 4. Sai điều kiện biên và lệch một đơn vị

Hãy luôn thử ba giá trị: ngay trước mốc, đúng mốc, ngay sau mốc. Sai khác giữa `>` và `>=` chỉ là lỗi khi trái với quy tắc nghiệp vụ; không thể sửa tất cả `>` thành `>=` theo máy móc. Bản gốc dẫn nhóm này chiếm 22% lỗi High.

Ví dụ mốc kết thúc kỳ nhận thưởng:

```solidity
// VeChain Stargate — rút phần thưởng sau khi thoát:
function _claimableDelegationPeriods(address delegator) internal view returns (uint256) {
    uint256 endPeriod = userInfo[delegator].exitPeriod;

    // LỖI: khi block.period == endPeriod, tức đúng thời điểm thoát, điều kiện trả FALSE
    if (endPeriod > nextClaimablePeriod) {
        return 0;  // Người đã thoát không nhận gì — đúng riêng ở trường hợp này
    }
    // SAI: trường hợp endPeriod == nextClaimablePeriod rơi vào nhánh này
    return nextClaimablePeriod - lastClaimedPeriod;
    // → Trả phần thưởng của kỳ sau khi thoát → có thể liên tục rút thưởng sau khi đã thoát

    // CÁCH SỬA:
    // if (endPeriod >= nextClaimablePeriod) { return 0; }
}
```

### Sáu vị trí nên kiểm tra

**Kỳ/epoch:** mốc đóng kỳ và mốc chuyển sang kỳ mới phải thống nhất.

```bash
grep -rn "period\|epoch\|round" contracts/ -i | grep "[<>][^=]"
# Với mỗi dấu >, xem có cần dùng >= để bao gồm giá trị bằng nhau không
```

**Khóa theo thời gian:** tại đúng giây hết hạn thì đã được rút hay vẫn khóa?

```solidity
// Cần xác định: đúng thời điểm hết hạn thì tài sản còn khóa hay đã mở?
return block.timestamp < users[user].depositTimestamp + lockPeriod;
// Khi timestamp == depositTimestamp + lockPeriod: false → không khóa, tức mở ngay lúc hết hạn
```

**Điều kiện thoát vòng lặp:** tránh xử lý một tuần chưa kết thúc hoặc bỏ sót tuần cuối.

```solidity
// Alchemix — xử lý lợi nhuận theo tuần:
for (uint256 t = weekStart; t <= weekEnd; t += WEEK) {
    if (t > roundedTimestamp) break;  // LỖI: điều kiện phải là t >= roundedTimestamp
    // Khi t == roundedTimestamp, vòng lặp không dừng → xử lý tuần chưa hoàn tất
    // → Lưu đệm nguồn cung tại thời điểm sai → có thể chia cho 0 khi nhận thưởng
}
```

```bash
grep -rn "\bbreak\b" contracts/ -B5
# Với mỗi break, kiểm tra có cần dừng cả khi hai giá trị bằng nhau không
```

**Chỉ số mảng:** mảng dài `n` có chỉ số cuối `n - 1`; mảng rỗng cũng cần được xét riêng.

```solidity
for (uint256 i = 0; i <= array.length; i++) {  // Điều kiện phải là i < array.length
    process(array[i]);  // array[array.length] vượt giới hạn mảng → revert
}
```

```bash
grep -rn "\.length\s*-\s*1\|i\s*<=\s*.*\.length\b" contracts/
```

**Số lượng/số dư:** có cho phép rút đúng toàn bộ số dư hay luôn để lại một đơn vị?

```solidity
require(balanceOf(msg.sender) >= amount);  // Cho phép rút đúng toàn bộ số dư
// So sánh với trường hợp sau:
require(balanceOf(msg.sender) > amount);   // Không thể rút wei cuối cùng
```

**Làm tròn và độ chính xác:** một khoản gửi hợp lệ có bị làm tròn thành 0 share không?

```solidity
// Có đầu vào nào tạo kết quả đúng bằng 0 dù đáng lẽ phải khác 0 không?
uint256 shares = (amount * totalSupply) / totalAssets;
// Số tiền ngay dưới ngưỡng → nhận 0 cổ phần → gửi tiền nhưng không được ghi nhận phần sở hữu
```

```bash
# Các biến biểu diễn giới hạn/ranh giới
grep -rn "Period\|Epoch\|Round\|Index\|Timestamp\|Deadline" contracts/ -A3 | grep "[<>][^=]"
grep -rn "period\|epoch\|round\|deadline\|cutoff\|threshold" contracts/ -A3 | grep "[<>][^=]"

# Điều kiện dừng vòng lặp có bao gồm trường hợp bằng nhau không?
grep -rn "\bbreak\b\|\bcontinue\b" contracts/ -B10
```

Test riêng trường hợp bằng nhau giúp loại nghi vấn. Chú thích nêu ý định chỉ hỗ trợ việc đọc, cần đối chiếu hành vi thật. Nguồn dẫn VeChain Stargate với lỗi nhận thưởng sau khi thoát; Alchemix xử lý tuần chưa hoàn tất dẫn đến chia 0; trường hợp VeChain có ba người cùng báo, minh họa nguy cơ trùng báo cáo.

## 5. Nguồn giá sai hoặc có thể bị thao túng

Oracle là nguồn cung cấp giá cho hợp đồng. Khi giá sai được dùng để định giá tài sản bảo đảm, giao thức có thể cho vay quá mức, thanh lý người còn đủ tài sản, hoặc phát hành tài sản không đủ bảo chứng. Nguồn dẫn 12% báo cáo, cùng các sự cố Mango 117 triệu USD và Curve 70 triệu USD; các sự cố này cần đọc theo bối cảnh riêng, không dùng số tiền để suy ra cơ chế giống nhau.

### Chainlink

**Không kiểm tra giá đã quá cũ:** đọc giá mà bỏ `updatedAt` có thể dùng giá trước khi thị trường biến động.

```solidity
// CÓ LỖI:
(, int256 price,,,) = priceFeed.latestRoundData();
return uint256(price);
// Nếu node Chainlink ngừng hoạt động, giá cuối cùng tiếp tục được trả về không giới hạn thời gian

// CÁCH SỬA:
(, int256 price,, uint256 updatedAt,) = priceFeed.latestRoundData();
require(block.timestamp - updatedAt <= MAX_PRICE_AGE, "Stale price");
require(price > 0, "Invalid price");
return uint256(price);
```

**Không xét sequencer của L2:** cần xử lý lúc sequencer dừng và khoảng ổn định sau khi hoạt động lại, tùy mạng/feed được triển khai.

```solidity
// Trên Arbitrum, Optimism: sequencer ngừng hoạt động có thể khiến giá bị cũ
(, int256 answer, uint256 startedAt,,) = sequencerUptimeFeed.latestRoundData();
require(answer == 0, "Sequencer down");
require(block.timestamp - startedAt >= GRACE_PERIOD, "Grace period active");
```

**Dùng `latestAnswer()` không có thời điểm cập nhật trong giá trị trả về:** khó thực hiện kiểm tra độ mới đầy đủ chỉ bằng lời gọi đó.

```solidity
int256 price = priceFeed.latestAnswer();  // Không trả timestamp → không thể kiểm tra độ mới của giá tại đây
```

### Pyth

Khoảng tin cậy cho biết độ bất định của giá. Khi định giá bảo đảm, cần chính sách xử lý bảo thủ phù hợp; không thể chỉ nhân với mức giá trung tâm rồi bỏ qua độ bất định.

```solidity
// CÓ LỖI: dùng trực tiếp giá mà không xét khoảng tin cậy
PythStructs.Price memory p = pyth.getPriceNoOlderThan(priceId, MAX_AGE);
return amount * uint256(int256(p.price)) / 1e8;  // Định giá tài sản bảo đảm cao hơn thực tế

// Cách xử lý thận trọng:
return amount * uint256(int256(p.price - int64(p.conf))) / 1e8;
```

Một ngưỡng tin cậy chung cho tất cả tài sản cũng có thể quá chặt hoặc quá lỏng:

```solidity
uint256 public constant ORACLE_MAX_CONF_WIDTH = 20;  // Đơn vị BPS; ngưỡng này có thể không phù hợp với tài sản biến động mạnh
```

### Giá tức thời trên AMM và số dư trực tiếp

`getReserves()` của Uniswap V2 hoặc `slot0()` của V3 có thể thay đổi trong giao dịch. Nếu giao thức khác coi giá đó là giá đáng tin để cho vay, kẻ thao túng có thể hưởng lợi.

```solidity
// CÓ LỖI: đọc giá từ getReserves() trong cùng block thực hiện thao tác
(uint112 reserve0, uint112 reserve1,) = pair.getReserves();
return reserve1 * 1e18 / reserve0;  // Giá tức thời có thể bị thao túng bằng khoản vay nhanh

// Luồng minh họa: vay nhanh 10 triệu USDC → hoán đổi → đẩy giá → gửi tài sản → vay → rút tài sản → hoán đổi ngược
```

```solidity
// CÓ LỖI: slot0 có thể bị thao túng trong một block
(uint160 sqrtPriceX96,,,,,,) = pool.slot0();

// Phương án dùng TWAP để giảm rủi ro:
uint32[] memory secondsAgos = new uint32[](2);
secondsAgos[0] = 1800;  // Mốc 30 phút trước
secondsAgos[1] = 0;
(int56[] memory tickCumulatives,) = pool.observe(secondsAgos);
// Cần bảo đảm chi phí thao túng TWAP trong 30 phút lớn hơn lợi nhuận khai thác
```

Tương tự, người ngoài gửi token thẳng vào vault có thể làm thay đổi `balanceOf(this)` mà không đi qua hàm gửi tiền:

```solidity
// CÓ LỖI:
function totalAssets() public view returns (uint256) {
    return token.balanceOf(address(this));  // Có thể bị thao túng bằng cách chuyển thẳng token vào hợp đồng
}
// Tấn công: chuyển thêm token trực tiếp → tăng giá tính toán → vay nhiều hơn
```

```bash
grep -rn "latestRoundData()" contracts/ -A5
# Có lấy updatedAt và kiểm tra block.timestamp - updatedAt <= MAX không?

grep -rn "sequencer\|SEQUENCER\|ArbitrumSequencer" contracts/
# Nếu chạy trên L2, có kiểm tra sequencer không? Thiếu kiểm tra là điểm cần xem xét

grep -rn "slot0\b\|getReserves()" contracts/
# Logic định giá dùng các giá trị này có thể bị thao túng bằng khoản vay nhanh; cần kiểm chứng đường khai thác

grep -rn "latestAnswer()" contracts/
# API cũ; nên xem xét latestRoundData()
```

### Danh sách đối chiếu nguồn giá

- Chainlink: giá dương, thời gian cập nhật hợp lệ, chưa quá cũ; L2 có cơ chế kiểm tra sequencer phù hợp.
- Pyth: xử lý khoảng tin cậy, tuổi giá và ngưỡng riêng theo tài sản.
- AMM: vì sao dùng giá tức thời hay TWAP (giá trung bình theo thời gian), cửa sổ lấy mẫu dài bao nhiêu, thanh khoản có đủ chống thao túng không?
- Vault: định giá bằng sổ nội bộ hay số dư mà ai cũng có thể làm tăng?
- Có giới hạn biến động/cơ chế ngắt khi giá bất thường không?

Nguồn gợi ý cửa sổ TWAP ít nhất 30 phút, nhưng đây không phải bảo đảm an toàn chung. Cần xét thanh khoản, chi phí thao túng và thị trường. Không có chức năng vay cũng chưa đủ loại mọi lỗi giá: vault, phần thưởng hay quy đổi share vẫn có thể dùng giá nhạy cảm. Có thể loại giả thuyết cụ thể nếu giá đang xét chỉ phục vụ thao tác vận hành, không ảnh hưởng quyền nhận tài sản, hoặc biện pháp phòng vệ thực sự chặn đường thao túng đã nêu.

## 6. Vault ERC4626

Vault nhận tài sản và phát hành share, tức phần sở hữu đối với tổng tài sản trong vault. Công thức trực giác là `tài sản trên mỗi share = totalAssets / totalShares`; triển khai thật còn có decimals, offset và làm tròn. Nguồn dẫn Belong, ResupplyFi, Napier, Astaria, Smilee Finance và FlatMoney trong giai đoạn 2024–2025.

### Thổi phồng giá share khi vault mới mở

Kịch bản minh họa: người đầu tiên gửi một lượng cực nhỏ để giữ gần như toàn bộ share, rồi chuyển tài sản trực tiếp vào vault. Người đến sau nhận số share bị làm tròn xuống 0 hoặc quá ít; người đầu tiên rút phần tài sản tương ứng với share của họ. Ví dụ gốc dùng 1 wei và 999.999 USDC để minh họa, nhưng khi viết PoC phải tính đúng đơn vị nhỏ nhất và decimals, không coi các con số khác đơn vị là cùng thang đo.

```solidity
// CÓ LỖI: không có phần bù ảo
function convertToShares(uint256 assets) public view returns (uint256) {
    uint256 supply = totalSupply();
    return supply == 0 ? assets : (assets * supply) / totalAssets();
}

// CÁCH SỬA: dùng phần bù ảo theo mẫu OpenZeppelin
return assets.mulDiv(
    totalSupply() + 10 ** _decimalsOffset(),  // Cộng 1 cổ phần ảo
    totalAssets() + 1,                          // Cộng 1 đơn vị tài sản ảo
    rounding
);
```

### Chuyển share nhưng bỏ quên hồ sơ khóa/thưởng

Nếu số share chuyển từ A sang B mà lịch sử stake hoặc khóa vẫn nằm ở A, người nhận có thể rút sớm, nhận sai thưởng hoặc không rút được.

```solidity
// ERC20 tùy biến có theo dõi thời gian khóa:
mapping(address => Stake[]) public stakes;

function _update(address from, address to, uint256 value) internal override {
    super._update(from, to, value);  // Chỉ chuyển số dư
    // THIẾU: chuyển bản ghi stake từ from sang to
    // Bob có cổ phần nhưng không có bản ghi stake → không thể rút → bị kẹt vĩnh viễn
}
```

### Làm tròn có lợi sai phía

Lặp một thao tác nhỏ có thể tích lũy sai số thành thất thoát. Đối chiếu quy tắc của từng hàm: gửi tài sản thường làm tròn số share xuống; yêu cầu mint một số share cần làm tròn tài sản phải trả lên; withdraw và redeem có hướng tương ứng.

```solidity
// Nếu giao thức luôn làm tròn theo hướng có lợi cho người dùng:
// Đổi 1 wei → nhận lại 1 wei, dù giá trị đúng là 0,5 wei và phải làm tròn xuống
// Lặp lại một triệu lần → có thể rút dần tài sản của pool

// NGUYÊN TẮC: chọn hướng làm tròn thận trọng theo đại lượng cần tính
// Khi tính cổ phần nhận được từ tiền gửi, làm tròn XUỐNG để không cấp thừa cổ phần
// Khi tính tài sản nhận về khi đổi cổ phần, làm tròn XUỐNG để không trả thừa tài sản; các phép tính ngược phải chọn hướng phù hợp
// Nếu làm tròn liên tục có lợi cho người dùng, các giao dịch rất nhỏ có thể rút dần tài sản
```

### Tặng tài sản làm đổi tỷ giá

```solidity
// CÓ LỖI: giá được suy ra từ số dư thô
function totalAssets() public view override returns (uint256) {
    return underlying.balanceOf(address(this));  // Có thể thao túng bằng chuyển khoản trực tiếp
}

// Phương án phòng vệ: theo dõi số liệu nội bộ
uint256 private _trackedBalance;
function totalAssets() public view override returns (uint256) {
    return _trackedBalance;
}
```

```bash
# Kiểm tra trường hợp người gửi tiền đầu tiên
grep -rn "convertToShares\|_convertToShares\|previewDeposit" contracts/ -A5
# Mẫu số có phải totalAssets() + 1 không?
# Tử số có phải totalSupply() + 10**decimalsOffset() không?

# Chuyển token nhưng không chuyển bản ghi stake
grep -rn "_update\b\|function _transfer\b" contracts/ -A10
# Khi from != 0 và to != 0, _update có chuyển cả stake, khóa và thưởng không?

# Tấn công bằng cách chuyển thêm tài sản trực tiếp vào vault
grep -rn "totalAssets\(\)" contracts/ -A3
# Có dùng trực tiếp balanceOf(address(this)) không?

# Kiểm tra hướng làm tròn
grep -rn "/ totalAssets\|/ totalSupply\|/ reserves" contracts/
```

Hãy kiểm tra: offset ảo hoặc biện pháp chống người gửi đầu tiên; share bị khóa vĩnh viễn/tiền gửi tối thiểu nếu có; hồ sơ stake khi chuyển share; nguồn `totalAssets`; hướng làm tròn; tính nhất quán giữa `mint/deposit` và `redeem/withdraw`.

Việc dùng OpenZeppelin ERC4626 v4.9+ với cấu hình offset phù hợp, cấm chuyển share hoặc theo dõi số dư nội bộ có thể chặn từng biến thể. Tuy nhiên tên thư viện, sự có mặt của `_decimalsOffset()` hay mô hình 1:1 không tự động loại mọi lỗi sổ sách; cần kiểm tra override và triển khai thật.

## 7. Gọi lại hợp đồng trong lúc xử lý dở — reentrancy

Lỗi xảy ra khi hợp đồng trao quyền điều khiển ra ngoài, rồi một lời gọi khác quay lại sử dụng trạng thái chưa hoàn tất. CEI nghĩa là kiểm tra điều kiện, cập nhật trạng thái, sau đó mới tương tác bên ngoài.

**Cùng một hàm:** chuyển tiền trước, trừ số dư sau, cho phép callback rút lại.

```solidity
// CÓ LỖI: cập nhật trạng thái SAU lời gọi bên ngoài
function withdraw(uint256 amount) external {
    require(balances[msg.sender] >= amount);
    (bool success,) = msg.sender.call{value: amount}("");  // Kích hoạt receive() của kẻ tấn công
    require(success);
    balances[msg.sender] -= amount;  // Chạy SAU callback của kẻ tấn công → có thể gọi lại khi số dư vẫn là giá trị cũ
}

// Cách sửa theo thứ tự: kiểm tra, cập nhật trạng thái, rồi tương tác bên ngoài
function withdraw(uint256 amount) external {
    require(balances[msg.sender] >= amount);
    balances[msg.sender] -= amount;  // Cập nhật trạng thái TRƯỚC
    (bool success,) = msg.sender.call{value: amount}("");  // Tương tác bên ngoài sau cùng
    require(success);
}
```

**Khác hàm:** `withdraw()` có khóa nhưng `transfer()` hoặc hàm khác dùng chung số dư lại không được bảo vệ.

```solidity
// withdraw() và transfer() dùng chung trạng thái số dư:
function withdraw() external nonReentrant {
    uint256 amount = balances[msg.sender];
    balances[msg.sender] = 0;
    token.safeTransfer(msg.sender, amount);  // Kích hoạt hook tokensReceived của ERC777
    // Trong tokensReceived, gọi transfer(): hàm khác có dùng cùng khóa nonReentrant không?
}
// Điểm cần kiểm tra: nonReentrant chặn mọi hàm liên quan hay chỉ hàm hiện tại?
// ReentrancyGuard của OpenZeppelin chặn gọi lại vào mọi hàm nonReentrant dùng chung khóa trong hợp đồng
// Nếu dùng khóa tùy biến, kiểm tra khóa được dùng theo từng hàm hay cho cả hợp đồng
```

**Chỉ đọc:** hàm `view` trả về tỷ giá từ trạng thái đang dở; một hợp đồng khác dùng tỷ giá đó để ra quyết định có hậu quả tài chính. “Chỉ đọc” không có nghĩa dữ liệu luôn nhất quán.

```solidity
// Hợp đồng A, ví dụ pool Curve, đang cập nhật dở trạng thái khi gọi ra ngoài:
function removeLiquidity() external nonReentrant {
    totalSupply -= lpAmount;  // totalSupply đã được cập nhật
    (bool success,) = msg.sender.call{value: ...}("");  // Kích hoạt mã của kẻ tấn công
    poolBalance -= withdrawn;  // poolBalance chỉ được cập nhật SAU lời gọi
}

// Trong receive() của kẻ tấn công:
// Đọc CurvePool.totalSupply đã cập nhật và CurvePool.poolBalance CHƯA cập nhật
// Giá = poolBalance / totalSupply → có thể bị đẩy cao giả tạo
// Vay ở giao thức thứ ba dựa trên giá trị tài sản bảo đảm bị thổi phồng
```

**Xuyên hợp đồng:** A gọi B, B gọi ra ngoài, callback quay về A. Sổ riêng của A có thể đúng nhưng phép tính của A phụ thuộc trạng thái đang dở ở B.

```bash
# Bước 1: Tìm mọi lời gọi bên ngoài
grep -rn "\.call(\|\.call{value\|safeTransfer\|safeTransferFrom\|\.transfer(\|\.send(" contracts/

# Bước 2: Với từng lời gọi, trạng thái có được cập nhật TRƯỚC không?
# Hàm có nonReentrant không?

# Bước 3: Kiểm tra token ERC777 có hook
grep -rn "ERC777\|IERC777\|tokensReceived\|tokensToSend" contracts/

# Bước 4: Kiểm tra đọc trạng thái ngoài trong lúc thực thi, tức read-only reentrancy
grep -rn "ICurve\|IBalancer\|IUniswap\|IPool\b" contracts/ -A3

# Lời gọi ngoài nằm GIỮA các cập nhật trạng thái: có biến cập nhật trước và biến cập nhật sau lời gọi
grep -rn "\.call{value\|\.call(" contracts/ -B20 -A5
```

Nguồn dẫn Penpie 27 triệu USD, Curve 70 triệu USD, Siren trong cuộc thi và Rari 80 triệu USD. Chú thích nguồn gom một số sự cố dưới nhãn read-only; khi phân tích cụ thể cần phân biệt lỗi trình biên dịch làm hỏng khóa với cơ chế đọc trạng thái dở, không coi hai điều là đồng nghĩa.

Chỉ loại một đường tấn công khi thứ tự cập nhật, phạm vi khóa và quyền gọi thực sự chặn được callback. Token không phải ERC777 vẫn có thể đi kèm callback qua ETH, token tùy biến hoặc hợp đồng khác. Một `nonReentrant` riêng lẻ chưa bảo vệ mọi hàm/hợp đồng liên quan.

## 8. Vay tức thời — flash loan

Flash loan cho vay trong **cùng một giao dịch**, với điều kiện trả cả gốc và phí trước khi giao dịch kết thúc; nếu không, toàn bộ giao dịch revert. Đây là công cụ khuếch đại vốn, không phải nguồn vốn vô hạn miễn phí. Vẫn bị giới hạn bởi thanh khoản, phí, gas và khả năng thực hiện chuỗi thao tác. Tỷ lệ 83% mà nguồn nêu là thống kê theo tập sự cố của nguồn, không áp dụng mặc định cho mọi DeFi exploit.

### Ba kiểu thường gặp

1. **Thao túng giá:** vay vốn, làm lệch giá trên thị trường mà giao thức tin cậy, dùng giá sai để thanh lý/vay quá mức, rồi hoàn trả. Nguồn có cả kịch bản hạ giá và đẩy giá; chiều giá phải tính theo đúng cặp giao dịch, không chỉ dựa vào tên token trong ví dụ.
2. **Chiếm quyền biểu quyết tạm thời:** mượn token quản trị, biểu quyết khi quyền được tính bằng số dư tức thời, thực hiện đề xuất rồi trả token. Snapshot tại một mốc trước thích hợp và thời gian chờ có thể ngăn chuỗi này; cần đọc quy tắc quản trị thật.
3. **Làm thanh khoản xuống rất thấp:** rút tạm thanh khoản để đẩy pool vào trường hợp biên, khai thác phép tính rồi nạp lại. Không phải mọi LP token đều có nguồn flash loan hoặc đều cho phép thao tác như nhau.

Các địa chỉ/provider và callback trong bản gốc được giữ để tra cứu; phải kiểm tra mạng, phiên bản, thanh khoản và phí trước khi dùng trong môi trường thử nghiệm:

```solidity
// Ví dụ Balancer V2: tài liệu gốc ghi không thu phí trên mainnet và phần lớn mạng; kiểm tra cấu hình thực tế
address constant BALANCER_VAULT = 0xBA12222222228d8Ba445958a75a0704d566BF2C8;
// Cài đặt callback: receiveFlashLoan(tokens, amounts, feeAmounts, userData)

// Ví dụ Morpho Blue: tài liệu gốc ghi phí khoảng 0%; kiểm tra cấu hình thực tế
address constant MORPHO = 0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb;
// Cài đặt callback: onMorphoFlashLoan(assets, data)

// Ví dụ Aave V3: tài liệu gốc dùng mức phí 0,05%; kiểm tra mức phí trên triển khai cần thử
address constant AAVE_POOL = 0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2;
// Cài đặt callback: executeOperation(assets, amounts, premiums, initiator, params)

// Ví dụ Uniswap V2: tài liệu gốc dùng mức phí 0,3%
// IUniswapV2Pair.swap(amount0Out, amount1Out, to, data)
// Cài đặt callback: uniswapV2Call(sender, amount0, amount1, data)
```

Kiểm tra các nơi dùng giá tức thời, quyền biểu quyết không snapshot, `balanceOf(this)` để định giá, điều kiện “người gọi có đủ token”, hoặc so sánh số dư hiện tại với một giá trị lưu từ trước. Sau đó hỏi: nếu được mượn thêm vốn trong một giao dịch thì kết quả có đổi không?

Phí rút sớm, giới hạn người gọi harvest hoặc TWAP có thể làm một chuỗi cụ thể không khả thi. Phải tính lợi nhuận sau phí và kiểm tra toàn bộ đường gọi; không xem chúng là bảo đảm chung. Nguồn dẫn Beanstalk 182 triệu USD, Mango 117 triệu USD và Euler 197 triệu USD như các trường hợp cần tìm hiểu riêng.

## 9. Dùng lại chữ ký

Chữ ký hợp lệ cho một hành động không nên vô tình cho phép hành động đó chạy nhiều lần, trên hợp đồng khác hoặc trên chain khác. Nguồn nêu khoảng thưởng tham khảo 5.000–500.000 USD và các ví dụ Polygon 2,2 triệu USD, zkSync 200.000 USD; đây là số liệu nguồn dẫn.

**Khác chain:** thiếu chain ID trong dữ liệu ký/domain có thể cho phép dùng lại thông điệp ở mạng khác.

```solidity
// CÓ LỖI: dữ liệu được ký không có chainId
function claimRewards(address user, uint256 amount, bytes memory signature) external {
    bytes32 message = keccak256(abi.encodePacked(user, amount));  // Không có chainId!
    address signer = ECDSA.recover(message, signature);
    require(signer == authorizedSigner, "Invalid signature");
    // Tấn công: nhận thưởng trên Ethereum rồi dùng lại cùng chữ ký trên Arbitrum
}

// CÁCH SỬA: đưa chainId vào DOMAIN_SEPARATOR
bytes32 DOMAIN_SEPARATOR = keccak256(abi.encode(
    keccak256("EIP712Domain(string name,uint256 chainId,address verifyingContract)"),
    keccak256("Protocol"),
    block.chainid,      // ID CỦA CHAIN
    address(this)       // ĐỊA CHỈ HỢP ĐỒNG
));
```

**Cùng chain:** thiếu nonce đã dùng khiến cùng quyền nhận thưởng/chuyển tài sản được thực hiện lặp lại.

```solidity
// CÓ LỖI: thiếu nonce → cùng chữ ký có thể được dùng lại không giới hạn
function executePermit(address user, uint256 amount, bytes memory sig) external {
    bytes32 hash = keccak256(abi.encodePacked(user, amount, address(this)));
    // Không theo dõi nonce → có thể lặp lại lời gọi này
}
// CÁCH SỬA:
mapping(address => uint256) public nonces;
bytes32 hash = keccak256(abi.encodePacked(user, amount, nonces[user]++, address(this)));
```

**Chạy trước permit làm hỏng thao tác ghép:** người khác nộp permit hợp lệ trước, tiêu thụ nonce; hàm `permitAndDeposit` của chủ sở hữu sau đó revert nếu không xử lý trường hợp allowance đã đủ. Đây thường là cản trở dịch vụ, không tự động là trộm tiền.

```solidity
// Nạn nhân gửi: permitAndDeposit(owner, spender, value, deadline, v, r, s)
// Kẻ tấn công thấy trong mempool và gửi trước: token.permit(owner, spender, value, deadline, v, r, s)
// → Nonce bị dùng → giao dịch nạn nhân revert vì permit thất bại và deposit không được chạy

// Mẫu phòng vệ: bọc permit trong try/catch và vẫn kiểm tra quyền chi tiêu cần thiết
function permitAndDeposit(uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
    try token.permit(msg.sender, address(this), amount, deadline, v, r, s) {}
    catch {}  // Mức cấp phép đã được đặt → bước deposit vẫn có thể tiếp tục
    token.safeTransferFrom(msg.sender, address(this), amount);
}
```

**Chữ ký có nhiều biểu diễn:** nếu chống dùng lại bằng raw bytes chữ ký, tính malleability của ECDSA có thể cho cùng một thông điệp một biểu diễn khác.

```solidity
// CÓ LỖI: dùng toàn bộ byte chữ ký làm khóa mapping thay vì định danh phù hợp
mapping(bytes => bool) public usedSignatures;
function claim(bytes memory sig) external {
    require(!usedSignatures[sig]);
    // Kẻ tấn công đổi s → byte khác nhưng cùng người ký → có thể vượt kiểm tra đã dùng chữ ký
}
// Cách sửa: dùng ECDSA.recover của OpenZeppelin, vốn kiểm tra s thuộc nửa dưới hợp lệ
```

```bash
grep -rn "ecrecover\|ECDSA\.recover" contracts/
grep -rn "chainId\|block\.chainid\|DOMAIN_SEPARATOR" contracts/
# Có ecrecover nhưng thiếu ràng buộc chainId là dấu hiệu cần kiểm tra khả năng dùng lại chữ ký giữa các chain

grep -rn "nonces\[\|nonce\b" contracts/
# Có ecrecover nhưng không theo dõi nonce → chữ ký có thể được dùng lại

grep -rn "permit(" contracts/ | grep -v "//\|IERC20Permit\|interface"
grep -rn "try.*permit\|catch.*permit" contracts/
# Mẫu phòng vệ: bọc trong try/catch
```

Kiểm tra domain có chain ID và địa chỉ hợp đồng, thông điệp có nonce và thời hạn, nonce có được tiêu thụ đúng chủ thể/hành động, khôi phục chữ ký có kiểm tra phù hợp, và hàm ghép permit có xử lý trường hợp permit đã được dùng. Với hệ đa chain hoặc nâng cấp, kiểm tra domain được xây/cập nhật đúng bối cảnh.

Dùng OpenZeppelin ECDSA chỉ xử lý một phần liên quan chữ ký; không thay thế việc thiết kế domain và nonce đúng. Không có cơ chế chữ ký ngoài chuỗi thì nhóm giả thuyết này không áp dụng.

## 10. Proxy và nâng cấp

Proxy giữ trạng thái, còn implementation cung cấp mã thực thi. Các mô hình thường gặp: UUPS, Transparent và Beacon. Hãy phân biệt “implementation bị khởi tạo” với “proxy bị chiếm quyền”: ảnh hưởng thực tế phụ thuộc kiến trúc và phiên bản, không phải mọi implementation chưa khóa đều dẫn đến chiếm proxy.

**Khởi tạo chưa được khóa:**

```solidity
// CÓ LỖI: đã triển khai hợp đồng logic nhưng chưa gọi initialize()
// ĐỒNG THỜI constructor không có _disableInitializers()
contract MyVault {
    function initialize(address _owner) external {
        require(!initialized);
        initialized = true;
        owner = _owner;
    }
}
// Luồng tấn công minh họa, cần kiểm chứng theo phiên bản proxy:
// 1. Tìm địa chỉ hợp đồng triển khai, ví dụ qua proxy.implementation() nếu có
// 2. Gọi trực tiếp impl.initialize(attacker) → kẻ tấn công chiếm quyền trên hợp đồng triển khai
// 3. Thử impl.upgradeTo(malicious_contract); ảnh hưởng tới proxy phụ thuộc thiết kế và phiên bản
// 4. Kiểm chứng liệu có thể đi qua proxy để lấy tài sản hay không

// CÁCH SỬA:
constructor() {
    _disableInitializers();  // Chặn mọi lời gọi initialize() trực tiếp trên hợp đồng triển khai
}
```

**Đổi thứ tự biến làm đụng ô lưu trữ:** biến mới chiếm slot vốn lưu tài sản hoặc địa chỉ chủ sở hữu.

```solidity
// CÓ LỖI: phiên bản triển khai mới chèn biến TRƯỚC các biến cũ
// V1: ô 0 = totalAssets, ô 1 = owner
// V2: ô 0 = newFee ghi đè totalAssets; ô 1 = totalAssets ghi đè owner

// CÁCH SỬA với bố cục này: nối biến mới vào CUỐI
// Dùng mảng __gap để dành trước ô lưu trữ:
uint256[50] private __gap;  // Dành 50 ô cho các biến tương lai
```

**UUPS không bảo vệ quyền nâng cấp:**

```solidity
// CÓ LỖI: bất kỳ ai cũng có thể nâng cấp
contract MyUUPS is UUPSUpgradeable {
    function _authorizeUpgrade(address newImplementation) internal override {
        // Phần kiểm tra RỖNG, không kiểm soát quyền → ai cũng có thể gọi upgradeTo(malicious)
    }
}

// CÁCH SỬA:
function _authorizeUpgrade(address newImplementation) internal override onlyOwner {}
```

**Reinitializer cho phiên bản mới thiếu phân quyền:** `reinitializer(2)` chỉ giới hạn số lần chạy, không tự giới hạn người được gọi.

```solidity
function initializeV2() public reinitializer(2) {
    // Không kiểm soát quyền → ai cũng gọi được hàm này và đặt lại trạng thái
}
```

```bash
grep -rn "function initialize\b" contracts/ -A3
# Có modifier initializer và _disableInitializers() trong constructor không?

grep -rn "_disableInitializers()" contracts/
# Nếu thiếu, kiểm tra hợp đồng triển khai của proxy có thể bị khởi tạo riêng hay không

grep -rn "_authorizeUpgrade" contracts/ -A3
# Có onlyOwner / onlyRole / require(msg.sender == admin) không?
# Phần kiểm tra quyền rỗng → có thể cho phép người bất kỳ nâng cấp

# So sánh bố cục lưu trữ giữa các phiên bản
grep -rn "slot\|__gap\|ERC1967Storage" contracts/
```

Đối chiếu: mô hình proxy, bảo vệ initialize của proxy và implementation, `_disableInitializers()`, quyền `_authorizeUpgrade()`, tương thích storage layout và phần dự phòng `__gap` nếu thiết kế dùng nó. Kiểm tra cả domain chữ ký khi thay phiên bản. Nếu có `selfdestruct`, phải xét semantics của chain/EVM đang dùng; chú thích cũ “luôn phá hủy proxy vĩnh viễn” không đúng trong mọi môi trường.

Không có proxy/nâng cấp thì loại các biến thể đặc thù nhóm này. Có khóa khởi tạo, quyền nâng cấp và `__gap` là tín hiệu tốt nhưng vẫn cần so sánh layout thực tế. Nguồn dẫn lại Wormhole với thưởng 10 triệu USD và Parity với 150 triệu USD bị đóng băng.

## Bảng chọn điểm bắt đầu

Các tỷ lệ ở bảng gốc dùng mẫu số khác nhau: phần trăm Critical, phần trăm High, hoặc tỷ lệ exploit dùng flash loan. Không cộng chúng thành một phân bố chung.

| Nhóm | Số liệu nguồn dẫn | Điểm tìm đầu tiên |
|---|---|---|
| Sổ sách lệch nhau | 28% Critical | `totalSupply`, `totalShares`, `totalAssets` |
| Phân quyền | 19% Critical | Hàm external và đường kiểm tra người gọi |
| Nhánh xử lý thiếu | 17% Critical | Hàm update/cancel so với create/deposit |
| Điều kiện biên | 22% High | period/epoch/round và dấu so sánh |
| Nguồn giá | 12% báo cáo | `latestRoundData`, `getReserves`, `slot0` |
| ERC4626 | Thay đổi theo tập dữ liệu | `convertToShares`, `totalAssets()` |
| Reentrancy | 8% theo bảng nguồn | Lời gọi ra ngoài trước khi cập nhật trạng thái |
| Flash loan | 83% trong tập exploit phù hợp mà nguồn dẫn | Giá tức thời, số dư và biểu quyết |
| Dùng lại chữ ký | 3% theo bảng nguồn | `ecrecover`, `ECDSA.recover` |
| Proxy/nâng cấp | 2% theo bảng nguồn | `initialize`, `_authorizeUpgrade` |

Tiếp theo: [Kho lệnh tìm kiếm trong mã](03-grep-arsenal.md).
