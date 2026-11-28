---
name: meme-coin-bugs
description: "Tám nhóm rủi ro ở meme coin/token: phát hành thêm ẩn, chặn bán, đổi phí, rút thanh khoản, bonding curve, quyền trên Solana, từ bỏ quyền giả và MEV. Giải thích cơ chế, đọc mã EVM/Solana và cách xác minh thay vì kết luận chỉ từ dấu hiệu."
---

# Tám nhóm rủi ro trong cơ chế token và meme coin

Chương trước tập trung vào logic giao thức DeFi; chương này tập trung vào chính token: ai phát hành thêm, ai ngăn chuyển, ai đổi phí, ai giữ quyền và ai kiểm soát thanh khoản. Một quyền được công khai theo thiết kế có thể là rủi ro tập trung chứ chưa phải lỗi vượt quyền; cần phân biệt khi viết báo cáo bounty.

Nguồn nói tổng hợp từ hơn 400 rug pull, hơn 200 báo cáo honeypot và các finding Immunefi/Code4rena. Các tỷ lệ 35%, 25%, 20%, 15% và số tiền ví dụ là thống kê/diễn giải của nguồn, chưa được kiểm chứng lại ở bản dịch. Một số sự cố được nguồn xếp chung dù nguyên nhân thực tế có thể khác nhau; hãy đọc post-mortem trước khi dùng làm bằng chứng.

**Rug pull** là tình huống người kiểm soát dự án rút giá trị/tài sản khiến người tham gia chịu thiệt hại. **Honeypot** trong ngữ cảnh này là token cho mua được nhưng chặn hoặc làm việc bán gần như không thể thực hiện. Chỉ nhìn tên hàm hoặc kết quả scanner chưa đủ xác nhận các hành vi đó.

## 1. Phát hành thêm ẩn hoặc không giới hạn

Nếu sau khi mở giao dịch một bên vẫn có thể tạo lượng token tùy ý rồi bán vào pool, phần tài sản đối ứng như ETH/USDC có thể bị hút ra và giá token giảm mạnh. Nguồn gắn nhóm này với 35% rug trong tập dữ liệu của mình.

### Bốn đường cần kiểm tra

**Mint công khai cho owner nhưng không có trần:** so tổng cung sau mint với giới hạn được công bố, và kiểm tra mọi đường tạo token.

```solidity
// RỦI RO: owner có thể phát hành token không giới hạn
function mint(address to, uint256 amount) external onlyOwner {
    _mint(to, amount);
}

// Cách phòng vệ: thực thi giới hạn nguồn cung cứng
function mint(address to, uint256 amount) external onlyOwner {
    require(totalSupply() + amount <= MAX_SUPPLY, "cap exceeded");
    _mint(to, amount);
}
```

**Hàm tên bình thường nhưng sửa số dư/tổng cung:** ví dụ `_updateRewards` thực chất tăng token mà không nhận tài sản tương ứng. Tên hàm không quyết định ý nghĩa; hãy đọc các chỗ ghi vào `_balances` và `_totalSupply`. Ví dụ dưới minh họa cách giấu hành vi bằng tên; nó không tự chứng minh có selector ẩn ngoài source như nhãn nguồn gọi.

```solidity
// RỦI RO: tên hàm có vẻ bình thường nhưng thực chất phát hành token
function _updateRewards(address account, uint256 amount) internal {
    // Trông như cập nhật thưởng nhưng thực tế là phát hành thêm
    _balances[account] += amount;
    _totalSupply += amount;
}

// Được gọi qua function processReflections() external onlyOwner
// Bên trong gọi _updateRewards(owner, 1000000e18);
```

**Delegatecall cho phép thực thi logic mint bên ngoài:** target có thể chạy trong storage của token. Kiểm tra ai chọn target và có giới hạn loại mã không.

```solidity
// RỦI RO: hợp đồng bên ngoài có thể phát hành token qua delegatecall
function execute(address target, bytes calldata data) external onlyOwner {
    (bool success,) = target.delegatecall(data);
    require(success);
}
// Owner triển khai hợp đồng riêng chứa logic phát hành,
// rồi gọi execute() trỏ tới hợp đồng đó
```

**Nâng cấp để bổ sung mint sau này:** bản implementation hôm nay không có mint chưa nói hết quyền thay mã ngày mai.

```solidity
// RỦI RO: proxy có thể nâng cấp, dù bản triển khai ban đầu không có hàm mint
// Sau khi ra mắt, owner nâng cấp logic để thêm mint()
function upgradeTo(address newImplementation) external onlyOwner {
    _setImplementation(newImplementation);
}
```

```bash
# Tìm hàm phát hành token trực tiếp
grep -rn "function mint\|function _mint\|\.mint(" src/ --include="*.sol" | grep -v "test\|mock\|node_modules\|lib/"

# Phát hành không giới hạn: mint thiếu kiểm tra MAX_SUPPLY hoặc mức trần
grep -rn "_mint(" src/ --include="*.sol" | grep -v "require\|MAX_SUPPLY\|maxSupply\|cap\|test"

# Thao túng số dư ẩn trong logic khác
grep -rn "_balances\[.*\] +=" src/ --include="*.sol" | grep -v "test\|_transfer\|_mint"
grep -rn "_totalSupply +=" src/ --include="*.sol" | grep -v "_mint\|test"

# delegatecall có thể chạy logic khác, kể cả phát hành token
grep -rn "delegatecall\|DELEGATECALL" src/ --include="*.sol"

# Nâng cấp proxy có thể thay toàn bộ logic triển khai
grep -rn "upgradeTo\|_setImplementation\|_upgradeTo" src/ --include="*.sol"
```

### Dấu hiệu giúp loại một giả thuyết

Trần `MAX_SUPPLY` thật sự được áp dụng ở mọi đường; tổng cung chỉ tạo trong constructor và không có đường tạo thêm; quyền đã bỏ mà không còn role khác/proxy/delegatecall; hoặc `ERC20Capped` được dùng đúng và không bị override né cap. Chỉ có hằng trần trong mã không đủ — cần xem nó có được kiểm tra khi ghi sổ không.

Nguồn dẫn SQUID 3,4 triệu USD, Meerkat Finance 31 triệu, AnubisDAO 60 triệu ở phần giới thiệu; bảng cuối thêm PAID Network 27 triệu và Cover Protocol 4 triệu. Các con số được nguồn dùng làm ví dụ thiệt hại, không phải tiền thưởng. Không mặc định mọi trường hợp đều đã được xác minh có cùng cơ chế “owner mint”; bài học cần lấy là theo quyền tạo cung đến khả năng đổi ra tài sản trong pool.

## 2. Mua được nhưng bị hạn chế chuyển/bán

Mua thành công trên DEX không bảo đảm có thể bán. Token có thể kiểm tra địa chỉ gửi/nhận, router, thời gian hoặc whitelist theo hướng bất đối xứng. Nguồn gắn nhóm này với 25% scam trong tập dữ liệu được dẫn.

### Bốn dạng thường thấy

**Blacklist:** người kiểm soát thêm địa chỉ vào danh sách rồi chặn chuyển. Mẫu dưới chặn mọi transfer từ địa chỉ đó, không chỉ bán, dù tiêu đề nguồn gọi là blacklist khi bán.

```solidity
// RỦI RO: owner chặn địa chỉ bất kỳ bán token
mapping(address => bool) private _isBlacklisted;

function _transfer(address from, address to, uint256 amount) internal override {
    require(!_isBlacklisted[from], "Blacklisted");
    super._transfer(from, to, amount);
}

function blacklist(address account) external onlyOwner {
    _isBlacklisted[account] = true;
}
```

**Đặt giới hạn giao dịch về 0:** người giữ token không chuyển được lượng dương.

```solidity
// RỦI RO: owner đặt giới hạn giao dịch về 0 để chặn mọi chuyển khoản
uint256 public maxTxAmount = 1000000e18;

function setMaxTxAmount(uint256 amount) external onlyOwner {
    maxTxAmount = amount; // Không có giới hạn tối thiểu, có thể đặt bằng 0
}

function _transfer(address from, address to, uint256 amount) internal override {
    require(amount <= maxTxAmount, "Exceeds max tx");
    super._transfer(from, to, amount);
}
```

**Chỉ đặt cooldown cho chiều bán:** cần xem thời hạn và quyền sửa thời hạn. Mã mẫu hiện dùng hằng 86.400 giây và không hiển thị setter; chú thích “owner đặt thành số tối đa” là một biến thể cần có thêm mã chứng minh.

```solidity
// RỦI RO: thời gian chờ chỉ áp dụng khi bán, không áp dụng khi mua
mapping(address => uint256) private _lastSell;

function _transfer(address from, address to, uint256 amount) internal override {
    if (to == uniswapPair) { // Đây là một giao dịch bán
        require(block.timestamp >= _lastSell[from] + 86400, "Cooldown");
        _lastSell[from] = block.timestamp;
    }
    super._transfer(from, to, amount);
}
// Owner có thể đặt thời gian chờ bằng type(uint256).max để chặn bán gần như vĩnh viễn
```

**Approve báo thành công nhưng không cấp allowance:** giao diện có thể nghĩ đã cho router quyền, nhưng swap dùng `transferFrom` vẫn thất bại.

```solidity
// RỦI RO: approve không thực hiện gì với người không phải owner nhưng cũng không báo lỗi
function approve(address spender, uint256 amount) public override returns (bool) {
    if (msg.sender == owner()) {
        _approve(msg.sender, spender, amount);
        return true;
    }
    // Trả true mà không thực sự cấp phép
    return true;
}
```

```bash
# Cơ chế danh sách chặn
grep -rn "blacklist\|isBlacklisted\|_isBlocked\|_blocked\|isBot\|_bots" src/ --include="*.sol"

# Giới hạn giao dịch tối đa có hàm thay đổi giá trị
grep -rn "maxTxAmount\|_maxWalletSize\|maxTransactionAmount\|maxWallet" src/ --include="*.sol"
grep -rn "setMaxTx\|setMaxWallet\|updateMaxTx" src/ --include="*.sol"

# Cơ chế thời gian chờ giữa giao dịch
grep -rn "cooldown\|_lastSell\|_lastTx\|tradeCooldown" src/ --include="*.sol"

# Các cờ hạn chế chuyển token
grep -rn "tradingEnabled\|tradingActive\|canTrade\|_tradingOpen" src/ --include="*.sol"
grep -rn "enableTrading\|openTrading\|setTrading" src/ --include="*.sol"

# Ghi đè approve; cần xem lý do và đối chiếu hành vi chuẩn
grep -rn "function approve.*override" src/ --include="*.sol"
```

Khi xác minh, thử cùng một ví theo chuỗi mua → approve → bán ở trạng thái/block cụ thể, theo dõi lý do revert và thay đổi cấu hình. Một lần mô phỏng bán được không bảo đảm người quản trị không thể bật chặn sau đó.

Không có blacklist, giới hạn có mức sàn, không có setter đổi hành vi hoặc dùng ERC20 chuẩn không override là tín hiệu giảm rủi ro cho từng biến thể. Vẫn phải xét proxy, dependency và mã token thực thi. Nguồn dẫn Squid Game Token, các token BSC đặt maxTx bằng 0 và approve override; đây là nhóm ví dụ, không phải xác nhận mọi token có anti-bot đều là lừa đảo.

## 3. Đổi phí để lấy phần lớn giá trị giao dịch

Phí mua/bán lúc đầu thấp, sau đó có thể tăng lên 50–99% và chuyển về ví do bên kiểm soát chọn. Người dùng vẫn “bán được” về kỹ thuật nhưng nhận rất ít giá trị. Nguồn gắn nhóm này với 20% scam trong tập dữ liệu của mình.

**Setter không có trần:**

```solidity
// RỦI RO: phí không có mức trần
uint256 public buyFee = 3;
uint256 public sellFee = 3;

function setFees(uint256 _buyFee, uint256 _sellFee) external onlyOwner {
    buyFee = _buyFee;
    sellFee = _sellFee;
    // Không có require(sellFee <= MAX_FEE)!
}

// Cách phòng vệ: giới hạn mức phí
function setFees(uint256 _buyFee, uint256 _sellFee) external onlyOwner {
    require(_buyFee <= 10 && _sellFee <= 10, "Fee too high"); // Tối đa 10% trong ví dụ
    buyFee = _buyFee;
    sellFee = _sellFee;
}
```

**Đổi ví nhận phí:** cần xem phí thực đi đâu, ví có thể đổi và quyền đó được công bố thế nào. Việc đổi ví marketing riêng lẻ chưa tự là hành vi chiếm đoạt.

```solidity
// RỦI RO: có thể đổi ví marketing thành địa chỉ bất kỳ
address public marketingWallet;

function setMarketingWallet(address _wallet) external onlyOwner {
    marketingWallet = _wallet;
}

// Trong _transfer, phí được chuyển tới marketingWallet
// Owner đổi sang ví mới, đặt phí 50% rồi thu tài sản qua các giao dịch hoán đổi
```

**Owner được miễn phí:** kết hợp với phí cao cho người khác có thể tạo chênh lệch quyền bán.

```solidity
// RỦI RO: owner được miễn phí và có thể bán mà không chịu thuế
mapping(address => bool) private _isExcludedFromFee;

constructor() {
    _isExcludedFromFee[owner()] = true;
    _isExcludedFromFee[address(this)] = true;
}

function _transfer(address from, address to, uint256 amount) internal {
    uint256 fee = _isExcludedFromFee[from] ? 0 : (amount * sellFee / 100);
    // Owner bán với phí 0% trong khi người khác chịu 99%
}
```

**Phí phụ thuộc block:** thuế anti-sniper có hết hạn thật không, hay sau ba block `sellFee` vẫn có thể giữ 99%?

```solidity
// RỦI RO: phí thay đổi theo block, cơ chế chống mua sớm nhưng có thể không hết hạn
function _getFee() internal view returns (uint256) {
    if (block.number <= launchBlock + 3) return 99; // Được gọi là cơ chế chống bot mua sớm
    return sellFee; // Nhưng sellFee cũng có thể được đặt thành 99
}
```

```bash
# Các biến phí và hàm đặt phí
grep -rn "_taxFee\|_sellFee\|_buyFee\|_liquidityFee\|_marketingFee" src/ --include="*.sol"
grep -rn "setFee\|updateFee\|setTax\|updateTax\|setBuyFee\|setSellFee" src/ --include="*.sol"

# Kiểm tra mức trần phí; tìm nơi thiếu require hoặc kiểm tra tối đa
grep -rn "function set.*Fee\|function set.*Tax" -A5 src/ --include="*.sol" | grep -v "require\|MAX\|<=\|<"

# Các trường hợp miễn phí
grep -rn "_isExcludedFromFee\|isExcludedFromFee\|excludeFromFee" src/ --include="*.sol"

# Thay đổi ví marketing/lập trình viên
grep -rn "setMarketingWallet\|setDevWallet\|setTaxWallet\|setFeeReceiver" src/ --include="*.sol"

# Phí phụ thuộc số block
grep -rn "launchBlock\|block.number.*fee\|block.number.*tax" src/ --include="*.sol"
```

Đối chiếu tổng phí thực tế, đơn vị phần trăm/basis point và các phí cộng dồn. Nguồn gợi ý trần tối đa 10%, phí bất biến, timelock ít nhất 24 giờ và không miễn owner để giảm nguy cơ. Đây là tiêu chí tham khảo; timelock chỉ cho thời gian phản ứng, không ngăn mọi mức phí bất lợi. Mức phí phù hợp phải theo thiết kế và cam kết đã công bố.

Ví dụ nguồn nhắc các bản sao SafeMoon đổi phí 0→99%, token reflection có cách tính lại phần phí và token anti-sniper không tắt thuế cao. Không suy từ việc có reflection hoặc anti-sniper rằng chắc chắn có cùng lỗi.

## 4. Rút thanh khoản hoặc vượt lời hứa khóa LP

LP token đại diện quyền đối với thanh khoản của pool kiểu V2; ở thiết kế khác quyền có thể là NFT hoặc trạng thái khác. “Đã khóa LP” chỉ có ý nghĩa khi đúng tài sản, đúng lượng, đúng bên khóa và đúng đường rút được kiểm tra. Nguồn gắn nhóm này với 15% rug được thống kê.

**Khóa có cửa rút khẩn cấp cho owner:** thời gian khóa hiển thị không bảo vệ được tiền nếu owner vẫn bỏ qua được nó.

```solidity
// RỦI RO: hợp đồng khóa có cơ chế cho owner vượt qua khóa
contract FakeLock {
    mapping(address => uint256) public unlockTime;

    function lock(address token, uint256 duration) external {
        unlockTime[token] = block.timestamp + duration;
        // ... chuyển token vào hợp đồng này
    }

    // CỬA HẬU: owner rút được bất kỳ lúc nào
    function emergencyWithdraw(address token) external onlyOwner {
        IERC20(token).transfer(owner(), IERC20(token).balanceOf(address(this)));
    }
}
```

**Di chuyển LP:** đọc cả contract nhận và thao tác burn/remove liquidity. Trong mẫu dưới, chuyển LP token sang `newPair` và đổi biến `pair` **không tự làm dự trữ pool cũ rỗng** như chú thích nguồn nói. Phải chứng minh ai nhận quyền LP và đường nào thật sự rút tài sản.

```solidity
// RỦI RO: có thể chuyển thanh khoản sang cặp mới
function migrateLP(address newPair) external onlyOwner {
    uint256 lpBalance = IUniswapV2Pair(pair).balanceOf(address(this));
    IUniswapV2Pair(pair).transfer(newPair, lpBalance);
    pair = newPair; // Cặp cũ lúc này không còn thanh khoản
}
```

**Mint rồi bán để lấy tài sản đối ứng:** khóa LP không ngăn người có quyền mint bán lượng token lớn vào pool.

```solidity
// RỦI RO: phát hành token, bán vào pool và rút hết phía ETH
// Bước 1: mint(owner, 1000000000e18)
// Bước 2: Đổi token lấy ETH trên Uniswap
// Bước 3: ETH trong pool bị rút cạn, giá token tiến về 0
// Vì vậy, chức năng phát hành ẩn thường có thể kết hợp với rút thanh khoản
```

**Làm đổi balance rồi gọi sync:** `sync()` cập nhật reserve từ số dư thực. Đây là thao tác bình thường của pool V2; chỉ trở thành đường gây hại nếu người ngoài thay số dư/giá rồi có cơ chế khác cho họ hưởng lợi.

```solidity
// RỦI RO: gọi pair.sync() sau khi thao túng số dư
function skim() external onlyOwner {
    // Chuyển token thẳng tới pair, không qua swap
    _transfer(address(this), pair, balanceOf(address(this)));
    // Buộc pair đồng bộ lại số dư dự trữ
    IUniswapV2Pair(pair).sync();
    // Giá lúc này đã bị tác động
}
```

```bash
# Cách xử lý token LP, tức token đại diện phần thanh khoản
grep -rn "IUniswapV2Pair\|IUniswapV2Router\|IPancakeRouter\|addLiquidity\|removeLiquidity" src/ --include="*.sol"

# Các hàm chuyển thanh khoản LP
grep -rn "migrate\|migrateLP\|setNewPair\|updatePair" src/ --include="*.sol"

# Hàm rút khẩn cấp trong hợp đồng khóa
grep -rn "emergencyWithdraw\|forceWithdraw\|rescueTokens\|recoverTokens" src/ --include="*.sol"

# Thao túng qua đồng bộ dự trữ pair
grep -rn "\.sync()\|pair\.sync\|IUniswapV2Pair.*sync" src/ --include="*.sol"

# Chuyển trực tiếp tới pair, bỏ qua router
grep -rn "_transfer.*pair\|transfer.*uniswapPair\|transfer.*pancakePair" src/ --include="*.sol"
```

Tín hiệu giảm rủi ro gồm locker đã xác minh đúng triển khai, không có emergency/owner override, không có migration tùy ý và không còn quyền thay mã/tạo cung nguy hiểm. Nguồn nhắc Unicrypt, Team Finance và PinkLock như ví dụ locker; tên dịch vụ không thay thế kiểm tra địa chỉ, version, khóa và chủ thể có quyền.

Nguồn dẫn locker giả trên BSC, TurtleDEX dưới nhãn migration và Compounder Finance 10,8 triệu USD dưới nhãn rút LP/khóa hết sớm. Đọc sự cố gốc để phân biệt thời hạn hết hợp lệ, cửa hậu và cách rút tiền; không coi bảng tóm tắt là PoC.

## 5. Bonding curve và bước chuyển sang DEX

Bonding curve là công thức đặt giá theo trạng thái như cung bán ra hoặc reserve. “Graduation” là mốc kết thúc giai đoạn bán theo curve để chuyển thanh khoản sang DEX. Nguồn nhắc pump.fun, friend.tech và các nền tảng tương tự như bối cảnh, nhưng mỗi nền tảng có công thức/quy trình riêng.

### Ba hướng kiểm tra

**Giá trước và sau migration không nhất quán.** Kịch bản nguồn: theo dõi khi đạt 95% ngưỡng, mua 5% còn lại để kích hoạt graduation rồi bán trên DEX. Chênh lệch giá có thể tạo arbitrage, nhưng chưa chắc là lỗi hay lợi nhuận bảo đảm; phải tính phí, slippage, quyền gọi và tính nguyên tử của migration.

**Reserve ảo có thể bị sửa:** reserve ảo là tham số trong công thức chứ không nhất thiết là tài sản thật. Theo công thức phổ biến, tăng reserve đối ứng có thể tăng giá, nhưng chiều giá phụ thuộc tỷ số cụ thể. Chú thích nguồn nói tăng SOL reserve làm giá giảm không thể dùng như quy tắc chung.

```solidity
// RỦI RO: owner thay đổi được dự trữ ảo
uint256 public virtualTokenReserves;
uint256 public virtualSolReserves;

function setVirtualReserves(uint256 tokenRes, uint256 solRes) external onlyOwner {
    virtualTokenReserves = tokenRes;
    virtualSolReserves = solRes;
}
// Thay dự trữ làm biến dạng đường cong giá
// Owner tăng dự trữ SOL ảo → giá trông thấp hơn → thu hút người mua
// Sau đó giảm dự trữ ảo → giá tăng vọt → owner bán
```

**Thay tham số curve sau khi mở bán:** đổi hệ số, số mũ hoặc giá cơ sở có thể làm giá/quyền mua bán thay đổi đột ngột.

```solidity
// RỦI RO: công thức đường cong có thể đổi sau khi ra mắt
uint256 public curveExponent = 2; // Mặc định là hàm bậc hai

function setCurveParams(uint256 _exp) external onlyOwner {
    curveExponent = _exp; // Đổi từ bậc hai sang tuyến tính hoặc hàm mũ
}

function getPrice(uint256 supply) public view returns (uint256) {
    return basePrice * (supply ** curveExponent) / PRECISION;
}
```

```bash
# Cơ chế đường cong định giá bonding curve
grep -rn "bondingCurve\|bonding_curve\|curvePrice\|getPrice.*supply" src/ --include="*.sol"

# Dự trữ ảo
grep -rn "virtualReserve\|virtual_reserve\|virtualToken\|virtualSol" src/ --include="*.sol"
grep -rn "virtualReserve\|virtual_reserve\|virtual_token\|virtual_sol" src/ --include="*.rs"

# Bước hoàn tất đường cong và chuyển sang pool giao dịch
grep -rn "graduate\|migration\|migrateToPool\|createPool\|addInitialLiquidity" src/ --include="*.sol"
grep -rn "graduate\|migrate_to_pool\|create_pool\|add_initial_liquidity" src/ --include="*.rs"

# Các hàm đặt tham số đường cong
grep -rn "setCurve\|setExponent\|updateCurve\|setSlope\|setBasePrice" src/ --include="*.sol"
```

Tham số/reserve ảo bất biến, graduation không bị một bên giữ độc quyền và dùng factory DEX đúng có thể giảm một số nguy cơ. Chúng không tự bảo đảm migration không bị frontrun hoặc công thức đúng; cần theo lượng tài sản, giá, LP nhận được và bên nhận quyền thanh khoản.

## 6. Quyền mint, freeze và metadata trên Solana

Token SPL có các quyền được lưu trong account/cấu trúc tương ứng. Phải phân biệt:

| Quyền | Có thể làm gì? |
|---|---|
| Mint authority | Tạo thêm token |
| Freeze authority | Đóng băng token account theo khả năng của token program |
| Metadata update authority | Sửa metadata theo giao thức quản lý metadata và cờ mutability |
| Close authority | Đóng loại account được phép và đáp ứng điều kiện; Token-2022 còn có extension đóng mint riêng |

Nguồn nói token hợp lệ đều đặt quyền về `None`. Nói chính xác hơn, điều đó phù hợp khi token cam kết cung cố định/không còn kiểm soát tập trung; nhiều ứng dụng hợp lệ cần giữ quyền theo thiết kế. Báo cáo cần mô tả ai giữ và quyền làm gì, không kết luận lừa đảo chỉ vì authority chưa thu hồi.

**Khởi tạo nhưng không thu hồi mint/freeze:**

```rust
// RỦI RO: quyền phát hành token chưa bị thu hồi
pub fn initialize_mint(ctx: Context<InitMint>) -> Result<()> {
    let mint = &ctx.accounts.mint;
    token::initialize_mint(
        CpiContext::new(ctx.accounts.token_program.to_account_info(), ...),
        9, // Số chữ số thập phân
        ctx.accounts.authority.key, // Quyền phát hành thuộc người triển khai
        Some(ctx.accounts.authority.key), // Quyền đóng băng thuộc người triển khai
    )?;
    // Không gọi set_authority để thu hồi quyền!
    Ok(())
}

// Cách giảm rủi ro: thu hồi các quyền không cần thiết sau lần phát hành ban đầu
pub fn revoke_authorities(ctx: Context<RevokeAuth>) -> Result<()> {
    token::set_authority(
        CpiContext::new(ctx.accounts.token_program.to_account_info(), ...),
        token::spl_token::instruction::AuthorityType::MintTokens,
        None, // Thu hồi quyền phát hành
    )?;
    token::set_authority(
        CpiContext::new(ctx.accounts.token_program.to_account_info(), ...),
        token::spl_token::instruction::AuthorityType::FreezeAccount,
        None, // Thu hồi quyền đóng băng
    )?;
    Ok(())
}
```

**Transfer hook có thể chặn chuyển:** hook được token program gọi theo cơ chế extension. Cần xem ai đổi cấu hình hook và ai nâng cấp program hook.

```rust
// RỦI RO: hook chuyển token có thể chặn chuyển khoản
// Extension TransferHook của Token-2022
// Chương trình hook được gọi trong mỗi lần chuyển
// Nếu hook báo lỗi thì giao dịch bị chặn → có thể tạo bẫy chỉ mua được mà không bán được

pub fn transfer_hook(ctx: Context<TransferHook>) -> Result<()> {
    // Owner có thể đổi logic này để chặn bán
    if ctx.accounts.destination.key == &BLOCKED_POOL {
        return Err(ErrorCode::TransferBlocked.into());
    }
    Ok(())
}
```

```bash
# Kiểm tra các quyền trên Solana
grep -rn "mint_authority\|MintAuthority" src/ --include="*.rs"
grep -rn "freeze_authority\|FreezeAuthority" src/ --include="*.rs"
grep -rn "update_authority\|UpdateAuthority" src/ --include="*.rs"
grep -rn "close_authority\|CloseAuthority" src/ --include="*.rs"

# Thu hồi quyền là một dấu hiệu tích cực, vẫn cần rà các quyền khác
grep -rn "set_authority.*None\|AuthorityType::MintTokens" src/ --include="*.rs"

# Extension Token-2022 có thể mở thêm khả năng gây rủi ro
grep -rn "transfer_hook\|TransferHook\|TransferHookExtension" src/ --include="*.rs"
grep -rn "permanent_delegate\|PermanentDelegate" src/ --include="*.rs"
grep -rn "confidential_transfer\|ConfidentialTransfer" src/ --include="*.rs"
grep -rn "non_transferable\|NonTransferable" src/ --include="*.rs"

# Khả năng sửa metadata
grep -rn "is_mutable.*true\|isMutable.*true" src/ --include="*.rs"
grep -rn "update_metadata\|UpdateMetadata" src/ --include="*.rs"
```

Đối chiếu on-chain mint/freeze authority, cấu hình extension Token-2022, permanent delegate, metadata `is_mutable` và upgrade authority của các program liên quan. Không có hook loại một kiểu chặn qua hook, không loại mọi hạn chế chuyển. Metadata bất biến không có nghĩa mint authority cũng đã bị bỏ.

## 7. Từ bỏ owner trên bề mặt nhưng vẫn giữ quyền khác

Một sự kiện `OwnershipTransferred` hoặc `owner() == address(0)` chỉ nói về quyền owner đó. Quyền khác, allowance, proxy admin hoặc hợp đồng ngoài có thể còn hiệu lực.

**Override renounce chỉ phát event:** ví dụ owner trong storage vẫn chưa đổi.

```solidity
// RỦI RO: renounceOwnership không thực sự bỏ quyền sở hữu
function renounceOwnership() public override onlyOwner {
    // Phát sự kiện nhưng không xóa owner
    emit OwnershipTransferred(owner(), address(0));
    // owner() vẫn trả về người triển khai!
    // Thiếu: _transferOwnership(address(0));
}
```

**Admin thứ hai đặt trong constructor:** owner về 0 nhưng `_shadowAdmin` vẫn gọi được hàm đặc quyền.

```solidity
// RỦI RO: constructor đặt quản trị viên thứ hai vẫn còn quyền sau khi từ bỏ ownership
address private _shadowAdmin;

constructor() {
    _shadowAdmin = msg.sender;
}

modifier onlyAdmin() {
    require(msg.sender == owner() || msg.sender == _shadowAdmin);
    _;
}

// Owner có thể từ bỏ quyền nhưng _shadowAdmin vẫn kiểm soát hợp đồng
function setFees(uint256 fee) external onlyAdmin { ... }
```

**Allowance cấp từ trước:** bỏ owner không hủy quyền `transferFrom` đã cấp đối với token hợp đồng đang giữ. Cần xác định số dư nào thực sự bị quyền đó chi phối; không suy rằng được rút mọi ví người dùng.

```solidity
// RỦI RO: constructor cấp phép mức tối đa cho người triển khai
constructor() {
    _approve(address(this), msg.sender, type(uint256).max);
    // Sau khi từ bỏ ownership, người triển khai vẫn có thể transferFrom token của hợp đồng
}
```

**CREATE2 và giả định về mã tại địa chỉ:**

```solidity
// Điểm cần rà: hợp đồng được triển khai qua CREATE2
// Trong một số môi trường EVM cũ, có thể tự hủy rồi triển khai mã khác tại cùng địa chỉ; cần xét ngữ nghĩa SELFDESTRUCT của chain
// Trong kịch bản đó, mã và trạng thái hợp đồng thay đổi nhưng các tham chiếu từ bên ngoài tới địa chỉ có thể vẫn tồn tại
// Đặc biệt cần xem xét khi kết hợp với mẫu proxy
```

Chú thích trên là mô tả rủi ro lịch sử, không phải khả năng mặc định của mọi CREATE2. Địa chỉ CREATE2 ràng buộc deployer/salt/init-code hash; việc thay mã ở cùng địa chỉ cần điều kiện cụ thể. Semantics `selfdestruct` sau thay đổi EVM và khác biệt chain có thể chặn kịch bản xóa/reredeploy. Phải chứng minh trên môi trường mục tiêu.

```bash
# Ghi đè renounceOwnership: kiểm tra có gọi super hoặc thực hiện đầy đủ việc bỏ quyền không
grep -rn "function renounceOwnership.*override" src/ --include="*.sol"
grep -rn "renounceOwnership" -A5 src/ --include="*.sol" | grep -v "_transferOwnership\|super\."

# Các mẫu quản trị viên ẩn
grep -rn "_admin\|_shadowAdmin\|_secondOwner\|_backupOwner\|_manager" src/ --include="*.sol"
grep -rn "modifier.*admin\|modifier.*manager\|modifier.*operator" src/ --include="*.sol"

# Cấp phép token trong constructor
grep -rn "constructor" -A10 src/ --include="*.sol" | grep "_approve\|allowance\|type(uint256).max"

# Triển khai bằng CREATE2
grep -rn "CREATE2\|create2\|selfdestruct\|SELFDESTRUCT" src/ --include="*.sol"

# Nhiều vai trò có đặc quyền
grep -rn "onlyOwner\|onlyAdmin\|onlyOperator\|onlyManager" src/ --include="*.sol" | sort | uniq -c | sort -rn
```

Dùng renounce mặc định, không role thứ hai, không allowance nguy hiểm, không đường thay mã và xác nhận owner bằng 0 là tập bằng chứng mạnh hơn chỉ nhìn event. Vẫn cần kiểm tra tất cả địa chỉ/quyền liên quan và mã thực đang chạy.

## 8. Cơ chế swap làm người giữ token dễ bị MEV

MEV là giá trị thu được nhờ chọn/chèn/sắp thứ tự giao dịch. Trong sandwich, bên khác giao dịch trước và sau giao dịch nạn nhân để hưởng biến động giá. Token có auto-swap, route bắt buộc hoặc thay số dư trong swap có thể tạo cơ hội dễ đoán; không thể từ đó suy chắc chắn tác giả có ý đồ gian lận.

**Auto-swap nhận bất kỳ đầu ra nào:** `amountOutMin = 0` bỏ giới hạn giá tối thiểu, nhưng lợi nhuận sandwich còn phụ thuộc thanh khoản/chi phí; chữ “guaranteed” trong chú thích nguồn cần được kiểm chứng.

```solidity
// RỦI RO: tự động hoán đổi với lượng đầu ra tối thiểu bằng 0
function swapTokensForEth(uint256 tokenAmount) private {
    address[] memory path = new address[](2);
    path[0] = address(this);
    path[1] = uniswapV2Router.WETH();

    uniswapV2Router.swapExactTokensForETHSupportingFeeOnTransferTokens(
        tokenAmount,
        0, // amountOutMin = 0 chấp nhận đầu ra bất kỳ → tạo cơ hội tấn công sandwich
        path,
        address(this),
        block.timestamp
    );
}
```

**Buộc route qua pool có thanh khoản mỏng:** cần kiểm tra ai sửa `mandatoryPool`, pool thật, mức giá và đường gọi swap.

```solidity
// RỦI RO: hợp đồng buộc hoán đổi qua một pool chỉ định
address public mandatoryPool; // Owner có thể thay đổi giá trị này

function _transfer(address from, address to, uint256 amount) internal {
    if (to == uniswapPair && amount > swapThreshold) {
        // Buộc đi qua mandatoryPool trước
        _swapVia(mandatoryPool, amount);
    }
}
// Owner đặt mandatoryPool thành pool ít thanh khoản do mình kiểm soát
// → Có thể gây trượt giá rất lớn và tạo cơ hội thu lợi MEV
```

**Rebase khi swap:** số dư/tổng cung đổi có thể làm reserve và giá lệch nhau. Cần tính từ công thức rebase và hành vi AMM, không coi mọi rebase là lỗi.

```solidity
// RỦI RO: số dư thay đổi sau mỗi swap tạo cơ hội kinh doanh chênh lệch giá
function _transfer(address from, address to, uint256 amount) internal {
    if (to == uniswapPair || from == uniswapPair) {
        _rebase(); // Thay totalSupply trong mỗi swap
        // Tạo chênh lệch giữa giá thực và giá được kỳ vọng
        // Bot có thể tính tác động của việc điều chỉnh nguồn cung để thực hiện sandwich
    }
}
```

```bash
# Tự động swap nhưng không đặt mức đầu ra tối thiểu
grep -rn "amountOutMin.*0\|swapExact.*,\s*0\s*," src/ --include="*.sol"
grep -rn "swapExactTokensForETH\|swapExactTokensForTokens" -A5 src/ --include="*.sol" | grep "0,"

# Buộc tuyến đường giao dịch
grep -rn "mandatoryPool\|forcedRoute\|requiredPool\|routeVia" src/ --include="*.sol"

# Điều chỉnh nguồn cung khi swap xảy ra
grep -rn "_rebase\|rebase()\|_reflect\|reflect()" src/ --include="*.sol"
grep -rn "function _transfer" -A20 src/ --include="*.sol" | grep "rebase\|reflect\|sync"

# Thao túng ngưỡng kích hoạt swap
grep -rn "swapThreshold\|numTokensSellToAddToLiquidity\|swapTokensAtAmount" src/ --include="*.sol"
grep -rn "setSwapThreshold\|setSwapAmount\|updateSwapTokens" src/ --include="*.sol"
```

Đầu ra tối thiểu được tính từ nguồn giá phù hợp, không auto-swap trong transfer, không cơ chế rebase nhạy cảm và route được kiểm tra có thể giảm những đường đã nêu. Một `amountOutMin` khác 0 nhưng tính từ giá đã bị thao túng cũng không đủ. Mức bảo vệ và tác động thực tế phải được chứng minh.

## Bảng tra nhanh

Mức nghiêm trọng dưới đây là mức nguồn gợi ý khi đường gây hại đã được xác nhận, không phải kết luận tự động từ grep.

| Nhóm | Nền tảng | Từ khóa nên đọc tiếp | Mức nguồn gợi ý |
|---|---|---|---|
| Mint ẩn | EVM | `mint`, `_mint`, sửa tổng cung, upgrade/delegatecall | Critical |
| Chặn chuyển/bán | EVM | `blacklist`, `maxTxAmount`, override approve | Critical |
| Thao túng phí | EVM | `setFee`, `setSellFee`, giới hạn và ví nhận | High–Critical |
| Rút LP | EVM | `emergencyWithdraw`, `migrateLP`, `sync` | Critical |
| Bonding curve | EVM/Solana | Reserve ảo, setter curve, graduation | High |
| Giữ authority | Solana | Mint/freeze/update/upgrade authority | Critical theo nguồn, cần xét thiết kế |
| Renounce giả | EVM | Override renounce, admin khác, allowance | Critical |
| MEV qua cơ chế token | EVM | `amountOutMin`, rebase, route bắt buộc | High |

Tiếp theo: [Audit token trên Solana](11-solana-token-audit.md).
