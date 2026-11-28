---
name: dex-lp-attacks
description: "Các hướng phân tích tích hợp token với DEX và thanh khoản: mở pool, quyền rút LP, auto-swap, sandwich, thanh khoản tập trung, migration, giá tức thời và chênh lệch giữa DEX. Có mã minh họa, lệnh grep và quy trình xác minh."
---

# DEX và thanh khoản: từ dấu hiệu tới đường gây thiệt hại

Chương này tập trung vào lỗi hoặc quyền nguy hiểm trong **cách token/giao thức tích hợp với DEX**: ai nhận LP, ai rút được, swap có giới hạn giá không, migration làm gì và giá pool được dùng ở đâu.

Arbitrage, MEV hay quyền rút LP theo đúng thiết kế không tự là lỗi bảo mật hoặc finding bounty. Cần chỉ rõ logic sai, cam kết/quyền bị vi phạm và hậu quả nằm trong phạm vi chương trình. Các ví dụ dưới là mẫu nghiên cứu từ nguồn, không phải giao dịch đã được thực hiện trong bản dịch.

## 1. Mua sớm lúc pool vừa mở

Khi tạo pool và thêm thanh khoản, bên có lợi thế quan sát/sắp thứ tự giao dịch có thể mua trước, rồi bán khi nhu cầu tăng. Trên Ethereum, thông tin có thể xuất hiện trong mempool công khai hoặc qua đường gửi khác; trên Solana cơ chế truyền giao dịch khác, không nên giả định có mempool giống Ethereum.

Nguồn gọi những block đầu là thời điểm dễ sinh lời nhất. Đây không phải lợi nhuận bảo đảm: giá có thể giảm, phí có thể cao và giao dịch có thể không được đưa vào đúng thứ tự.

### Mẫu 1: không có giới hạn riêng cho lúc launch

Mã gốc minh họa thêm giới hạn giao dịch trong ba block đầu. Tuy nhiên **thiếu anti-snipe không mặc nhiên là lỗi**, vì nhiều ERC20 chuẩn chủ đích cho giao dịch tự do. Cơ chế anti-bot cũng có thể tạo hạn chế bất lợi hoặc bị lách; cần đối chiếu thiết kế.

```solidity
// RỦI RO: không có bảo vệ trong những block đầu sau khi ra mắt
// Người mua trong block đầu tiên nhận giá tốt nhất của ví dụ
function _transfer(address from, address to, uint256 amount) internal override {
    // Không kiểm tra block ra mắt
    super._transfer(from, to, amount);
}

// Ví dụ phòng vệ: chống mua sớm trong N block đầu
uint256 public launchBlock;
uint256 public constant SNIPE_BLOCKS = 3;

function _transfer(address from, address to, uint256 amount) internal override {
    if (block.number <= launchBlock + SNIPE_BLOCKS) {
        require(amount <= maxTxAmount / 10, "Anti-snipe: reduced max during launch");
        // Hoặc áp phí cao hơn trong các block mở bán, với giới hạn rõ ràng
    }
    super._transfer(from, to, amount);
}
```

### Mẫu 2: thêm thanh khoản và bật giao dịch ở hai giao dịch khác nhau

Khoảng giữa hai thao tác có thể tạo cửa sổ ngoài dự kiến nếu đường transfer chưa thực thi điều kiện `tradingEnabled` đúng. Nếu đã chặn mọi đường mua/bán trước launch thì chỉ tách hai giao dịch chưa chứng minh bị mua sớm. Mẫu gộp nguyên tử giảm khoảng trống nhưng vẫn phải xét callback và quyền.

```solidity
// RỦI RO: addLiquidity và enableTrading là hai giao dịch riêng
// Khoảng trống giữa hai giao dịch tạo cơ hội mua trước
function addLiquidity() external onlyOwner {
    router.addLiquidityETH{value: address(this).balance}(
        address(this), balanceOf(address(this)), 0, 0, owner(), block.timestamp
    );
    // Chưa bật giao dịch nhưng pair đã tồn tại và có dự trữ
}

function enableTrading() external onlyOwner {
    tradingEnabled = true;
    launchBlock = block.number;
    // Giữa addLiquidity và enableTrading có khoảng thời gian có thể bị tận dụng
}

// Cách phòng vệ: thực hiện các bước mở bán nguyên tử
function launch() external onlyOwner {
    router.addLiquidityETH{value: address(this).balance}(...);
    tradingEnabled = true;
    launchBlock = block.number;
    // Một giao dịch duy nhất, không có khoảng trống giữa hai bước
}
```

```bash
# Cơ chế mở bán
grep -rn "enableTrading\|openTrading\|setTrading\|tradingEnabled\|tradingActive" src/ --include="*.sol"
grep -rn "launchBlock\|launch_block\|startBlock" src/ --include="*.sol"
grep -rn "addLiquidity\|addLiquidityETH" src/ --include="*.sol"

# Bảo vệ khỏi bot mua trước khi mở bán hoàn tất
grep -rn "SNIPE\|antiSnipe\|antiBot\|launchBlock.*block.number" src/ --include="*.sol"

# Các bước mở bán tách rời cần được rà soát
grep -rn "function.*[Ll]iquidity\|function.*[Tt]rading\|function.*[Ll]aunch" src/ --include="*.sol"

# Solana: khởi tạo pool Raydium
grep -rn "initialize.*pool\|create_pool\|InitializePool" src/ --include="*.rs"
grep -rn "open_trading\|enable_trading\|start_trading" src/ --include="*.rs"
```

Tái hiện cần chỉ rõ block, trạng thái trading, pair và lệnh swap đi qua kiểm tra nào. Đừng chỉ đưa một lần mua sớm làm bằng chứng lỗi.

## 2. Quyền rút thanh khoản

Với pool kiểu V2, LP token biểu thị quyền rút phần dự trữ tương ứng. Creator giữ LP có thể rút theo thiết kế. Điều cần kiểm tra là quyền đó có trái lời hứa khóa, bị che giấu hoặc bị chuyển sai do lỗi không. Rút thanh khoản làm giao dịch khó hơn và giá dễ biến động, nhưng không nhất thiết tự đặt giá số học về 0 ngay lập tức.

### LP do auto-liquidity tạo ra lại về owner

Nguồn minh họa token thu phí, bán một phần ra ETH, nạp thanh khoản rồi gửi LP cho owner. Cần đối chiếu ai đáng lẽ được nhận LP. Gửi tới `0xdead` là cách làm quyền khó chi tiêu theo giả định về địa chỉ, không phải gọi burn giảm tổng cung LP; không nên đánh đồng hai thao tác.

```solidity
// RỦI RO: thanh khoản tự động tạo từ phí nhưng token LP lại thuộc owner
function swapAndLiquify(uint256 tokens) private {
    uint256 half = tokens / 2;
    uint256 otherHalf = tokens - half;

    swapTokensForEth(half);
    uint256 newBalance = address(this).balance;

    router.addLiquidityETH{value: newBalance}(
        address(this),
        otherHalf,
        0,
        0,
        owner(), // Token LP về OWNER thay vì hợp đồng hoặc địa chỉ không thể sử dụng
        block.timestamp
    );
}

// Ví dụ khóa quyền rút: gửi LP tới địa chỉ không thể sử dụng, tương tự đốt LP
router.addLiquidityETH{value: newBalance}(
    address(this), otherHalf, 0, 0,
    address(0xdead), // Token LP được đốt hoặc đưa tới địa chỉ không thể sử dụng theo cơ chế này
    block.timestamp
);
```

### Locker cho phép rút sớm qua hàm đổi thời hạn

Mẫu dưới có `extend(newUnlockTime)` nhưng không bắt thời hạn mới lớn hơn thời hạn cũ. Owner có thể đặt về quá khứ, nên “extend” thực chất còn cho rút ngắn. Đồng thời cần kiểm tra `lock()` ai gọi được, có ghi đè thời gian của khoản khác không và ownership được khởi tạo thế nào; mã minh họa chưa phải locker hoàn chỉnh.

```solidity
// RỦI RO: hợp đồng khóa có hàm rút khẩn cấp vượt qua thời hạn
contract LPLocker {
    uint256 public unlockTime;
    address public owner;

    function lock(address token, uint256 duration) external {
        IERC20(token).transferFrom(msg.sender, address(this),
            IERC20(token).balanceOf(msg.sender));
        unlockTime = block.timestamp + duration;
    }

    function withdraw(address token) external {
        require(block.timestamp >= unlockTime, "Still locked");
        IERC20(token).transfer(owner, IERC20(token).balanceOf(address(this)));
    }

    // CỬA HẬU: extend có thể đặt unlockTime về thời điểm quá khứ
    function extend(uint256 newUnlockTime) external {
        require(msg.sender == owner);
        unlockTime = newUnlockTime; // Đặt bằng 0 có nghĩa là mở khóa ngay
    }
}
```

```bash
# Địa chỉ nhận token LP
grep -rn "addLiquidityETH\|addLiquidity" -A5 src/ --include="*.sol" | grep "owner\|msg.sender\|_owner"

# Hợp đồng khóa token LP
grep -rn "unlockTime\|lockDuration\|lockPeriod\|lock.*LP\|lockLiquidity" src/ --include="*.sol"
grep -rn "emergencyWithdraw\|forceWithdraw\|extend.*unlock" src/ --include="*.sol"

# Các mẫu địa chỉ không thể sử dụng làm nơi nhận LP; vẫn cần kiểm chứng quyền kiểm soát
grep -rn "0xdead\|address(0)\|DEAD_ADDRESS\|BURN_ADDRESS" src/ --include="*.sol"

# Cách xử lý LP trên Solana
grep -rn "burn.*lp\|lp.*burn\|burn_lp_tokens" src/ --include="*.rs"
grep -rn "remove_liquidity\|withdraw_liquidity\|close_position" src/ --include="*.rs"
```

Khi xác minh khóa LP, ghi địa chỉ LP, lượng/tỷ lệ khóa, contract giữ, beneficiary, thời điểm mở khóa và mọi đường emergency/migration/upgrade. Burn hoặc lock LP không ngăn các quyền mint/fee/hook khác của token.

## 3. Cơ chế token làm sandwich dễ hơn

Sandwich thường gồm giao dịch đặt trước để làm giá bất lợi cho nạn nhân và giao dịch đặt sau để đóng vị thế. Không phải mọi hoạt động MEV đều được bounty chấp nhận; tập trung vào logic tích hợp gây thất thoát có thể chứng minh.

### Auto-swap không có đầu ra tối thiểu

Token bán cả lượng phí đã gom khi đạt ngưỡng, với `amountOutMin = 0`. Cách gọi “zero slippage” trong nguồn nên hiểu là **không đặt giới hạn trượt giá**, không phải không có trượt giá.

```solidity
// RỦI RO: token phí tích lũy được swap mà không có giới hạn trượt giá
function _transfer(address from, address to, uint256 amount) internal {
    uint256 contractBalance = balanceOf(address(this));
    if (contractBalance >= swapThreshold && to == uniswapPair) {
        swapTokensForETH(contractBalance); // Hoán đổi TOÀN BỘ token tích lũy
    }
    // ...
}

function swapTokensForETH(uint256 amount) private {
    router.swapExactTokensForETHSupportingFeeOnTransferTokens(
        amount,
        0, // Đầu ra tối thiểu bằng 0 → không có bảo vệ trước tác động giá và sandwich
        path,
        address(this),
        block.timestamp
    );
}
```

Chú thích “sandwich guaranteed” chỉ là khẳng định của ví dụ. PoC phải tính phí AMM, gas, quy mô pool, thứ tự giao dịch và lợi nhuận thực; không phải mọi swap minOut 0 đều tạo cơ hội có lãi.

### Ngưỡng swap công khai/dễ dự đoán

Ngưỡng công khai giúp người khác biết khi nào một lệnh bán lớn có thể xảy ra. Tuy nhiên tính công khai là bình thường trên chain, không tự là lỗ hổng. Chuỗi mô tả trong chú thích nguồn cũng cần tính lại: mua trước một lệnh bán lớn thường không mặc nhiên có lãi; còn phải xác định phía giao dịch trước/sau hợp lý và điều kiện kích hoạt thật.

```solidity
// RỦI RO: ngưỡng công khai và lượng swap cố định giúp dự đoán giao dịch
uint256 public swapThreshold = 1000000e18;

// Chiến lược sandwich minh họa:
// 1. Theo dõi contractTokenBalance tiến gần swapThreshold
// 2. Tạo giao dịch nhỏ khiến số dư vượt ngưỡng
// 3. Hợp đồng tự swap 1 triệu token → tạo áp lực bán lớn
// 4. Kẻ tấn công bố trí lệnh mua/bán quanh giao dịch tự swap để thu chênh lệch; cần kiểm chứng thứ tự thực tế
```

### Chuyển token vào pair rồi sync

`sync()` cập nhật reserve theo số dư; không phải tự thân là thao tác độc hại. Nếu một hàm thường xuyên tạo thay đổi reserve lớn dễ đoán, cần xem ai có thể lợi dụng, pool có giá tham chiếu nào và giá trị đi đâu.

```solidity
// RỦI RO: chuyển thẳng vào pair rồi sync có thể thao túng giá
function distributeRewards() external onlyOwner {
    _transfer(address(this), pair, rewardAmount);
    IUniswapV2Pair(pair).sync(); // Buộc pair đọc lại số dư dự trữ
    // Giá thay đổi trong cùng giao dịch mà không có kiểm tra mức trượt giá
    // Kẻ tấn công có thể bố trí giao dịch sandwich xung quanh giao dịch này
}
```

```bash
# Tự động swap nhưng không đặt mức đầu ra tối thiểu
grep -rn "swapExactTokensForETH\|swapExactTokensForTokens" -B2 -A10 src/ --include="*.sol" | grep -E "0,|amountOutMin.*0"

# Ngưỡng kích hoạt swap
grep -rn "swapThreshold\|swapTokensAtAmount\|numTokensSellToAddToLiquidity\|minTokensBeforeSwap" src/ --include="*.sol"
grep -rn "setSwapThreshold\|updateSwapTokensAt\|setNumTokens" src/ --include="*.sol"

# Các lời gọi sync trên pair
grep -rn "\.sync()\|IUniswapV2Pair.*sync\|pair\.sync" src/ --include="*.sol"

# Chuyển token trực tiếp vào pair
grep -rn "transfer.*pair\|_transfer.*uniswapPair\|_transfer.*pancakePair" src/ --include="*.sol"
```

Để báo lỗi, trình bày trạng thái pool trước/sau từng giao dịch, lượng tài sản nạn nhân đáng lẽ nhận và lượng thực nhận, lợi nhuận bên tấn công sau chi phí, cùng giới hạn bảo vệ đang có.

## 4. Thanh khoản tập trung và quyền đối với position

Uniswap V3 và Orca Whirlpools cho cung cấp thanh khoản trong một khoảng giá; Meteora DLMM tổ chức theo các bin nên cần đọc mô hình riêng. Không áp toàn bộ công thức V3 cho DLMM chỉ vì cả hai đều tập trung thanh khoản.

Nguồn minh họa creator mở khoảng `[0.0001, 0.001]`, giá tăng lên `0.002`, position trở thành một phía tài sản rồi creator rút. Tài sản nào còn lại phụ thuộc thứ tự token và chiều báo giá; không phải lúc nào cũng 100% ETH. Khi giá đi qua một khoảng, cơ chế LP đổi dần tài sản theo đúng thiết kế.

Vì vậy khoảng hẹp hoặc position một phía **không tự là rug/lỗi DEX**. Cần xem creator có quyền rút trái cam kết khóa, chiếm quyền position hoặc giao thức tích hợp định giá sai không. Khi rút hết một vùng, thanh khoản khả dụng giảm, nhưng “giá chắc chắn sụp” còn phụ thuộc các vùng/pool khác và giao dịch tiếp theo.

```bash
# Quản lý vị thế Uniswap V3
grep -rn "INonfungiblePositionManager\|NonfungiblePositionManager" src/ --include="*.sol"
grep -rn "mint.*position\|increaseLiquidity\|decreaseLiquidity\|collect" src/ --include="*.sol"
grep -rn "tickLower\|tickUpper\|tick_lower\|tick_upper" src/ --include="*.sol"

# Vị thế Orca Whirlpool
grep -rn "open_position\|close_position\|increase_liquidity\|decrease_liquidity" src/ --include="*.rs"
grep -rn "tick_lower_index\|tick_upper_index\|Whirlpool" src/ --include="*.rs"

# Pool Meteora DLMM
grep -rn "add_liquidity.*bin\|remove_liquidity.*bin\|active_bin" src/ --include="*.rs"
grep -rn "LbPair\|lb_pair\|DLMM\|meteora" src/ --include="*.rs"

# Tìm khoảng giá thanh khoản hẹp trong V3/Whirlpool
# Ví dụ tickUpper - tickLower < 200 là khoảng hẹp cần xem xét; tự nó chưa chứng minh hành vi rút thanh khoản lừa đảo
```

Nguồn gợi ý `tickUpper - tickLower < 200` như dấu hiệu khoảng hẹp. Ý nghĩa giá còn tùy tick spacing, decimals và cách báo giá; dùng nó để chọn chỗ đọc, không làm ngưỡng kết luận gian lận.

## 5. Di chuyển pool/router

Migration có thể hợp lệ khi chuyển hạ tầng. Đường gây hại xuất hiện nếu quyền rút/add lại thanh khoản, địa chỉ router, nơi nhận LP hoặc logic nhận diện pair cho phép một bên chuyển giá trị ngoài cam kết.

Mẫu nguồn gồm hai trường hợp:

- `setPair` chỉ đổi biến nhận diện pair. Pool cũ vẫn tồn tại; việc người dùng không bán được chỉ xảy ra nếu logic transfer/fee dùng biến đó theo cách chặn đường cũ. Phải chỉ ra điều kiện cụ thể.
- `migrate` rút thanh khoản cũ và thêm vào router mới, nhưng LP mới gửi về owner. Cần kiểm tra allowance, router hợp lệ, slippage, quyền gọi và đúng lượng tài sản tái nạp; thay router tùy ý có thể tạo rủi ro lớn.

```solidity
// RỦI RO: thay pair có thể làm hỏng luồng bán của người nắm giữ ở pair cũ
address public uniswapPair;

function setPair(address _newPair) external onlyOwner {
    uniswapPair = _newPair;
    // Logic thuế lúc này áp dụng cho pair mới
    // Pair cũ vẫn tồn tại nhưng hợp đồng không còn nhận diện nó
    // Người dùng ở pair cũ có thể không bán được do logic thuế không còn phù hợp
}

// Điểm cần rà: chuyển toàn bộ thanh khoản
function migrate(address _newRouter) external onlyOwner {
    // Rút toàn bộ thanh khoản khỏi pair hiện tại
    uint256 lpBalance = IERC20(uniswapPair).balanceOf(address(this));
    IUniswapV2Router02(router).removeLiquidityETH(
        address(this), lpBalance, 0, 0, address(this), block.timestamp
    );
    // Thêm thanh khoản vào pair mới
    IUniswapV2Router02(_newRouter).addLiquidityETH{value: address(this).balance}(
        address(this), balanceOf(address(this)), 0, 0, owner(), block.timestamp
    );
    router = _newRouter;
}
```

```bash
# Các hàm thay pair
grep -rn "setPair\|setNewPair\|updatePair\|changePair\|_pair\s*=" src/ --include="*.sol"
grep -rn "setRouter\|updateRouter\|changeRouter\|_router\s*=" src/ --include="*.sol"

# Các hàm chuyển thanh khoản
grep -rn "function migrate\|function migration\|migrateLP\|migrateLiquidity" src/ --include="*.sol"

# Mẫu rút thanh khoản rồi thêm lại nơi khác
grep -rn "removeLiquidity\|removeLiquidityETH" src/ --include="*.sol"

# Cơ chế tương đương trên Solana
grep -rn "migrate_pool\|close_pool\|transfer_pool_authority" src/ --include="*.rs"
```

Chứng minh theo dòng tài sản: ai giữ LP cũ, ai được phê duyệt rút, token/ETH đi đâu, LP mới thuộc ai, pool cũ còn gì và người dùng nào bị ảnh hưởng. Chỉ đổi biến `pair` không tự rút reserve ra khỏi pool cũ.

## 6. Flash loan với pool thanh khoản mỏng

Nguồn dùng khoảng 10.000–100.000 USD thanh khoản làm bối cảnh meme coin, không phải mức điển hình đã được kiểm chứng. Pool mỏng thường cần ít vốn hơn để làm giá lệch; flash loan có thể tăng quy mô vốn trong cùng giao dịch, nhưng vẫn có phí và giới hạn thanh khoản.

Chuỗi có ý nghĩa với bounty thường là: thay reserve/giá → giao thức khác dùng giá sai cho quyền vay/rút/phát hành → thu lợi → hoàn trả vốn vay. Nếu chỉ mua rồi bán ngược trên cùng AMM, phí và đường cong giá thường gây lỗ; phải có cơ chế cho phép rút thêm giá trị để chứng minh khai thác.

Đoạn nguồn nói dùng ETH/SOL mua meme coin làm giá meme coin “giảm” có chiều diễn đạt không nhất quán. Khi tính PoC, xác định token0/token1, đơn vị giá và chiều swap: mua token thường làm giá token tính bằng tài sản đối ứng tăng, bán token làm giảm.

### Đọc giá tức thời từ reserve

```solidity
// CÓ LỖI: đọc giá tức thời từ dự trữ pool, có thể bị thao túng
function getTokenPrice() public view returns (uint256) {
    (uint112 reserve0, uint112 reserve1,) = IUniswapV2Pair(pair).getReserves();
    return uint256(reserve1) * 1e18 / uint256(reserve0);
    // Giá này có thể bị thao túng trong một giao dịch bằng khoản vay nhanh
}

// Phương án phòng vệ: dùng TWAP hoặc oracle bên ngoài phù hợp
function getTokenPrice() public view returns (uint256) {
    // TWAP của Uniswap V2
    uint256 price0Cumulative = IUniswapV2Pair(pair).price0CumulativeLast();
    // ... tính giá trung bình có trọng số theo thời gian
}
```

`reserve1 * 1e18 / reserve0` chỉ là tỷ lệ thô; còn phải điều chỉnh decimals, thứ tự token, reserve bằng 0 và overflow. Phần TWAP ở cuối mã là khung chưa hoàn chỉnh: đọc `price0CumulativeLast()` một lần chưa đủ tính trung bình; cần các quan sát theo thời gian và xử lý cập nhật đúng.

```bash
# Đọc giá tức thời, có rủi ro bị thao túng bằng khoản vay nhanh
grep -rn "getReserves()\|reserve0\|reserve1" src/ --include="*.sol"
grep -rn "price.*reserve\|token.*price.*pair\|getTokenPrice\|getPrice" src/ --include="*.sol"

# Các hàm nhận khoản vay nhanh
grep -rn "flashLoan\|flash_loan\|FlashLoan\|onFlashLoan\|executeOperation" src/ --include="*.sol"

# Dùng TWAP để giảm rủi ro thao túng giá tức thời
grep -rn "TWAP\|twap\|priceCumulative\|price0Cumulative\|observe" src/ --include="*.sol"
```

Có từ khóa TWAP hoặc oracle ngoài không tự bảo đảm an toàn. Kiểm tra cửa sổ lấy mẫu, thanh khoản, tuổi giá, miền giá trị và cách tích hợp. Chọn nguồn theo tài sản/chain và mô hình đe dọa, không theo thứ hạng chung “spot xấu, TWAP tốt, Chainlink tốt nhất” như checklist gốc giản lược.

## 7. Chênh giá giữa các DEX

Một token giao dịch ở hai nơi có giá khác nhau là điều bình thường và tạo arbitrage. Để tìm lỗi tích hợp, kiểm tra phí khác nhau theo pair, route nội bộ chỉ qua một DEX, rebase làm balance/reserve lệch hoặc cách nhận diện pair bị thiếu. Sau đó chứng minh giá trị bị lấy vượt quy tắc thiết kế, thay vì chỉ ghi có cơ hội mua thấp bán cao.

```bash
# Theo dõi nhiều pair
grep -rn "pair1\|pair2\|pairs\[\|_pairs\|automatedMarketMakerPairs" src/ --include="*.sol"
grep -rn "setAutomatedMarketMakerPair\|addPair\|removePair" src/ --include="*.sol"

# Mức thuế riêng cho từng pair
grep -rn "pairFee\|_pairTax\|feeForPair\|taxByPair" src/ --include="*.sol"

# Nhiều router DEX
grep -rn "router1\|router2\|_routers\|secondaryRouter" src/ --include="*.sol"
```

## Bảng chọn nơi đọc mã theo DEX

Các tên hệ sinh thái/chain trong bảng theo ví dụ nguồn, không phải danh sách mạng triển khai đầy đủ hay khuyến nghị sử dụng dịch vụ.

| DEX/mô hình | Ví dụ hệ sinh thái | Điểm cần xem | Từ khóa |
|---|---|---|---|
| Uniswap V2 | Ethereum/EVM | Quyền LP, balance/reserve, sync | `IUniswapV2Pair`, `sync` |
| Uniswap V3 | Ethereum/EVM | Position, khoảng giá, quyền rút | `NonfungiblePositionManager`, `tickLower` |
| PancakeSwap | BSC/EVM | Tích hợp router/pool và MasterChef khi có | `IPancakeRouter`, `PancakeFactory` |
| Raydium CPMM | Solana | LP supply/burn/lock, khởi tạo pool | `raydium_amm`, `create_pool` |
| Raydium CLMM | Solana | Quyền position và phạm vi thanh khoản | `raydium_clmm`, `open_position` |
| Orca Whirlpools | Solana | Tick và quyền đóng/rút position | `Whirlpool`, `tick_lower_index` |
| Meteora DLMM | Solana | Phân bố bin và quyền thêm/rút | `LbPair`, `active_bin` |
| pump.fun theo mô hình nguồn | Solana | Curve, graduation, launch và migration | `bonding_curve`, `graduate` |
| Jupiter | Solana | Route/program/pool được hỗ trợ, slippage | `jupiter`, `route_plan` |

## Quy trình rà soát nhanh tích hợp token–DEX

1. **Xác định DEX thực tế:** đối chiếu router/pair/pool trong mã với địa chỉ trên chain và phiên bản tương ứng.
2. **Theo quyền thanh khoản:** LP/position đi đâu, ai rút được, lock/burn có đúng như công bố không?
3. **Đọc quyền migration:** ai đổi pair/router, ai nhận tài sản và LP sau chuyển?
4. **Đọc auto-swap:** điều kiện kích hoạt, số lượng, minOut, deadline, route, phí và khả năng gọi lại.
5. **Theo các thay đổi trực tiếp của pair:** transfer, rebase, skim/sync và phần tính toán nào tin reserve/số dư đó.
6. **Với thanh khoản tập trung:** khoảng giá/bin, quyền position và tính nhất quán với cam kết của giao thức.
7. **Kiểm tra nguồn giá:** ai đọc giá này để quyết định quyền nhận tài sản, nguồn có thể bị thao túng đến mức nào và biện pháp bảo vệ có thực sự chặn được không?

Mỗi điểm trên tạo một giả thuyết để kiểm chứng. Kết luận cần có chuỗi thao tác, điều kiện thực tế và định lượng thiệt hại; grep hoặc sự xuất hiện của một hàm chỉ giúp xác định nơi bắt đầu.

Quay lại: [Tám nhóm rủi ro token/meme coin](10-meme-coin-bugs.md).
