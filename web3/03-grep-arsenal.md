---
name: web3-grep-arsenal
description: "Lệnh grep/regex để map bề mặt hợp đồng theo nhóm lỗi, xếp tier, chọn mẫu theo giao thức và rà token/LP. Dùng trước đọc sâu; kết quả tìm chuỗi là manh mối, chưa phải finding."
---

# Kho lệnh tìm kiếm mã Web3

Gom các lệnh tìm chuỗi để biết nên đọc hàm nào trước, nguồn gợi ý trong 30 phút đầu. Nội dung gộp các chương grep cũ và phần tìm kiếm từ những nhóm lỗi. **Không có grep nào hiểu đầy đủ quyền, call graph hoặc trạng thái triển khai.**

## Cách dùng bản đồ

Chạy mười khối chính (nguồn ước lượng khoảng 5 phút), lưu hit vào notes, xếp tier. Lượt một đọc toàn cảnh, lượt hai đào Tier 1/2.

- **Tier 1:** gần quyền đặc biệt, external call hoặc cập nhật trạng thái chưa thấy guard; xem đầu tiên.
- **Tier 2:** mẫu đáng xem nhưng cần thêm ngữ cảnh.
- **Tier 3:** test/comment/docs hoặc thông tin, để sau nếu chưa liên quan đường thật.

## 1. Kiểm soát quyền

```bash
echo "=== ACCESS CONTROL ===" && \
grep -rn "tx\.origin" src/ --include="*.sol" && \
grep -rn "msg\.sender == owner\b" src/ --include="*.sol" && \
grep -rn "modifier only" src/ --include="*.sol" -A5 && \
grep -rn "onlyOwner\|onlyAdmin\|onlyRole" src/ --include="*.sol" | wc -l && \
grep -rn "def admin_\|router\..*admin\|function.*[Aa]dmin" src/ --include="*.sol"
```

tx.origin làm auth, modifier chỉ có if rồi im lặng khi sai, hoặc số onlyOwner ít hơn nhiều external là dấu hiệu. Với if(condition){_;} thiếu else, body thường **không chạy** khi sai; rủi ro là hàm trả như thành công/giá trị mặc định gây sai logic ở caller, không mặc nhiên body được chạy trái phép. Xem sibling có cùng yêu cầu quyền không.

## 2. Reentrancy

```bash
echo "=== REENTRANCY ===" && \
grep -rn "\.call{value\|\.call(" src/ --include="*.sol" && \
grep -rn "\.transfer(\|\.send(" src/ --include="*.sol" && \
grep -rn "safeTransfer\|safeTransferFrom" src/ --include="*.sol" && \
grep -rn "onERC721Received\|onERC1155Received\|tokensReceived" src/ --include="*.sol" && \
grep -rn "nonReentrant\|ReentrancyGuard" src/ --include="*.sol"
```

call value/safeTransfer trước effect, hook ERC721/ERC1155 và external call không guard đều cần đọc đường callback/CEI. Thiếu nonReentrant không tự là lỗi nếu bất biến vẫn được giữ.

## 3. Oracle/giá

```bash
echo "=== ORACLE / PRICE ===" && \
grep -rn "slot0\b" src/ --include="*.sol" && \
grep -rn "getReserves()" src/ --include="*.sol" && \
grep -rn "latestRoundData\|latestAnswer" src/ --include="*.sol" && \
grep -rn "updatedAt" src/ --include="*.sol" && \
grep -rn "block\.timestamp" src/ --include="*.sol" | grep -v "//\|test\|Test" | head -20
```

slot0/getReserves lấy spot price có thể bị dịch chuyển; latestRoundData không kiểm tra updatedAt có thể dùng giá cũ; latestAnswer cần xem validation. Xác nhận dữ liệu đó được dùng ra quyết định tài chính và các check ở helper/upstream.

## 4. Số học

```bash
echo "=== ARITHMETIC ===" && \
grep -rn "unchecked {" src/ --include="*.sol" && \
grep -rn "/ \|/=" src/ --include="*.sol" | grep -v "//\|test\|Test" | head -30 && \
grep -rn "mulDiv\|FullMath\|PRBMath" src/ --include="*.sol" && \
grep -rn "\* 10\*\*\|* 1e18\|* WAD\|* RAY" src/ --include="*.sol"
```

Đọc mọi unchecked (bỏ kiểm tra tràn mặc định), phép chia trước nhân, và hệ số /1e18 trong contract xử lý token 6 decimals. Cần tính hướng/lượng sai số để biết ai hưởng lợi.

## 5. Đầu vào

```bash
echo "=== INPUT VALIDATION ===" && \
grep -rn "address(0)\b" src/ --include="*.sol" && \
grep -rn "require.*length\|\.length ==" src/ --include="*.sol" && \
grep -rn "delegatecall" src/ --include="*.sol" && \
grep -rn "abi\.decode\|abi\.encodePacked" src/ --include="*.sol" | head -20
```

delegatecall có target do user chọn; abi.decode và trường độ dài/offset; batch nhận phần tử trùng có tính hai lần không. abi.decode thường tự revert với encoding sai; “không check length tường minh” không tự chứng minh vượt giới hạn.

## 6. Token

```bash
echo "=== TOKEN HANDLING ===" && \
grep -rn "IERC20\.\|ERC20\." src/ --include="*.sol" | grep "transfer\b\|transferFrom\b" && \
grep -rn "SafeERC20\|safeTransfer\b" src/ --include="*.sol" | head -10 && \
grep -rn "balanceOf(address(this))" src/ --include="*.sol" && \
grep -rn "permit(" src/ --include="*.sol" | grep -v "//\|IERC20Permit" && \
grep -rn "try.*permit\|catch.*permit" src/ --include="*.sol"
```

transfer bỏ giá trị trả về; balanceOf(this) dùng làm giá/share có thể chịu donation; permit không xử lý trường hợp bị dùng trước có thể DoS luồng ghép. Đối chiếu token hỗ trợ, SafeERC20, số dư thực nhận và nonce.

## 7. Vault ERC4626

```bash
echo "=== ERC4626 / VAULT ===" && \
grep -rn "totalAssets\|convertToShares\|previewDeposit\|previewMint" src/ --include="*.sol" && \
grep -rn "_decimalsOffset\|decimalsOffset\|virtual_shares\|dead.*shares" src/ --include="*.sol" && \
grep -rn "shares.*supply\|totalSupply\|mint.*shares" src/ --include="*.sol" | head -20
```

Thiếu _decimalsOffset là lý do xem phòng vệ người gửi đầu, không phải mọi triển khai thiếu nó đều có lỗi. totalAssets từ số dư và đường validation mint/deposit không tương đương đáng ưu tiên; nguồn dẫn MetaPool mint bỏ receipt check.

## 8. Proxy/nâng cấp

```bash
echo "=== PROXY / UPGRADE ===" && \
grep -rn "_authorizeUpgrade\|upgradeTo\|upgradeToAndCall" src/ --include="*.sol" && \
grep -rn "initialize(" src/ --include="*.sol" | grep -v "//\|test\|Test" && \
grep -rn "_disableInitializers\|initializer\b\|Initializable" src/ --include="*.sol" && \
grep -rn "StorageSlot\|ERC1967\|TransparentProxy\|UUPSUpgradeable" src/ --include="*.sol"
```

_authorizeUpgrade thiếu guard, initialize có thể gọi lại, implementation chưa khóa là dấu hiệu cần kiểm tra context/deployment. Quyền có thể nằm ở helper/caller; đọc đầy đủ trước kết luận ai cũng nâng cấp được.

## 9. Chữ ký/replay

```bash
echo "=== SIGNATURES ===" && \
grep -rn "ecrecover\|ECDSA\.recover" src/ --include="*.sol" && \
grep -rn "chainId\|block\.chainid\|DOMAIN_SEPARATOR" src/ --include="*.sol" && \
grep -rn "nonces\[" src/ --include="*.sol" && \
grep -rn "keccak256.*abi\.encode" src/ --include="*.sol" | head -20
```

Tìm domain/chainId, nonce và check ecrecover!=address(0). Chúng có thể được đóng trong thư viện, không xuất hiện cùng dòng grep; chứng minh cùng chữ ký có dùng lại/chuyển miền được không.

## 10. Độ đầy đủ trạng thái/quyền

```bash
echo "=== STATE COMPLETENESS ===" && \
grep -rn "grantRole\|revokeRole\|hasRole" src/ --include="*.sol" && \
grep -rn "bytes32.*ROLE\s*=" src/ --include="*.sol" && \
grep -rn "function.*migrate\|function.*batch.*stake\|function.*multiStake" src/ --include="*.sol" -A10 && \
grep -rn "} catch" src/ --include="*.sol" -A5 | grep -A5 "revert\|Error" && \
grep -rn "cached\|_cache\|lastKnown\|storedBalance" src/ --include="*.sol"
```

Role được định nghĩa nhưng chưa tìm thấy grant; flag chỉ đặt sau vòng lặp khi mảng có thể rỗng; catch-revert trên đường sống còn; cache khởi tạo zero không có guard lần đầu. Đối chiếu script triển khai, quyền sửa role và caller trước kết luận role vĩnh viễn rỗng hay chức năng kẹt.

## Mẫu theo loại giao thức

**Yield như Ern/Yearn/Beefy:**

```bash
grep -rn "cumulativeReward\|rewardPerShare\|accRewardPerShare" src/ --include="*.sol"
grep -rn "harvestCooldown\|canHarvest\|performHarvest\|_harvest" src/ --include="*.sol"
grep -rn "totalDeposited\|totalPrincipal" src/ --include="*.sol"
# Kiểm tra cumulativeReward luôn cập nhật trước mốc ghi nhận của người dùng không
```

**Lending như Aave/Compound:**

```bash
grep -rn "collateral\|borrow\|liquidat" src/ --include="*.sol"
grep -rn "healthFactor\|isSolvent\|isLiquidatable" src/ --include="*.sol"
grep -rn "interest.*accrual\|accrueInterest\|indexIncrease" src/ --include="*.sol"
grep -rn "amplification\|A_PARAMETER\|getA()" src/ --include="*.sol"
# Có thể thao túng oracle giá không? Thứ tự cộng dồn lãi có đúng không?
```

**AMM/DEX:**

```bash
grep -rn "getReserves\|reserve0\|reserve1" src/ --include="*.sol"
grep -rn "slot0\|sqrtPriceX96\|tick\b" src/ --include="*.sol"
grep -rn "K\s*=\|invariant\|_invariant" src/ --include="*.sol"
grep -rn "amountOutMin\|minAmountOut\|deadline" src/ --include="*.sol"
# Có dùng giá tức thời cho quyết định bảo mật không? Có thiếu giới hạn trượt giá không?
```

**Staking/restaking:**

```bash
grep -rn "epoch\|currentEpoch\|lastEpoch\|epochId" src/ --include="*.sol"
grep -rn "unstake\|migrate\|slash\|jailValidator" src/ --include="*.sol"
grep -rn "validatorIds\|stakeIds\|delegateIds" src/ --include="*.sol"
# Có thể truyền cùng ID hai lần không? Mảng rỗng có bỏ qua bước đặt lại trạng thái không?
```

**ZK/proof:**

```bash
grep -rn "verifyProof\|IVerifier\|publicInputs\b" src/ --include="*.sol"
grep -rn "return true" src/ --include="*.sol" | grep -i "verify\|proof"
grep -rn "require.*inputs\[0\]\|rangeCheck\|MAX_BALANCE" src/ --include="*.sol"
# Sau khi xác minh bằng chứng, các đầu vào công khai có được kiểm tra phạm vi giá trị không?
```

## Các mẫu được nguồn bổ sung năm 2025

```bash
# Vault ERC4626 gần rỗng: biến thể tấn công làm tăng tỷ lệ tài sản/cổ phần
grep -rn "totalAssets\b" src/ --include="*.sol" -A10 | grep "balanceOf\|balance()"
# Nếu totalAssets() dùng balanceOf thô → có rủi ro bị thao túng bằng chuyển thêm tài sản trực tiếp

# DoS bằng cách gửi permit EIP-2612 trước giao dịch của nạn nhân
grep -rn "permitAndDeposit\|permitAndStake\|permitAndBorrow" src/ --include="*.sol"
grep -rn "try.*permit\|catch.*permit" src/ --include="*.sol"
# Thiếu try/catch quanh permit có thể tạo khả năng gây DoS

# Sai khác độ chính xác thập phân, ví dụ 6 so với 18 chữ số
grep -rn "/ 1e18\|/ WAD" src/ --include="*.sol"
grep -rn "decimals()\|IERC20Metadata" src/ --include="*.sol"
# Chia cho 1e18 nhưng hàm không xét decimals() là manh mối cần kiểm tra sai đơn vị

# Bộ nhớ đệm chưa được khởi tạo
grep -rn "uint256.*cached\|uint128.*cached\|int256.*cached" src/ --include="*.sol"
# Bộ nhớ đệm bằng 0 và không đồng bộ lần đầu có thể tạo lỗi dữ liệu chưa khởi tạo

# Vượt kiểm tra bằng mảng rỗng
grep -rn "= true;" src/ --include="*.sol" -B15 | grep -B15 "for.*calldata"
# Đặt flag = true SAU vòng lặp có thể không chạy lần nào → xem khả năng vượt bước kiểm tra quan trọng

# Độ chính xác khi tích lũy liên tục, ví dụ thưởng theo giây
grep -rn "rewardPerSecond\|ratePerSecond\|flowRate\|perSecond" src/ --include="*.sol"
grep -rn "uint128.*reward\|uint96.*rate" src/ --include="*.sol"
# uint128 accumulator × per-second rate = overflow risk on long time periods

# Bất biến giữa nhiều trường trong hàng đợi rút tiền
grep -rn "\.queued\b\|\.claimable\b\|\.claimed\b" src/ --include="*.sol"
# Phải giữ claimed <= claimable <= queued; kiểm tra mọi đường cập nhật

# Dùng lại chữ ký giữa các chain
grep -rn "keccak256.*abi\.encodePacked\|ECDSA\.recover" src/ --include="*.sol"
grep -rn "chainId\|block\.chainid" src/ --include="*.sol"
# ecrecover không ràng buộc chainId → cùng chữ ký có thể hợp lệ trên nhiều chain

# Kiểm tra khả năng hệ thống tiếp tục hoạt động khi try/catch gặp lỗi hoặc DoS
grep -rn "} catch" src/ --include="*.sol" -A5 | grep -B1 "revert\|IncompatibleAdapter"

# Thời điểm đánh dấu nullifier đã dùng, theo kiểu Worldcoin
grep -rn "nullifiers\[.*\] = true\|nullifierUsed\[" src/ --include="*.sol" -B5
# Đánh dấu trước khi hoàn tất hành động có thể khiến giao dịch đi trước vô hiệu hóa danh tính vĩnh viễn
```

## Tìm nguyên nhân cụ thể

**Modifier im lặng:**

```bash
# Tìm modifier dùng if() nhưng không revert; xem chính xác đường chạy của _ và người không được cấp quyền
grep -rn "modifier only" src/ --include="*.sol" -A10 | grep -A10 "if ("
# Mẫu đúng: require(condition, "msg"); _;
# Mẫu cần rà: if (condition) { _; } — kiểm tra hành vi khi điều kiện sai và tác động của việc không revert
```

**Điều kiện tự so biến với chính nó, luôn đúng:**

```bash
grep -rn "require(" src/ --include="*.sol" | grep "\b\(\w\+\) == \1\b"
# Ví dụ require(a == a, ...) luôn đúng → luôn vượt kiểm tra
```

**So số nơi dùng role và nơi cấp role:**

```bash
grep -rn "onlyRole\b" src/ --include="*.sol" | wc -l
grep -rn "grantRole(" src/ --include="*.sol" | wc -l
# Có nhiều chỗ dùng onlyRole nhưng ít lệnh grantRole → có thể một số vai trò chưa bao giờ được cấp
```

**So số dư thật với biến kế toán:**

```bash
grep -rn "balanceOf(address(this))" src/ --include="*.sol"
grep -rn "totalDeposited\|totalPrincipal\|_balance\b" src/ --include="*.sol"
# Nếu giao thức định giá bằng balanceOf thô nhưng lại có totalDeposited riêng
# → Chuyển token trực tiếp vào hợp đồng có thể làm tăng giả tạo số dư dùng để định giá
```

## 11. Rủi ro rút tài sản bỏ mặc người nắm giữ token EVM (rug pull)

```bash
echo "=== TOKEN RUG PULL — EVM ===" && \
grep -rn "function mint\|_mint(" src/ --include="*.sol" | grep -v "test\|lib\|node_modules\|ERC20\|openzeppelin" && \
grep -rn "_balances\[.*\] +=\|_totalSupply +=" src/ --include="*.sol" | grep -v "test\|_mint" && \
grep -rn "blacklist\|isBlacklisted\|_bots\|isBot\|_blocked" src/ --include="*.sol" && \
grep -rn "maxTxAmount\|_maxWalletSize\|maxTransactionAmount" src/ --include="*.sol" && \
grep -rn "_taxFee\|_sellFee\|_buyFee\|_liquidityFee" src/ --include="*.sol" && \
grep -rn "function set.*Fee\|function set.*Tax" src/ --include="*.sol" && \
grep -rn "renounceOwnership.*override\|_shadowAdmin\|_backupOwner" src/ --include="*.sol" && \
grep -rn "migrateLP\|emergencyWithdraw\|\.sync()\|setPair\|setRouter" src/ --include="*.sol" && \
grep -rn "function approve.*override" src/ --include="*.sol" && \
grep -rn "tradingEnabled\|tradingActive\|enableTrading\|openTrading" src/ --include="*.sol"
```

Ưu tiên đọc mint owner không cap; sửa _balances ngoài mint; blacklist có setter; sellFee không trần; maxTx đặt zero; renounce override không chuyển owner; migrateLP/setPair; approve override không thực hiện _approve. Đây là quyền/cơ chế cần xác minh theo thiết kế và trạng thái thật, không chỉ tên hàm.

## 12. Các quyền quản lý token Solana

```bash
echo "=== SOLANA TOKEN AUTHORITIES ===" && \
grep -rn "mint_authority\|MintAuthority" src/ --include="*.rs" && \
grep -rn "freeze_authority\|FreezeAuthority\|FreezeAccount" src/ --include="*.rs" && \
grep -rn "update_authority\|UpdateAuthority\|is_mutable" src/ --include="*.rs" && \
grep -rn "close_authority\|CloseAuthority" src/ --include="*.rs" && \
grep -rn "set_authority.*None\|AuthorityType::MintTokens" src/ --include="*.rs" && \
grep -rn "transfer_hook\|TransferHook\|spl_transfer_hook" src/ --include="*.rs" && \
grep -rn "permanent_delegate\|PermanentDelegate" src/ --include="*.rs" && \
grep -rn "TransferFee\|transfer_fee\|TransferFeeConfig" src/ --include="*.rs" && \
grep -rn "DefaultAccountState\|AccountState::Frozen" src/ --include="*.rs" && \
grep -rn "upgrade_authority\|UpgradeAuthority" src/ --include="*.rs"
```

Mint/freeze còn Some(pubkey), hook program đổi được, permanent_delegate hoặc DefaultAccountState::Frozen là quyền đáng chú ý. Không thấy set_authority(None) và upgrade_authority còn giữ là lý do đọc triển khai. Kiểm tra đúng mint/account/extension; một quyền tồn tại không tự là lỗ hổng trái thiết kế.

## 13. DEX/LP

```bash
echo "=== DEX / LP MANIPULATION ===" && \
grep -rn "addLiquidityETH\|addLiquidity" -A5 src/ --include="*.sol" | grep "owner\|msg.sender" && \
grep -rn "removeLiquidity\|removeLiquidityETH" src/ --include="*.sol" && \
grep -rn "swapExactTokensForETH" -A5 src/ --include="*.sol" | grep "0," && \
grep -rn "swapThreshold\|numTokensSellToAddToLiquidity\|swapTokensAtAmount" src/ --include="*.sol" && \
grep -rn "\.sync()" src/ --include="*.sol" && \
grep -rn "_rebase\|rebase()\|_reflect\|reflect()" src/ --include="*.sol" && \
grep -rn "automatedMarketMakerPairs\|setAutomatedMarketMakerPair" src/ --include="*.sol" && \
grep -rn "virtualReserve\|bonding_curve\|graduate" src/ --include="*.sol" --include="*.rs"
```

LP tự gửi owner thay vì địa chỉ burn; amountOutMin=0; sync sau chuyển trực tiếp vào pair; rebase trong transfer; setter virtualReserve đều đáng xem. minOut=0 làm thiếu giới hạn trượt giá nhưng không bảo đảm mọi giao dịch đều bị sandwich; phải tính điều kiện thanh khoản, ordering và lợi ích ròng.

→ ĐỌC TIẾP: [04-poc-and-foundry.md](04-poc-and-foundry.md)
