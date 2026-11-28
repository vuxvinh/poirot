---
description: "Rà token/meme coin EVM và Solana: hidden mint, honeypot, phí, LP, quyền còn giữ, bonding curve, renounce giả và cơ chế khuếch đại sandwich. Chạy regex scanner rồi đọc tám nhóm thủ công. Cú pháp: /token-scan <contract_path_or_dir> [--chain solana]."
---

# /token-scan

Rà nhanh quyền và cơ chế có thể dẫn tới rug pull trong token EVM/Solidity hoặc Solana/Rust/Anchor. **Rug pull** là chủ thể có quyền dùng cơ chế của token/LP để làm hại người giữ; cần phân biệt quyền thiết kế đã công bố với lỗ hổng ngoài ý định.

## Cách dùng

```
/token-scan contracts/Token.sol                          # Một hợp đồng EVM.
/token-scan src/ --recursive                             # Quét cả thư mục.
/token-scan programs/token/ --chain solana --recursive   # Program Solana.
/token-scan contracts/Token.sol --output findings/report.md  # Lưu báo cáo.
```

## Bước 0: Tìm điều kiện rủi ro ban đầu

Source đã được xác minh/công khai chưa? Deployer có lịch sử rug không? Token giao dịch hơn một giờ chưa? Thanh khoản có trên $5K theo tiêu chí nguồn không? Có proxy còn admin nâng cấp không? Câu trả lời bất lợi là lý do đánh dấu để đọc kỹ, không phải bằng chứng chắc chắn token gian lận.

## Bước 1: Scanner tự động

```bash
# Ví dụ cho EVM.
python3 poirot/tools/token_scanner.py <contract_path>

# Ví dụ cho Solana.
python3 poirot/tools/token_scanner.py <program_dir> --chain solana --recursive

# Xuất JSON cho pipeline đọc.
python3 poirot/tools/token_scanner.py <path> --json
```

Scanner dùng regex cho tám nhóm, trả điểm và nhãn. Regex cần ngữ cảnh mã/trạng thái on-chain để xác minh.

## Bước 2: Hidden mint

```bash
grep -rn "function mint\|_mint(\|_balances\[.*\] +=" src/ --include="*.sol" | grep -v "test\|lib"
grep -rn "delegatecall" src/ --include="*.sol"
# Ví dụ phía Solana:
grep -rn "MintTo\|mint_to\|mint_authority" src/ --include="*.rs"
```

Xem mint không có MAX_SUPPLY hợp lý, sửa số dư trực tiếp hoặc delegatecall tới target chưa kiểm soát. Hỏi ai được gọi và có đường vòng nào tạo token ngoài giới hạn không.

## Bước 3: Honeypot

```bash
grep -rn "blacklist\|isBlacklisted\|_bots\|maxTxAmount\|approve.*override" src/ --include="*.sol"
# Ví dụ phía Solana:
grep -rn "freeze_authority\|transfer_hook\|permanent_delegate" src/ --include="*.rs"
```

Tìm blacklist, setter max transaction có thể đặt quá thấp, approve override bỏ logic chuẩn. Xác nhận người mua có thể bán/chuyển trong điều kiện bình thường không.

## Bước 4: Sửa phí

```bash
grep -rn "setFee\|setSellFee\|_taxFee\|_sellFee" src/ --include="*.sol"
grep -rn "function set.*Fee" -A5 src/ --include="*.sol" | grep -v "require\|MAX"
```

Setter thiếu trần, phí bán có thể tăng cực lớn, owner được miễn phí là dấu hiệu cần đọc cùng quyền/thiết kế.

## Bước 5: Rút LP

```bash
grep -rn "migrateLP\|emergencyWithdraw\|\.sync()\|setPair\|setRouter" src/ --include="*.sol"
grep -rn "addLiquidityETH" -A5 src/ --include="*.sol" | grep "owner\|msg.sender"
```

Đối chiếu migrateLP, emergencyWithdraw, thay pair/router, LP tự động gửi ví owner và điều kiện khóa thực tế.

## Bước 6: Bonding curve

```bash
grep -rn "virtualReserve\|setCurve\|graduate\|bonding_curve" src/ --include="*.sol" --include="*.rs"
```

Curve là công thức giá theo lượng mua/bán. Tham số hoặc ngưỡng graduation chuyển sang sàn có sửa được để thay giá/rút dự trữ không?

## Bước 7: Authority Solana

```bash
grep -rn "mint_authority\|freeze_authority\|update_authority\|close_authority" src/ --include="*.rs"
grep -rn "set_authority.*None" src/ --include="*.rs"
grep -rn "upgrade_authority" src/ --include="*.rs"
```

Mint/freeze/update/close authority còn giữ có phù hợp lời hứa token không; program còn nâng cấp được bởi ai? None ở một quyền không tự chứng minh mọi quyền đã bị bỏ.

## Bước 8: Renounce giả

```bash
grep -rn "renounceOwnership.*override" src/ --include="*.sol"
grep -rn "_shadowAdmin\|_backupOwner" src/ --include="*.sol"
```

Hàm renounce override có thật chuyển quyền về trạng thái mong muốn không; còn role quản trị khác/cơ chế nâng cấp không?

## Bước 9: Khuếch đại sandwich

```bash
grep -rn "swapExactTokensForETH" -A5 src/ --include="*.sol" | grep "0,"
grep -rn "swapThreshold\|_rebase\|reflect()" src/ --include="*.sol"
```

Xem swap tự động có amountOutMin=0 hoặc rebase mỗi lần transfer; chúng có tạo đường dịch chuyển giá/trích giá trị theo thiết kế thực tế không?

## Đọc đầu ra và chọn bước tiếp

Điểm 0–100 được tính theo mức finding regex; nhãn CLEAN/LOW RISK/MEDIUM RISK/HIGH RISK/CRITICAL RISK; mỗi mục có file:dòng, snippet, đề xuất. Exit code 1 khi có HIGH/CRITICAL để nối CI.

CRITICAL/HIGH cần dừng tương tác có giá trị và đọc thủ công; có thể là quyền thiết kế nên xem lịch sử deployer/cấu hình. MEDIUM là dấu hiệu cần theo dõi. CLEAN chỉ nghĩa chưa khớp quy tắc tự động: vẫn đối chiếu source, proxy và trạng thái on-chain. Quy tắc 5 phút nguồn khuyên chuyển hướng khi không có manh mối, không phải chứng nhận token an toàn để đầu tư.
