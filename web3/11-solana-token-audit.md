---
name: solana-token-audit
description: "Hướng dẫn đọc bảo mật token/program Solana: mint và các authority, extension Token-2022, bonding curve, LP Raydium/Orca, route Jupiter, PDA và các kiểm tra account trong Anchor. Giải thích ý nghĩa và giới hạn của từng dấu hiệu rủi ro."
---

# Bảo mật token Solana: phải kiểm tra nhiều lớp

Trên Solana, token thường không phải một hợp đồng chứa toàn bộ logic như nhiều token EVM. Bạn cần ghép ít nhất năm phần: **mint account**, token program và các extension, program ứng dụng tương tác với token, metadata, và đường tích hợp DEX/aggregator. Quyền có thể nằm ở nhiều account/program khác nhau.

Chương này giải thích những đặc điểm riêng của SPL Token, Token-2022 và program Solana. Các con số về pump.fun, ngưỡng thanh khoản và tỷ lệ nắm giữ là bối cảnh/tiêu chí của bản gốc, chưa được đối chiếu hiện hành. Dấu hiệu rủi ro không đồng nghĩa đã chứng minh gian lận hoặc lỗi được trả thưởng.

## 1. Phân biệt các loại authority

Không nên hiểu tất cả quyền sau đều là bốn trường nằm sẵn trong mọi mint. Mint/freeze thuộc mint; metadata update thuộc cấu trúc quản lý metadata tương ứng; close authority phụ thuộc loại account hoặc extension.

| Quyền | Ý nghĩa | Rủi ro cần xem | Nơi kiểm tra |
|---|---|---|---|
| Mint authority | Cho phép tạo thêm cung | Bên giữ quyền có thể phát hành rồi bán | `spl-token display <mint>`, dữ liệu mint |
| Freeze authority | Cho phép freeze/thaw token account theo token program | Người dùng có thể bị chặn chuyển | Dữ liệu mint và trạng thái token account |
| Metadata update authority | Sửa tên, symbol, URI hoặc metadata theo cơ chế đang dùng | Nội dung hiển thị có thể đổi | Account metadata/extension và cờ mutability |
| Close authority | Đóng account khi thỏa điều kiện | Cần xác định loại account và tài sản/rent bị ảnh hưởng | Token account hoặc Token-2022 extension liên quan |

Đóng account không mặc nhiên cho phép xóa tùy ý token của mọi người. Ví dụ đóng token account thông thường có điều kiện số dư/quyền, còn mint-close là cơ chế khác. Đọc instruction của đúng token program.

### Đọc dữ liệu trên chain và trong mã

Khối gốc dưới ghép lệnh shell với vài dòng Rust minh họa. Dòng `let mint_info...` và `assert!` là Rust để đặt trong chương trình phù hợp, **không phải lệnh chạy trực tiếp trong shell**. `solana account ... --output json` có thể trả dữ liệu mã hóa, cần decode đúng layout; không phải lúc nào cũng có trường authority đã giải sẵn.

```bash
# Kiểm tra quyền phát hành và quyền đóng băng
solana account <MINT_ADDRESS> --output json | jq '.data'
# Hoặc dùng CLI spl-token:
spl-token display <MINT_ADDRESS>

# Kiểm tra metadata Metaplex
# Tìm các trường update_authority và is_mutable
# Mở Solscan → Token → thẻ Metadata

# Kiểm tra bằng mã Anchor/Rust
let mint_info = Mint::unpack(&mint_account.data.borrow())?;
assert!(mint_info.mint_authority.is_none(), "Mint authority not revoked!");
assert!(mint_info.freeze_authority.is_none(), "Freeze authority not revoked!");
```

```bash
# Quyền phát hành còn được giữ lại
grep -rn "mint_authority" src/ --include="*.rs"
grep -rn "MintTo\|mint_to\|token::mint_to" src/ --include="*.rs"

# Quyền đóng băng
grep -rn "freeze_authority\|FreezeAccount\|freeze_account" src/ --include="*.rs"
grep -rn "ThawAccount\|thaw_account" src/ --include="*.rs"

# Thay đổi quyền: đặt None nếu muốn thu hồi quyền tương ứng
grep -rn "set_authority\|SetAuthority\|AuthorityType" src/ --include="*.rs"
grep -rn "set_authority" -A5 src/ --include="*.rs" | grep "None"

# Kiểm tra các quyền có từng được thu hồi hay chưa
grep -rn "AuthorityType::MintTokens" src/ --include="*.rs"
grep -rn "AuthorityType::FreezeAccount" src/ --include="*.rs"
```

Cần đọc tiếp khi mint authority còn là deployer, freeze authority còn có hiệu lực, không thấy thu hồi quyền hoặc authority đã chuyển sang PDA của program có thể nâng cấp. Nhưng nhiều ứng dụng hợp lệ cần mint/freeze theo thiết kế; hãy đối chiếu cam kết cung cố định, quyền công khai và tác động thực tế.

## 2. Extension Token-2022

Extension bổ sung khả năng so với SPL Token đời cũ. Kiểm tra cả **trạng thái hiện tại**, **ai được sửa cấu hình** và **program phụ thuộc có thể thay mã không**.

| Extension | Điều cần kiểm tra | Mức nguồn gợi ý khi gây hại |
|---|---|---|
| Transfer Hook | Program hook có chặn chuyển tới pool hoặc theo danh sách không? Ai cập nhật hook/danh sách/nâng cấp program? | Critical |
| Permanent Delegate | Ai có quyền transfer/burn token trong các account của mint? | Critical |
| Transfer Fee | Basis point, mức phí tối đa, thời điểm áp dụng, quyền đổi và quyền nhận phí | High |
| Non-Transferable | Token được thiết kế không chuyển được; đối chiếu với cách nó được quảng bá | High theo nguồn |
| Confidential Transfer | Khả năng quan sát số lượng và tính đúng đắn của luồng tích hợp | Medium theo nguồn |
| Default Account State | Account mới mặc định Initialized hay Frozen, ai có thể thaw? | Medium |
| Interest-Bearing | Cách đổi lãi suất ảnh hưởng cách hiển thị/quy đổi | Low theo nguồn |
| Metadata | Ai có quyền sửa nội dung, có khóa mutability không? | Low theo nguồn |

Một vài khẳng định trong bảng gốc cần hiểu đúng: transfer fee không tự phân biệt “bán” nếu chỉ nhìn cấu hình phí ở mint; phải theo toàn bộ đường giao dịch. Non-Transferable không mặc định là công tắc có thể bật tùy lúc sau launch. Confidential Transfer không tự là lỗ hổng chỉ vì khó quan sát. Mức cuối cùng phụ thuộc chức năng và tác động đã chứng minh.

### Transfer hook chặn bán

Mẫu chặn destination thuộc danh sách do authority sửa được. Cần xác nhận destination token account nào thật sự là bên nhận ở luồng DEX, thay vì chỉ so tên pool.

```rust
// RỦI RO: hook chuyển token chặn bán vào pool DEX
use spl_transfer_hook_interface::instruction::ExecuteInstruction;

pub fn transfer_hook(ctx: Context<TransferHook>) -> Result<()> {
    let destination = ctx.accounts.destination_account.key();

    // Kiểm tra địa chỉ đích có phải pool DEX không
    // Nếu owner đã đưa pool vào danh sách chặn → có thể tạo bẫy không bán được
    let blocked = &ctx.accounts.blocked_list;
    if blocked.addresses.contains(&destination) {
        return Err(ErrorCode::TransferBlocked.into());
    }

    Ok(())
}

// Tài khoản blocked_list có thể được bên có quyền của chương trình cập nhật
// Sau khi người dùng mua, thêm pool Raydium vào danh sách chặn → chặn bán
```

### Permanent delegate

Đây là đặc quyền theo thiết kế của extension, không cần holder cấp approve riêng cho từng thao tác. Với token cam kết người dùng độc quyền kiểm soát tài sản, việc còn delegate có thể trái kỳ vọng; với hệ thống có chính sách quản lý được công bố, cần đánh giá theo mô hình đó.

```rust
// RỦI RO NGHIÊM TRỌNG: permanent delegate có thể chuyển token từ mọi người nắm giữ
// Extension PermanentDelegate của Token-2022
// Bên được ủy quyền có thể chuyển token TỪ tài khoản bất kỳ mà KHÔNG cần approve của chủ tài khoản

// Nếu mint có cấu hình permanent_delegate:
// - Bên được ủy quyền gọi transfer_checked() từ tài khoản người nắm giữ bất kỳ
// - Không cần approve()
// - Người nắm giữ không thể ngăn bằng cách thu hồi allowance thông thường
// Đây là tính năng có chủ đích của extension; cần xem ai giữ quyền và mục đích sử dụng

// Kiểm tra mint có extension PermanentDelegate không
let mint_data = ctx.accounts.mint.to_account_info();
let extension = get_extension::<PermanentDelegate>(&mint_data)?;
// extension.delegate != Pubkey::default() là dấu hiệu đặc quyền cần xem xét kỹ
```

```bash
# Hook chuyển token, một extension cần kiểm tra kỹ
grep -rn "transfer_hook\|TransferHook\|spl_transfer_hook" src/ --include="*.rs"
grep -rn "execute_transfer_hook\|ExecuteInstruction" src/ --include="*.rs"

# Ủy quyền thường trực PermanentDelegate
grep -rn "permanent_delegate\|PermanentDelegate" src/ --include="*.rs"
grep -rn "get_extension.*PermanentDelegate" src/ --include="*.rs"

# Phí chuyển token
grep -rn "transfer_fee\|TransferFee\|TransferFeeConfig" src/ --include="*.rs"
grep -rn "set_transfer_fee\|SetTransferFee" src/ --include="*.rs"

# Token không thể chuyển nhượng
grep -rn "non_transferable\|NonTransferable\|NonTransferableExtension" src/ --include="*.rs"

# Trạng thái tài khoản mặc định: đóng băng sẵn có thể tạo bẫy không chuyển được
grep -rn "default_account_state\|DefaultAccountState\|AccountState::Frozen" src/ --include="*.rs"

# Tất cả extension Token-2022
grep -rn "spl_token_2022\|token_2022\|Token2022" src/ --include="*.rs"
```

Không có hook/delegate loại được các biến thể riêng của chúng. Phí 0 hoặc dưới 5% bất biến, account mặc định Initialized là tiêu chí nguồn gợi ý để giảm rủi ro, không chứng nhận token an toàn. Kiểm tra ai vẫn có thể đổi các thuộc tính khác.

## 3. Đọc bonding curve kiểu pump.fun

Nguồn gọi pump.fun là nền tảng lớn và ước lượng mô hình này đại diện 90% launch Solana. Đây là nhận xét của nguồn, không phải thị phần đã xác minh. Không dùng một mô tả lịch sử để giả định mọi token hiện chuyển tới cùng một DEX.

### Mô hình nguồn mô tả

Creator tạo token; mua/bán theo curve kiểu tích không đổi; reserve ảo ban đầu được nguồn ghi khoảng 1,073 tỷ token và 30 SOL; khi đạt khoảng 69.000 USD vốn hóa thì “graduation”, chuyển phần SOL đã gom và token còn lại sang pool Raydium. Các giá trị, phí và nơi migration có thể khác theo phiên bản/nền tảng; khi nghiên cứu phải lấy từ program và trạng thái đúng thời điểm.

### Ba hướng phân tích

**Mua ngay trước graduation.** Theo dõi mức hoàn thành curve, giá trước/sau migration và quyền kích hoạt. Nguồn gợi ý để ý từ 80% ngưỡng. Chênh lệch giá có thể là arbitrage bình thường; phải chỉ ra điều khoản/logic sai và tính lợi nhuận sau phí để gọi là lỗi. Solana không có mempool công khai giống hệt Ethereum; khả năng thấy/sắp thứ tự giao dịch phụ thuộc đường gửi, validator và dịch vụ bundle, không nên suy từ mô tả mempool trong nguồn.

**Nhiều ví mua cùng lúc launch.** Nguồn nêu creator có thể gom 20–50% cung từ các ví liên quan rồi bán khi có nhu cầu. Kiểm tra những giao dịch sớm nhất và nguồn cấp vốn của ví; cùng slot chưa đủ chứng minh cùng người kiểm soát. Mốc creator trên 10% là tiêu chí sàng lọc của nguồn.

**Phí creator và khối lượng tự tạo.** Nguồn nhắc mức phí 1% trong mô hình được mô tả và các clone chia phần phí cho creator. Kiểm tra phí thật, địa chỉ nhận và wash trading; chỉ có phần chia phí creator chưa tự là lỗi.

```bash
# Mã triển khai đường cong định giá
grep -rn "bonding_curve\|BondingCurve\|curve_amount" src/ --include="*.rs"
grep -rn "virtual_token_reserves\|virtual_sol_reserves" src/ --include="*.rs"

# Hoàn tất đường cong và chuyển thanh khoản
grep -rn "graduate\|graduation\|migrate_to_raydium\|create_raydium_pool" src/ --include="*.rs"
grep -rn "migration_threshold\|graduation_threshold\|GRADUATION" src/ --include="*.rs"

# Cơ chế thu phí
grep -rn "creator_fee\|platform_fee\|trade_fee\|fee_basis_points" src/ --include="*.rs"
grep -rn "fee_recipient\|fee_destination\|collect_fee" src/ --include="*.rs"

# Các lệnh mua được gộp lúc khởi tạo; tìm trường hợp mua nhiều lần trong bước thiết lập
grep -rn "initialize.*buy\|create.*swap\|launch.*purchase" src/ --include="*.rs"
```

### Khi không có source program ứng dụng

Xem giao dịch tạo mint và các lần mua sớm nhất trên explorer, holdings của creator/ví có liên hệ, trạng thái curve/migration, địa chỉ pool và mint authority. Không coi “có pool Raydium” là bằng chứng duy nhất đã graduation đúng; bất kỳ bên nào cũng có thể tạo pool trong những điều kiện phù hợp. Đọc trạng thái và instruction migration thực tế.

Khối lệnh/checklist nguồn để tra cứu:

```bash
# 1. Kiểm tra những giao dịch đầu tiên có gộp nhiều lệnh mua không
# Mở Solscan → Token → Transactions → sắp xếp cũ nhất trước
# Tìm nhiều ví khác nhau mua trong cùng slot

# 2. Kiểm tra lượng token người tạo đang giữ
# Mở Birdeye/Solscan → Token → thẻ Holders
# Dấu hiệu cần xem xét: người tạo và ví liên quan giữ trên 10% nguồn cung

# 3. Kiểm tra token đã hoàn tất đường cong chưa
# Trong mô hình này, hoàn tất đường cong nghĩa là đã có pool Raydium
# Chưa hoàn tất nghĩa là vẫn giao dịch trên bonding curve; cần xét thanh khoản và rủi ro tương ứng

# 4. Kiểm tra quyền phát hành
solana account <MINT_ADDRESS> --output json
# Nếu thiết kế yêu cầu bỏ quyền sau khi hoàn tất đường cong, mint_authority phải là null
```

Chú thích “mint authority phải null sau graduation” là kỳ vọng của mô hình nguồn nêu; hãy xác minh chương trình/loại token đang xét có cam kết như vậy không.

## 4. Thanh khoản Raydium, Orca và Meteora

### LP đang nằm ở đâu?

Với pool có LP token, xác định ai giữ, bao nhiêu phần trăm tổng cung, có lock đúng không và ai rút được. Với CLMM, quyền thường theo position/NFT/account nên không áp nguyên checklist LP token.

Nguồn gọi “gửi LP tới `1111...1111` là burn”. Cần phân biệt **burn instruction thật làm giảm supply** với chuyển tới một địa chỉ được cho là không thể chi tiêu. Địa chỉ System Program Solana không phải quy tắc burn chung. Kiểm tra instruction và supply, không kết luận từ một chuỗi địa chỉ.

Burn/khóa LP cũng chỉ giới hạn quyền rút qua phần LP đó. Mint thêm, hook, fee hoặc quyền thay program vẫn có thể gây hại; không gọi token “an toàn” chỉ vì LP đã burn.

### Tỷ lệ khởi tạo pool

Nguồn lấy ví dụ 1 tỷ token đối ứng 0,1 SOL: giá khởi tạo rất thấp, các lần mua sau đẩy giá lên. Tỷ lệ này không tự là lỗi; cần so với cam kết phân phối, tỷ lệ migration, lượng creator giữ và quyền rút LP. Theo dòng tài sản thực, không chỉ vốn hóa suy ra từ giá một giao dịch.

### Thanh khoản tập trung

Vị thế trong khoảng giá hẹp có thể đổi thành một phía tài sản khi giá đi ra khỏi khoảng. Người nắm position có thể rút tài sản đó theo thiết kế. Vấn đề cần chứng minh là quyền rút/cam kết thanh khoản bị vi phạm hay tích hợp xử lý sai, không phải bản thân Orca/Uniswap V3 có cơ chế khoảng giá.

```bash
# Các tương tác với pool Raydium
grep -rn "raydium\|RaydiumSwap\|raydium_amm\|raydium_cp" src/ --include="*.rs"
grep -rn "create_pool\|initialize_pool\|add_liquidity\|remove_liquidity" src/ --include="*.rs"

# Cách xử lý token LP, tức token đại diện phần thanh khoản
grep -rn "lp_mint\|lp_token\|pool_lp\|burn_lp\|LP_BURN" src/ --include="*.rs"

# Pool Orca Whirlpool
grep -rn "whirlpool\|Whirlpool\|open_position\|close_position\|tick_range" src/ --include="*.rs"

# Pool Meteora DLMM
grep -rn "meteora\|dlmm\|DLMM\|dynamic_amm" src/ --include="*.rs"
```

## 5. Route qua Jupiter và giá báo từ aggregator

Aggregator chọn đường đổi token qua những pool/program được hỗ trợ. Nguồn đề xuất hai giả thuyết:

**Pool không đáng tin có giá hấp dẫn.** Theo nguồn, pool thanh khoản thấp hoặc DEX lạ có thể tạo route bất lợi. Cần xác định route đó có thật sự được aggregator đưa vào không, nguồn pool có được hỗ trợ không, và slippage/validation có ngăn thiệt hại không. Không phải tạo một pool tùy ý là Jupiter tự động dùng nó. Mốc thanh khoản dưới 1.000 USD là đầu mối kiểm tra của nguồn, không là bằng chứng tấn công.

**Lấy quote làm oracle.** Báo giá swap phụ thuộc kích thước lệnh, thời điểm, đường đi và thanh khoản; nó không tự là giá oracle đủ chống thao túng. Nếu giao thức tích hợp tin quote để định giá quyền nhận tài sản, theo đường quote đi vào tính toán và chứng minh việc thao túng làm thay đổi quyền đó. Quote thường có phần xử lý ngoài chuỗi, vì vậy cần đọc cả dịch vụ tích hợp, không chỉ grep Rust.

Lệnh gốc tìm điểm tích hợp:

```
// Một số giao thức dùng báo giá Jupiter làm oracle giá
// Kẻ tấn công thao túng pool nhỏ → làm lệch báo giá Jupiter
// Giao thức đọc giá cũ/bị thao túng → có thể bị khai thác

// Tìm trong mã các chỗ dùng báo giá Jupiter trên chuỗi
grep -rn "jupiter\|Jupiter\|jup_ag\|quote_response" src/ --include="*.rs"
grep -rn "get_quote\|swap_exact\|route_plan" src/ --include="*.rs"
```

## 6. PDA: địa chỉ suy ra từ program không có nghĩa đã bỏ quyền

PDA không có private key theo kiểu ví thông thường; program được phép có thể ký thay PDA qua cơ chế runtime và seed đúng. **Seed có thể đoán được là bình thường**, không phải lỗ hổng riêng. Quyền thực nằm ở program nào điều khiển PDA, instruction nào cho nó ký và ai thay được mã program.

Kịch bản nguồn mô tả: mint authority chuyển sang PDA; program ban đầu không có đường mint tùy ý; người có upgrade authority thêm đường mới rồi dùng PDA mint. Vì vậy cần truy tiếp quyền nâng cấp thay vì dừng ở “authority không còn là ví deployer”.

```rust
// RỦI RO: quyền phát hành được chuyển cho PDA nhưng chương trình điều khiển vẫn có thể nâng cấp
// PDA được suy ra từ chương trình CÓ THỂ NÂNG CẤP
// Bước 1: Chuyển quyền phát hành cho PDA
// Bước 2: Chương trình hiện chưa có instruction phát hành
// Bước 3: Nâng cấp chương trình để thêm instruction phát hành
// Bước 4: Phát hành qua PDA → có thể dùng để rút tài sản người mua

pub fn transfer_authority_to_pda(ctx: Context<TransferAuth>) -> Result<()> {
    let (pda, _bump) = Pubkey::find_program_address(
        &[b"mint_auth", ctx.accounts.mint.key().as_ref()],
        ctx.program_id,
    );

    token::set_authority(
        CpiContext::new(ctx.accounts.token_program.to_account_info(), ...),
        AuthorityType::MintTokens,
        Some(pda), // Chuyển quyền cho PDA trông có vẻ đã an toàn
    )?;
    // Nhưng nếu chương trình nâng cấp được, bên giữ quyền nâng cấp vẫn có thể gián tiếp điều khiển PDA
    Ok(())
}
```

```bash
# Cách suy ra PDA: kiểm tra mỗi PDA kiểm soát những gì
grep -rn "find_program_address\|Pubkey::find_program_address" src/ --include="*.rs"
grep -rn "seeds.*=\|bump.*=\|#\[account.*seeds" src/ --include="*.rs"

# Quyền nâng cấp chương trình
grep -rn "upgrade_authority\|UpgradeAuthority\|programdata_address" src/ --include="*.rs"

# CPI: chương trình gọi sang chương trình khác
grep -rn "invoke_signed\|CpiContext::new_with_signer" src/ --include="*.rs"
```

Đối chiếu ProgramData/loader và upgrade authority on-chain. Authority bằng `None` thu hồi khả năng tương ứng; program bất biến làm giảm rủi ro thay logic nhưng không chứng minh logic hiện tại đúng. Nguồn nhắc triển khai với cờ `--final` như dấu hiệu bất biến; hãy xác nhận trạng thái và khả năng CLI/loader đúng phiên bản, không chỉ dựa vào lệnh người triển khai công bố.

## 7. Kiểm tra account trong Anchor

### Người có quyền có thật sự ký không?

`AccountInfo` nhận một account không tự yêu cầu chữ ký. Nếu hành động cần chữ ký authority, cần `Signer` hoặc kiểm tra tương đương. Đồng thời theo cả CPI: token program có thể tiếp tục kiểm tra chữ ký, nên thiếu constraint ở một struct chưa tự là mint trái phép.

```rust
// CÓ LỖI: không kiểm tra authority thực sự ký giao dịch
#[derive(Accounts)]
pub struct MintTokens<'info> {
    #[account(mut)]
    pub mint: Account<'info, Mint>,
    pub authority: AccountInfo<'info>, // KHÔNG phải Signer<'info>, nên chưa có kiểm tra chữ ký tự động!
    // Người bất kỳ có thể truyền khóa công khai bất kỳ làm authority
}

// CÁCH SỬA:
pub authority: Signer<'info>, // Requires signature
```

### Owner program khác với authority nghiệp vụ

`Account<'info, Config>` thường đã kiểm tra owner program và deserialize theo kiểu của Anchor. Mẫu dưới thiếu liên kết **`config.authority == authority.key()`**, không nhất thiết thiếu owner-program check như tiêu đề gốc gọi. `has_one = authority` cùng signer là một cách ràng buộc quyền nghiệp vụ đúng.

```rust
// CÓ LỖI: không xác minh chương trình sở hữu tài khoản
#[derive(Accounts)]
pub struct UpdateConfig<'info> {
    #[account(mut)]
    pub config: Account<'info, Config>,
    // Không có ràng buộc kiểm tra config.authority == signer
}

// CÁCH SỬA:
#[account(mut, has_one = authority)]
pub config: Account<'info, Config>,
pub authority: Signer<'info>,
```

### Số học số lượng token

Phép nhân/cộng `u64` có thể overflow; hành vi phụ thuộc cấu hình biên dịch/runtime. Dùng checked math để trả lỗi rõ, cân nhắc trung gian `u128` nếu cần giữ miền kết quả. Chặn overflow không có nghĩa công thức, decimals và hướng làm tròn đã đúng.

```rust
// CÓ LỖI: tràn số trong phép tính lượng token
pub fn calculate_output(input: u64, reserve_in: u64, reserve_out: u64) -> u64 {
    let numerator = input * reserve_out; // Phép tính có thể tràn số!
    let denominator = reserve_in + input;
    numerator / denominator
}

// Cách sửa: dùng phép toán có kiểm tra tràn số
pub fn calculate_output(input: u64, reserve_in: u64, reserve_out: u64) -> Result<u64> {
    let numerator = input.checked_mul(reserve_out).ok_or(ErrorCode::Overflow)?;
    let denominator = reserve_in.checked_add(input).ok_or(ErrorCode::Overflow)?;
    numerator.checked_div(denominator).ok_or(ErrorCode::DivisionByZero)
}
```

```bash
# Thiếu kiểm tra chữ ký
grep -rn "AccountInfo<'info>" src/ --include="*.rs" | grep -v "Signer\|/// \|//\|CHECK:"

# Thiếu ràng buộc owner/has_one
grep -rn "#\[account(mut)\]" src/ --include="*.rs" | grep -v "has_one\|constraint\|seeds"

# Phép toán không kiểm tra tràn số
grep -rn "\* \|+ \|- \|/ " src/ --include="*.rs" | grep -v "checked_\|saturating_\|test\|//\|///\|assert"

# Thiếu xác minh tài khoản
grep -rn "/// CHECK:" src/ --include="*.rs"
# Mỗi AccountInfo không được kiểm tra tự động cần comment CHECK: giải thích vì sao vẫn an toàn
```

Chú thích `/// CHECK:` giải thích lý do dùng account chưa được Anchor tự kiểm tra, nhưng chính chú thích không thực hiện validation. Hãy tìm mã kiểm tra owner, signer, PDA, mint, token account và quan hệ giữa chúng.

## Checklist tổng hợp

- [ ] Đã xác định mint/freeze authority và so với thiết kế cung/quyền công bố.
- [ ] Đã kiểm tra metadata update authority cùng cờ mutability.
- [ ] Đã đọc transfer hook, permanent delegate và quyền sửa/nâng cấp liên quan.
- [ ] Đã tính phí chuyển thực tế, mức trần và bên nhận phí.
- [ ] Đã xác minh upgrade authority của program, không chỉ authority của mint.
- [ ] Đã xác định LP/position nằm đâu, khóa/burn thật và đường rút.
- [ ] Đã xem các ví mua sớm và chứng cứ liên hệ với creator.
- [ ] Đã loại địa chỉ pool/vault hợp lệ khi phân tích phân bố holder.
- [ ] Đã kiểm tra signer, owner program, authority nghiệp vụ, PDA và CPI.
- [ ] Đã kiểm tra decimals, overflow, chia 0 và làm tròn.

Nguồn bổ sung các ngưỡng sàng lọc: creator/ví liên quan dưới 10% cung, 10 holder lớn dưới 30% sau khi loại pool, thanh khoản trên 10.000 USD và giao dịch hơn 24 giờ. Đây là bộ lọc kinh nghiệm, không chứng minh an toàn và không phải khuyến nghị đầu tư. Khi báo cáo bảo mật, cần đường gây hại có thể tái hiện.

Tiếp theo: [DEX và thao túng thanh khoản](12-dex-lp-attacks.md).
