---
name: web3-methodology-research
description: "Tổng hợp cách nghiên cứu và audit từ các nguồn Trail of Bits, SlowMist, ConsenSys, Immunefi, Cyfrin, Lido và Nethermind. Giải thích chọn công cụ, viết điều kiện bất biến, fuzzing, phân tích mã và lộ trình học theo bốn giai đoạn."
---

# Phương pháp audit và tài liệu nghiên cứu

Chương này tổng hợp hướng học và làm việc mà bản gốc rút ra từ Trail of Bits, SlowMist, ConsenSys, thư viện bảo mật Web3 của Immunefi, khóa học Cyfrin, kho audit Lido và Nethermind. Đây là phần tổng hợp của tác giả repo; không nên hiểu mọi nhận xét, số liệu hoặc checklist đều là quy trình chính thức được từng tổ chức xác nhận.

Các lệnh cài đặt, cấu hình và ví dụ được giữ nguyên để tra cứu. Cần đối chiếu phiên bản công cụ trước khi sử dụng. Nội dung bản dịch không có nghĩa những lệnh này đã được thực thi hoặc các liên kết đã được kiểm tra lại.

## 1. Trail of Bits: kết hợp mô hình đe dọa với nhiều kiểu kiểm thử

### Chọn công cụ theo câu hỏi

| Công cụ | Làm gì? | Dùng khi nào? |
|---|---|---|
| Slither | Đọc mã Solidity/Vyper để tìm mẫu rủi ro và dựng cấu trúc chương trình | Bước phân tích tĩnh ban đầu |
| Echidna | Sinh chuỗi thao tác để tìm đầu vào làm hỏng điều kiện bạn đặt ra | Khi đã có một số điều kiện bất biến quan trọng |
| Medusa | Fuzzing có hướng dẫn theo độ bao phủ và hỗ trợ chạy nhiều worker | Chiến dịch dài hơn hoặc thử thêm khả năng khám phá trạng thái |
| Manticore | Thực thi ký hiệu để tìm điều kiện đi tới một nhánh/trạng thái | Một đường nhạy cảm cần kiểm chứng chính xác |
| Halmos | Kiểm thử ký hiệu cho test Solidity | Kiểm tra quan hệ toán học trong mô hình và giới hạn đã cấu hình |

Fuzzer thử nhiều đầu vào và chuỗi thao tác; không chứng minh đã thử mọi trường hợp. Công cụ ký hiệu cũng chỉ đưa ra kết luận trong mô hình, giả định và giới hạn vòng lặp/tài nguyên của lần chạy. Câu “chứng minh cho mọi đầu vào” trong chú thích nguồn cần hiểu trong phạm vi đó.

### Slither: bắt đầu từ cấu trúc rồi mới đọc cảnh báo

Các lệnh sau cài đặt, in tóm tắt, đồ thị và chạy detector. Cảnh báo cần được theo luồng dữ liệu để xác nhận, không gửi nguyên kết quả scanner như một báo cáo lỗi đã chứng minh.

```bash
# Cài công cụ.
pip3 install slither-analyzer

# Lượt đầu: xem tổng quan giao thức
slither . --print human-summary
slither . --print contract-summary

# Chạy bộ phát hiện cho nhóm lỗi cụ thể
slither . --detect reentrancy-eth,reentrancy-no-eth,unchecked-lowlevel
slither . --detect arbitrary-send-erc20,controlled-delegatecall
slither . --detect uninitialized-state,uninitialized-storage
slither . --detect suicidal,controlled-array-length

# Trực quan hóa
slither . --print inheritance-graph
slither . --print function-summary
slither . --print call-graph

# Chạy có lọc, bỏ qua kiểm thử và thư viện
slither . --exclude-low --filter-paths "test|lib"
```

### Echidna: viết điều gì luôn phải đúng

Invariant, hay điều kiện bất biến, là quan hệ giao thức phải giữ sau mọi chuỗi thao tác hợp lệ. Ví dụ cần cân nhắc: tài sản phải đủ đáp ứng nghĩa vụ, tổng quyền sở hữu phải khớp sổ sách, hoặc người dùng rút được phần được phép rút. Không dùng một đẳng thức quá cứng nếu giao thức có phí/làm tròn hợp lệ.

```solidity
// Viết các bất biến TRƯỚC khi đọc hết mã
contract VaultInvariants {
    Vault vault;

    // Nghĩa vụ thanh toán của giao thức không được vượt tài sản đang nắm giữ
    function echidna_solvency() public view returns (bool) {
        return vault.totalAssets() >= vault.totalDebt();
    }

    // Các phép tính cổ phần phải nhất quán
    function echidna_share_math() public view returns (bool) {
        return vault.balanceOf(address(this)) <= vault.totalSupply();
    }

    // cumulativeRewardPerShare chỉ được tăng
    function echidna_reward_monotonic() public view returns (bool) {
        return vault.cumulativeRewardPerShare() >= lastRewardPerShare;
    }
}
```

```bash
echidna contracts/VaultInvariants.sol --contract VaultInvariants --test-mode assertion

# Chạy với cấu hình
echidna Test.sol --contract EchidnaTest --config echidna.yaml
```

Cấu hình nguồn dùng 50.000 lượt thử, chuỗi tối đa 100 thao tác, 4 worker và lưu corpus ở `corpus/`. Corpus là tập đầu vào đã khám phá, giúp tiếp tục chiến dịch:

```yaml
# Tệp cấu hình echidna.yaml
testLimit: 50000
seqLen: 100
workers: 4
corpusDir: corpus/
```

Hãy đối chiếu property kiểu trả `bool` mang tiền tố `echidna_` với chế độ property, và test dùng `assert` với chế độ assertion của đúng phiên bản; không giả định mọi lệnh/mẫu trong nguồn ghép lại là cấu hình hoàn chỉnh.

### Medusa: mở rộng chiến dịch fuzzing

```bash
# Cài công cụ.
# Nguồn công cụ: github.com/crytic/medusa
go install github.com/crytic/medusa@latest

# Chạy đa lõi, dùng độ bao phủ để định hướng sinh đầu vào
medusa fuzz --config medusa.json

# Tệp cấu hình medusa.json
{
  "fuzzing": {
    "workers": 4,
    "testLimit": 500000,
    "corpusDirectory": "corpus"
  }
}
```

Nguồn gợi ý dùng Echidna ở lượt đầu, Medusa cho chiến dịch dài. Nhận xét “Medusa nhanh hơn ở hợp đồng lớn” là kinh nghiệm trong nguồn, không phải bảo đảm tốc độ; hiệu quả còn phụ thuộc harness, coverage, trạng thái ban đầu và số worker.

### Quy trình sáu bước

1. **Dựng mô hình đe dọa:** tài sản nào cần bảo vệ, ai được tin, ai gọi được điểm vào nào, ở đâu quyền điều khiển ra ngoài hợp đồng?
2. **Phân tích tĩnh:** chạy công cụ, xem biểu diễn trung gian SlithIR khi cần, lập bản đồ biến trạng thái và các nơi có quyền sửa chúng.
3. **Viết vài invariant sớm:** dùng chúng làm giả thuyết kiểm thử rồi điều chỉnh theo thiết kế. Ví dụ `totalAssets >= totalDebt` chỉ đúng nếu hai vế cùng đơn vị và mô hình giao thức yêu cầu như vậy.
4. **Kiểm tra đường giá trị cao bằng công cụ ký hiệu:** hỏi liệu trạng thái X có đạt được trong mô hình đang dùng không.
5. **Rà soát thủ công:** logic nghiệp vụ, kinh tế, quyền và thứ tự trạng thái; scanner không bao phủ hết những phần này.
6. **So sánh khác biệt:** bản tham chiếu, các hàm cùng họ hoặc hai phiên bản. Khác biệt là đầu mối để giải thích, chưa tự là lỗi.

### Các chủ đề rút ra từ audit

- Reentrancy qua hàm khác, hợp đồng khác hoặc qua dữ liệu view bị đọc khi sổ sách đang dở.
- Chia trước nhân làm mất chính xác, làm tròn có lợi sai phía, sai số tích lũy.
- Fiat–Shamir yếu trong hệ ZK: challenge không gắn đủ thông điệp/public input cần thiết, làm proof không còn bảo đảm điều mong muốn.
- Hàm cùng họ thiếu guard, chức năng khẩn cấp có quyền sai, khởi tạo không khóa.
- Nâng cấp làm sai storage layout, implementation chưa khởi tạo/khóa, mục tiêu delegatecall bị điều khiển.
- Chữ ký thiếu nonce, chain ID hoặc địa chỉ hợp đồng.
- Trong DeFi: tính thanh khoản ở tick cực trị, giá tức thời/TWAP không đủ sức chống thao túng, bridge hiểu sai finality hoặc sequence khi chain reorg.

Nguồn liên hệ một số biến thể với Curve/Vyper và `selfdestruct`. Khi nghiên cứu sự cố cụ thể, phải phân biệt lỗi khóa do compiler với read-only reentrancy, và xét semantics `selfdestruct` theo chain/phiên bản EVM.

### Đọc mục “chấp nhận rủi ro” trong audit cũ

Tìm PDF trong kho repo hoặc trang audit, tra `Risk Accepted` và `Acknowledged`. Với từng mục, kiểm tra nguyên nhân còn trong mã không, có hàm mới mắc cùng vấn đề không, hay mã bổ sung tạo hậu quả mới không. Lỗi cũ đã biết thường không được trả thưởng; chỉ phần tấn công mới thật sự được chứng minh và được chương trình chấp nhận mới có cơ sở báo cáo.

```bash
# Tìm dấu hiệu Fiat-Shamir yếu trong bộ xác minh ZK
grep -rn "keccak256\|hash\|challenge" contracts/ | grep -v "nonce\|chainId\|address(this)"

# Gọi lại vào hợp đồng: chuyển tài sản trước khi cập nhật trạng thái
grep -rn "transfer\|safeTransfer\|call{value" contracts/ -B5 | grep -v "nonReentrant"

# Kiểm tra hướng làm tròn
grep -rn "/ totalSupply\|/ totalAssets\|/ reserves\|/ shares" contracts/
# Sau đó xét đại lượng kết quả: cổ phần nhận khi gửi thường làm tròn xuống, cổ phần cần trả khi rút thường làm tròn lên

# Proxy chưa được khởi tạo.
grep -rn "initialize\|_disableInitializers\|initializer" contracts/
# Hợp đồng triển khai có được bảo vệ khỏi khởi tạo trực tiếp không?

# Chữ ký thiếu ràng buộc chainId
grep -rn "abi.encodePacked\|abi.encode" contracts/ | grep -v "chainId\|block.chainid"
```

### Tài liệu nghiên cứu trong nguồn

| Tài liệu | Mục đích đọc |
|---|---|
| [Weak Fiat-Shamir Attacks](https://eprint.iacr.org/2023/691) | Hiểu việc xây transcript/challenge sai ảnh hưởng tính đúng đắn proof |
| [What are the Actual Flaws in Important Smart Contracts?](https://github.com/trailofbits/publications/blob/master/papers/smart_contract_flaws_fc2020.pdf) | Nghiên cứu các lỗi hợp đồng thực tế |
| [Echidna: Effective, Usable, and Fast Fuzzing](https://github.com/trailofbits/publications/blob/master/papers/echidna_issta2020.pdf) | Cách thiết kế và đánh giá fuzzing |

Hướng dẫn bổ sung: [Testing Handbook](https://appsec.guide/), [ZKDocs](https://www.zkdocs.com/), [Secure Smart Contracts](https://secure-contracts.com/).

## 2. Lộ trình học mà nguồn tổng hợp từ SlowMist

### Bốn giai đoạn

| Giai đoạn | Thời gian tham khảo của nguồn | Mục tiêu |
|---|---|---|
| Nền tảng | 1–3 tháng | Solidity, EVM, Ethernaut |
| DeFi và sự cố thật | 2–4 tháng | AMM, cho vay, bridge, tái hiện sự cố |
| Cơ chế EVM và kỹ thuật nâng cao | 3–6 tháng | Storage, proxy, fuzzing, cuộc thi đầu tiên |
| Chuyên sâu | Liên tục | Chọn hệ sinh thái/chủ đề và thực hành trong phạm vi cho phép |

Đây là ước lượng học tập của nguồn, không phải thời hạn bắt buộc. Tiêu chí hiểu và tự kiểm chứng hữu ích hơn số tháng.

### Giai đoạn 1: nắm nền tảng

Học tài khoản Ethereum, giao dịch, block và gas; mempool và chạy trước giao dịch; world state, cây Merkle–Patricia và storage slot. Với Solidity, phân biệt memory/storage/calldata/stack, phạm vi hàm public/external/internal/private; hiểu `call`, `delegatecall`, `staticcall`, `create`, `create2` và kiến thức Yul/memory layout cần thiết.

Nguồn học: [tài liệu Solidity](https://docs.soliditylang.org/), Cyfrin Updraft, *Mastering Ethereum* (nguồn gợi ý chương 1–7), [Solidity by Example](https://solidity-by-example.org/). Thực hành tại [Ethernaut](https://ethernaut.openzeppelin.com/) và [Capture The Ether](https://capturetheether.com/); sau khi hiểu DeFi, chuyển sang [Damn Vulnerable DeFi](https://damnvulnerabledefi.xyz/). Số lượng bài mà nguồn ghi như 30 hoặc 17 thuộc thời điểm tài liệu viết.

Tự kiểm tra: viết được hợp đồng nhỏ; hiểu packing/mapping/storage slot; giải thích được reentrancy, overflow và lỗi quyền; giải được bài luyện tập và trình bày nguyên nhân bằng lời của mình. Không cần coi việc nhớ hết cú pháp mà không tra tài liệu là thước đo duy nhất.

### Giai đoạn 2: hiểu giao thức và tái hiện sự cố

| Chủ đề | Cần hiểu |
|---|---|
| Uniswap V2/V3 | AMM, công thức `x*y=k` của V2, thanh khoản tập trung của V3, flash swap và TWAP |
| Aave V3 | aToken, flash loan, health factor và thanh lý |
| Compound V2/V3 | cToken hoặc mô hình tương ứng từng phiên bản, lãi suất gửi/vay |
| ERC4626 | Share với asset, người gửi đầu tiên và hướng làm tròn |

Để học một sự cố: đọc post-mortem, tìm giao dịch trên explorer, xem call trace bằng Phalcon/Tenderly, đối chiếu PoC trong [DeFiHackLabs](https://github.com/SunWeb3Sec/DeFiHackLabs), chạy bản tái hiện trong môi trường cục bộ phù hợp và chú thích từng bước. Lệnh mẫu của nguồn:

```bash
git clone https://github.com/SunWeb3Sec/DeFiHackLabs
forge test -vvv --contracts src/test/YEAR-MONTH/HackName_exp.sol
```

Danh sách ưu tiên học của nguồn giữ các mốc và con số sau. Chúng là dữ liệu nguồn dẫn, không phải danh mục sự cố đã được xác minh lại:

| Sự cố/mốc nguồn ghi | Số tiền nguồn nêu | Chủ đề học |
|---|---|---|
| Cream Finance, 10/2021 | 130 triệu USD | Flash loan và giá |
| Euler Finance, 3/2023 | 197 triệu USD | Donation và thanh lý |
| Mango Markets, 10/2022 | 117 triệu USD | Thao túng giá được hệ thống tin cậy |
| Nomad Bridge, 8/2022 | 200 triệu USD | Giá trị root bằng 0 bị tin cậy |
| Beanstalk, 4/2022 | 182 triệu USD | Quản trị với vốn mượn tạm |
| Curve Finance, 7/2023 | 70 triệu USD | Lỗi compiler Vyper và reentrancy |
| Wormhole, 2/2022 | 320 triệu USD | Xác minh account/sysvar trên Solana |
| Balancer, 8/2023 | 2 triệu USD | Nguồn xếp vào read-only reentrancy |
| Poly Network, 8/2021 | 610 triệu USD | Lời gọi ngoài không được giới hạn đúng |
| Compound Governance, 9/2022 theo nguồn | 150 triệu USD | Nguồn ghi lỗi proposal; cần đối chiếu sự cố cụ thể khi nghiên cứu |

Đọc báo cáo tại [Solodit](https://solodit.cyfrin.io/), [Code4rena](https://code4rena.com/reports), [Sherlock](https://sherlock.xyz/), [Trail of Bits](https://github.com/trailofbits/publications), [Spearbit](https://github.com/spearbit/portfolio), [ConsenSys Diligence](https://github.com/ConsenSys/Diligence-Audit-Reports). Nguồn ghi 50.000+ findings và 700+ báo cáo cho hai kho đầu; không coi đó là số đếm hiện hành.

Mốc tự kiểm tra: theo được một sự cố từ post-mortem đến PoC; hiểu bốn nhóm giao thức trên; đọc hơn 10 audit rồi tự phân loại nguyên nhân; giải bài Damn Vulnerable DeFi với giải thích rõ ràng.

### Giai đoạn 3: storage, opcode và kiểm thử nâng cao

EVM có không gian `2^256` slot lưu trữ, mỗi slot 32 byte. Biến thường bắt đầu từ slot 0 nhưng có packing, kế thừa hoặc layout tùy chỉnh. Với mapping tại slot `n`, khóa kiểu đơn giản thường được định vị bằng `keccak256(abi.encode(key, n))`; khóa bytes/string có quy tắc encoding riêng. Mảng động lưu độ dài ở `n`, dữ liệu bắt đầu từ hash của slot và còn phụ thuộc kích thước/packing phần tử. String/bytes ngắn hơn 32 byte có thể được mã hóa trong một slot. Dùng tài liệu/compiler để kiểm tra thay vì áp một công thức đơn giản cho mọi kiểu.

| Opcode/chức năng | Điều cần chú ý |
|---|---|
| `DELEGATECALL` | Chạy mã khác trong bối cảnh storage của bên gọi |
| `STATICCALL` | Cấm thay đổi trạng thái trong bối cảnh static, nhưng dữ liệu đọc có thể đang dở |
| `CREATE2` | Địa chỉ xác định từ tham số triển khai; kiểm tra giả định về địa chỉ/mã |
| `SELFDESTRUCT` | Có thể chuyển ETH mà bên nhận không chủ động chấp nhận; hành vi xóa mã phụ thuộc phiên bản |
| `TSTORE/TLOAD` | Storage tạm thời theo giao dịch; cần hiểu phạm vi và việc dọn trạng thái |

Với Transparent proxy, quyền admin điều khiển nâng cấp và có quy tắc gọi khác người dùng. UUPS đặt logic nâng cấp trong implementation nên cần bảo vệ `_authorizeUpgrade()`. Beacon cho nhiều proxy cùng tham chiếu một nơi chọn implementation; thay Beacon có thể ảnh hưởng cả nhóm.

```bash
pip install halmos
halmos --contract ContractName --function testSymbolic
# Chứng minh hoặc bác bỏ bất biến với mọi đầu vào trong mô hình và giả định của công cụ, thay vì chỉ lấy mẫu
```

Mốc tự kiểm tra: tính và xác minh storage slot trong các kiểu thường gặp; giải thích bề mặt tấn công ba loại proxy; viết harness fuzzing có ý nghĩa; tham gia một cuộc thi như Code4rena/Sherlock và tự rà lại chất lượng phát hiện.

### Giai đoạn 4: chọn hướng chuyên sâu

| Hướng | Hệ sinh thái | Công cụ nguồn gợi ý | Điểm tập trung |
|---|---|---|---|
| DeFi EVM | Ethereum, Arbitrum, Base | Slither, Echidna, Foundry | Sổ sách, giá, reentrancy |
| Solana | Solana | Sec3 X-Ray, Trident, Soteria | Kiểm tra người ký, owner và remaining_accounts |
| Bridge | Nhiều chain | Tenderly, Phalcon | Replay thông điệp, root tin cậy sai |
| ZK | Nhiều hệ thống | Halmos khi phù hợp, ZKDocs | Constraint thiếu, thiếu kiểm tra miền |
| Move | Sui/Aptos | Move Prover | Ability/capability và quyền thao tác tài nguyên |

### Tám bước audit trong phần tổng hợp SlowMist

Thu thập thiết kế/phạm vi/commit → xếp hạng thành phần giữ tài sản → đọc mã và theo trạng thái/quyền → chạy test và PoC → bổ sung công cụ như Slither/Aderyn/Mythril → rà lại false positive và mức độ → viết báo cáo định lượng → đọc lại bản sửa để tìm sai sót mới.

Checklist ngắn: phép chia trước nhân; `unchecked` và cast thu hẹp; khởi tạo/cấp quyền/chuyển owner; thứ tự cập nhật với external call; hàm dùng chung trạng thái; số token thực nhận với fee-on-transfer; hướng làm tròn; nhánh return sớm; guard của hàm cùng họ; tuổi/độ hợp lệ của giá và cửa sổ TWAP. Cửa sổ 30 phút mà nguồn gợi ý không phải ngưỡng an toàn chung cho mọi thị trường.

## 3. Các mẫu tấn công từ phần tham khảo ConsenSys

Nguồn tham khảo: [Smart Contract Best Practices](https://github.com/ConsenSys/smart-contract-best-practices). Các ví dụ là mẫu học để hiểu rủi ro, không thay thế tài liệu theo phiên bản hiện dùng.

### CEI: kiểm tra → cập nhật → tương tác

```solidity
function exampleFunction(uint256 amount) external {
    // KIỂM TRA: xác minh mọi điều kiện
    require(amount > 0, "Zero amount");
    require(balances[msg.sender] >= amount, "Insufficient balance");

    // CẬP NHẬT: thay đổi trạng thái TRƯỚC mọi tương tác bên ngoài
    balances[msg.sender] -= amount;
    totalBalance -= amount;

    // TƯƠNG TÁC: đặt lời gọi ngoài ở cuối
    (bool success,) = msg.sender.call{value: amount}("");
    require(success, "Transfer failed");
}
```

CEI giảm nguy cơ để bên ngoài đọc/sử dụng trạng thái chưa cập nhật. Cần xét cả hàm khác và hợp đồng khác; khóa reentrancy phải bao phủ đúng quan hệ dùng chung trạng thái, không chỉ gắn một modifier cho có.

### Reentrancy: chuyển tiền trước khi sửa số dư

```solidity
// CÓ LỖI: gọi ra ngoài trước khi cập nhật trạng thái
function withdrawBalance() public {
    uint256 amount = userBalances[msg.sender];
    (bool success,) = msg.sender.call{value: amount}("");  // TƯƠNG TÁC trước
    require(success);
    userBalances[msg.sender] = 0;  // Cập nhật trạng thái quá muộn
}

// CÁCH AN TOÀN: tuân thủ thứ tự CEI
function withdrawBalance() public {
    uint256 amount = userBalances[msg.sender];
    userBalances[msg.sender] = 0;  // Cập nhật trạng thái trước
    (bool success,) = msg.sender.call{value: amount}("");  // Tương tác bên ngoài sau
    require(success);
}
```

Tìm external call như `.call{value:`, rồi xem ai nhận quyền điều khiển và trạng thái nào còn cũ. Không có modifier chưa tự chứng minh lỗi nếu thiết kế khác đã ngăn đường gọi lại.

### Dùng `tx.origin` để xác thực quyền

```solidity
// CÓ LỖI
require(tx.origin == owner);  // Có thể bị lừa qua hợp đồng trung gian: tx.origin là tài khoản gốc, không phải msg.sender

// CÁCH AN TOÀN
require(msg.sender == owner);
```

`tx.origin` là tài khoản gốc của giao dịch, có thể bị dẫn qua hợp đồng trung gian; không đại diện cho người trực tiếp gọi hàm. Tìm mọi nơi dùng nó trong quyền, rồi dựng đường gọi phù hợp thay vì coi mọi lần xuất hiện đều có cùng hậu quả.

### ETH bị gửi vào ngoài luồng dự kiến

```solidity
// CÓ LỖI: logic phụ thuộc trực tiếp address(this).balance
require(address(this).balance == 0, "Must be empty");  // Điều kiện này có thể bị vượt qua

// TẤN CÔNG MINH HỌA:
contract ForceFeed {
    constructor(address target) payable {
        selfdestruct(payable(target));  // Ép ETH vào hợp đồng mà không cần gọi receive() của bên nhận
    }
}

// CÁCH AN TOÀN: tự theo dõi lượng ETH được ghi nhận
uint256 totalTrackedBalance;
function deposit() external payable {
    totalTrackedBalance += msg.value;  // Không dùng trực tiếp address(this).balance cho giả định về tiền gửi được ghi nhận
}
```

Nếu logic đòi `address(this).balance` phải đúng tuyệt đối, ETH được chuyển tới ngoài đường deposit có thể phá giả định. Kiểm tra điều kiện require/assert dùng số dư thật và semantics chain.

### Vòng lặp lớn vượt giới hạn gas

```solidity
// CÓ LỖI: vòng lặp không có giới hạn
function distributeRewards() external {
    for (uint256 i = 0; i < participants.length; i++) {
        payable(participants[i]).transfer(1 ether);  // Kẻ tấn công đăng ký 1000 địa chỉ → có thể hết gas (OOG)
    }
}

// Phương án phòng vệ: để từng người chủ động nhận tiền theo mẫu pull payment
mapping(address => uint256) public pendingRewards;

function claimReward() external {
    uint256 amount = pendingRewards[msg.sender];
    require(amount > 0);
    pendingRewards[msg.sender] = 0;
    payable(msg.sender).transfer(amount);
}
```

Danh sách người dùng tăng không giới hạn cộng với trả tiền theo kiểu push có thể khiến không ai gọi xong. Kiểm tra batch, giới hạn kích thước và khả năng một người nhận revert chặn cả nhóm.

### Delegatecall tới địa chỉ do người ngoài chọn

```solidity
// CÓ LỖI: người dùng kiểm soát target và data
function execute(address target, bytes calldata data) external {
    (bool success,) = target.delegatecall(data);
    // delegatecall dùng vùng lưu trữ của hợp đồng HIỆN TẠI → mã độc có thể sửa trạng thái
}

// Tấn công: triển khai hợp đồng độc hại có cùng bố cục ô lưu trữ
// Gọi: target.execute(maliciousImpl, abi.encodeCall(exploit, ()))
// → target.owner() lúc này có thể trả địa chỉ kẻ tấn công
```

Người chọn mã thực thi trong bối cảnh storage của hợp đồng có thể sửa quyền/tài sản. Theo dữ liệu từ tham số, mapping hoặc lời gọi ngoài đến target delegatecall và kiểm tra giới hạn thực tế.

### Dùng giá tức thời như giá đáng tin

```solidity
// CÓ LỖI: đọc giá hiện tại của pool, có thể bị thao túng bằng khoản vay nhanh
function getPrice(address token) external view returns (uint256) {
    (uint112 reserve0, uint112 reserve1,) = IUniswapV2Pair(pool).getReserves();
    return (reserve1 * 1e18) / reserve0;
}

// Phương án giảm rủi ro: TWAP với cửa sổ 30 phút trong ví dụ
uint32[] memory secondsAgos = new uint32[](2);
secondsAgos[0] = 1800;  // Khoảng thời gian 30 phút
secondsAgos[1] = 0;
(int56[] memory tickCumulatives,) = IUniswapV3Pool(pool).observe(secondsAgos);
// → Không thể điều chỉnh toàn bộ cửa sổ lịch sử chỉ bằng một giao dịch
```

Chỉ có lỗi khi người ngoài thao túng được giá và giao thức dùng nó cho quyết định gây thiệt hại. Tính chi phí thao túng, thời gian lấy mẫu và thanh khoản.

### Mất độ chính xác do chia sớm

```solidity
// SAI: chia trước làm mất độ chính xác
uint256 fee = (amount / 100) * feeRate;

// ĐÚNG: nhân trước rồi chia, đồng thời lưu ý giới hạn kiểu số
uint256 fee = (amount * feeRate) / 100;

// HƯỚNG LÀM TRÒN:
// Tài sản bảo đảm cần có: làm tròn LÊN để bảo vệ giao thức
uint256 collateral = Math.ceilDiv(loanAmount * collateralFactor, 100);

// Cổ phần nhận khi gửi: làm tròn XUỐNG để không cấp thừa
// Cổ phần cần trả khi rút: làm tròn LÊN để không thu thiếu
```

Nhân trước thường giữ độ chính xác tốt hơn nhưng cần xét overflow; thư viện `mulDiv` phù hợp có thể xử lý cả hai. Luôn kiểm tra hướng làm tròn theo từng thao tác.

### Chữ ký có nhiều biểu diễn

```solidity
// CÓ RỦI RO: ecrecover thô chấp nhận biến thể (v,r,s) khác nhau của cùng chữ ký
address signer = ecrecover(hash, v, r, s);

// Phương án phòng vệ: ECDSA của OpenZeppelin từ chối chữ ký có s không thuộc nửa dưới hợp lệ
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
address signer = ECDSA.recover(hash, signature);
```

Malleability đặc biệt nguy hiểm khi chống replay bằng raw bytes chữ ký. Dùng thư viện chuẩn giúp kiểm tra biểu diễn, nhưng domain/nonce vẫn phải được thiết kế đúng.

Kho lệnh tìm điểm đọc tiếp:

```bash
# Gọi lại vào hợp đồng (reentrancy)
grep -rn "\.call{value:\|\.send(\|\.transfer(" contracts/ | grep -v "//\|test"

# Xác thực bằng tx.origin
grep -rn "tx\.origin" contracts/

# Phụ thuộc timestamp
grep -rn "block\.timestamp.*%" contracts/   # Dùng phép chia lấy dư có thể tạo kết quả bị tác động
grep -rn "block\.timestamp.*==" contracts/  # So sánh bằng chính xác với thời gian có thể dễ sai

# Các khối unchecked
grep -rn "unchecked {" contracts/ -A 10

# Lỗi do bị ép nhận ETH ngoài luồng gửi tiền thông thường
grep -rn "address(this)\.balance" contracts/ | grep -v "//\|test"

# Chủ động gửi tiền cho mọi người; xem xét chuyển sang để từng người tự nhận
grep -rn "\.transfer(\|\.send(" contracts/ | grep "for\|while"

# Dùng trực tiếp ecrecover
grep -rn "ecrecover(" contracts/ | grep -v "ECDSA"

# delegatecall với đầu vào người dùng
grep -rn "delegatecall(" contracts/ -B5
```

## 4. Mười lăm nhóm trong phần tổng hợp thư viện Immunefi

Tham khảo gốc: [Web3 Security Library](https://github.com/immunefi-team/Web3-Security-Library). Cách gom nhóm ở đây giúp nhớ các câu hỏi khi đọc mã; một lỗi có thể thuộc nhiều nhóm.

### 1) Phân quyền

Thiếu/sai modifier, leo quyền, khởi tạo không được bảo vệ. Xem mọi đường vào và định nghĩa helper, không chỉ tên guard.

```bash
grep -rn "function.*public\|function.*external" contracts/ | grep -v "view\|pure"
# Với từng hàm, có onlyOwner/onlyRole không?
```

### 2) Số học

Overflow/underflow, precision, hướng làm tròn, cast thu hẹp, vault mới mở. Đối chiếu kiểu và đơn vị từng toán hạng.

```bash
grep -rn "unchecked {" contracts/ -A20
grep -rn "uint8(\|uint16(\|uint32(\|uint64(" contracts/  # Các phép cắt bớt giá trị khi ép kiểu
```

### 3) Nguồn giá

Giá tức thời, giá cũ, nguồn đơn lẻ, TWAP quá yếu so với thanh khoản/chi phí thao túng.

```bash
grep -rn "getReserves\|slot0\|latestAnswer\|latestRoundData" contracts/
# Với latestRoundData, có kiểm tra updatedAt và price > 0 không?
```

### 4) Logic

Sai toán tử biên, thiếu cập nhật ở một nhánh, điều kiện luôn đúng, hàm cùng họ thiếu kiểm tra.

```bash
grep -rn "[<>][^=]" contracts/ | grep "period\|epoch\|amount\|timestamp"
# Với từng phép so sánh, thử điều gì xảy ra khi hai giá trị bằng nhau
```

### 5) Reentrancy

Cùng hàm, khác hàm, chỉ đọc, xuyên hợp đồng và callback ERC721/ERC777. Kiểm tra cả token tùy biến và chuyển ETH.

```bash
grep -rn "\.call{value:\|safeTransfer\|onERC721Received" contracts/
```

### 6) Flash loan

Hỏi: nếu người ngoài mượn được lượng vốn lớn trong một giao dịch, giả định nào của giao thức bị phá? Nguồn gọi đây là “vốn không tốn chi phí”, nhưng thực tế còn phí, gas và giới hạn thanh khoản.

```bash
grep -rn "getReserves\|slot0" contracts/                  # Oracle có thể bị thao túng bằng khoản vay nhanh
grep -rn "totalSupply\|balanceOf" contracts/ | grep "vote\|quorum"  # Biểu quyết bằng token vay nhanh
```

### 7) Từ chối dịch vụ

Vòng lặp hết gas, người nhận revert làm chặn cả đợt thanh toán, block stuffing, nhánh catch lại revert, hoặc trạng thái giao thức bị làm kẹt có chủ đích.

```bash
grep -rn "for.*\.length" contracts/ -A5 | grep "transfer\|send\|call"
```

### 8) Mật mã

Malleability, thiếu domain/nonce, ngẫu nhiên yếu, proof verifier không ràng buộc đủ hoặc circuit không kiểm tra miền input.

```bash
grep -rn "ecrecover(" contracts/                            # Chữ ký thô có thể có nhiều biểu diễn hợp lệ
grep -rn "chainId\|block\.chainid" contracts/               # Đối chiếu với các chỗ dùng ecrecover
grep -rn "block\.timestamp.*random\|blockhash.*random" contracts/
```

### 9) Chạy trước giao dịch

Tranh chấp allowance, permit bị dùng trước, sandwich thiếu bảo vệ slippage, chạy trước harvest. Phải chứng minh hậu quả của đúng thứ tự giao dịch.

```bash
grep -rn "minAmountOut\|minOut\|deadline" contracts/        # Mọi phép hoán đổi cần có bảo vệ trượt giá phù hợp
grep -rn "permit(" contracts/ | grep -v "try\|catch"        # permit thiếu try/catch có thể bị gửi trước để gây gián đoạn
```

### 10) Hành vi token

Token thu phí chuyển làm lượng nhận khác lượng gửi; rebasing đổi số dư không qua transfer; callback tạo đường gọi lại; một số token không trả boolean theo cách chuẩn. Chú thích nguồn nhắc USDT như ví dụ hành vi trả về đặc biệt, không nên hiểu rằng mọi lần chuyển USDT thất bại đều không revert.

```bash
grep -rn "transferFrom\|transfer(" contracts/               # Có dùng safeTransfer không?
grep -rn "balanceOf(address(this))" contracts/
```

Tra thêm [Weird ERC20](https://github.com/d-xo/weird-erc20).

### 11) Nâng cấp

Implementation chưa khóa, storage đụng nhau, thiếu quyền nâng cấp UUPS. Cần chứng minh ảnh hưởng từ implementation sang proxy theo đúng kiến trúc.

```bash
grep -rn "function initialize\|_disableInitializers\|initializer\|reinitializer" contracts/
grep -rn "_authorizeUpgrade" contracts/
# Có onlyOwner hoặc kiểm tra tương đương không?
```

### 12) Bridge

Replay thông điệp, thiếu nullifier/nonce, validator set bị sửa, account hệ thống giả, root bằng 0 bị coi hợp lệ. Nguồn dẫn Wormhole 320 triệu USD và Nomad 200 triệu USD trong nhóm này.

```bash
grep -rn "verify\|processMessage\|executeTransaction" contracts/
grep -rn "messageHash\|nonce\|nullifier" contracts/
```

### 13) Quản trị

Quyền biểu quyết dựa số dư hiện tại, quorum quá yếu, vượt timelock. Kiểm tra snapshot, giai đoạn đề xuất và quyền thực thi.

```bash
grep -rn "balanceOf\|getCurrentVotes" contracts/ | grep "vote\|proposal"
# Nên dùng quyền biểu quyết lịch sử như getPastVotes(account, block.number - 1), thay vì số dư hiện tại
```

### 14) Ngẫu nhiên

`block.timestamp % n`, `blockhash` và hash từ dữ liệu block/người gọi có thể dự đoán hoặc chịu lựa chọn của người tham gia. VRF hoặc commit–reveal cũng cần tích hợp đúng và xử lý timeout/chọn lọc kết quả.

```bash
grep -rn "block\.timestamp.*%\|blockhash.*random\|keccak256.*block\." contracts/
```

### 15) MEV

Sandwich, thanh khoản JIT và back-running là vấn đề thiết kế/thị trường, không phải mọi trường hợp đều được chương trình xem là lỗi. Nguồn gợi ý slippage protection, đường giao dịch riêng và đấu giá thanh lý phù hợp; phải xét mô hình tin cậy và trải nghiệm người dùng.

### Các bài phân tích sửa lỗi nguồn gợi ý đọc

| Trường hợp | Số tiền nguồn gắn | Chủ đề |
|---|---|---|
| [Wormhole](https://immunefi.com/blog/wormhole-uninitialized-proxy-bugfix-review) | 10 triệu USD | Khởi tạo proxy/implementation |
| [Aurora](https://immunefi.com/blog/aurora-infinite-spend-bugfix-review) | 6 triệu USD | Delegatecall và số dư |
| [Polygon](https://immunefi.com/blog/polygon-lack-of-balance-check-bugfix-postmortem) | 2,2 triệu USD | Kiểm tra số dư/chữ ký |
| Optimism | 2 triệu USD | Nguồn mô tả selfdestruct và nhân đôi |
| Notional | 1 triệu USD | Đếm tài sản bảo đảm hai lần |
| Balancer | 1 triệu USD | ERC4626, làm tròn, flash swap |
| [Beanstalk](https://immunefi.com/blog/beanstalk-insufficient-input-validation-bugfix-review) | 182 triệu USD | Quản trị với flash loan; số tiền sự cố không đồng nghĩa tiền thưởng |
| [DFX Finance](https://immunefi.com/blog/dfx-finance-rounding-error-bugfix-review) | 100.000 USD | Token có 2 chữ số thập phân |
| [Alchemix](https://dacian.me/28k-bounty-admin-brick-forced-revert) | 28.000 USD | Trạng thái quản trị và revert |
| APWine | 100.000 USD | Kiểm tra ủy quyền |

Kho PoC: [bugfix-reviews-pocs](https://github.com/immunefi-team/bugfix-reviews-pocs), với mẫu lệnh `forge test -vvv --match-path test/CONTRACT_NAME*`. Các đường dẫn bài viết được giữ theo bản gốc.

### Dùng công cụ theo giai đoạn

| Giai đoạn | Công cụ và đầu ra cần lấy |
|---|---|
| Chuẩn bị | Etherscan: source, ABI, constructor, admin; DeFiLlama: TVL/chain; Solodit: lỗi tương tự |
| Phân tích tĩnh | Slither/Aderyn: dấu hiệu và cấu trúc; Mythril: đường ký hiệu; Semgrep: mẫu riêng |
| Kiểm thử động | Foundry: fork/PoC; Echidna/Medusa: chuỗi trạng thái; Halmos: kiểm tra ký hiệu |
| Điều tra trên chuỗi | Phalcon: call tree/token flow; Tenderly: mô phỏng; Dedaub: mã dịch ngược; Eigenphi: MEV/arbitrage |

Luyện tập thêm tại [Paradigm CTF](https://github.com/paradigmxyz/paradigm-ctf-2023), [Immunefi Community Challenges](https://github.com/immunefi-team/community-challenges), [Neodyme Solana Security Workshop](https://github.com/neodyme-labs/solana-security-workshop) và [zkHack](https://zkhack.dev/), bên cạnh các nền tảng đã nêu.

## 5. Cách học audit từ Cyfrin

Nguồn: [Security and Auditing Full Course S23](https://github.com/Cyfrin/security-and-auditing-full-course-s23), gắn với Patrick Collins và Tincho. Nguồn giới thiệu tám phần với các codebase thực hành.

### Audit có cả bước đọc lại bản sửa

Vòng đầu: chốt commit/phạm vi, đọc tài liệu và audit cũ, tìm lỗi, viết báo cáo. Tiếp theo nhóm phát triển sửa và test. Cuối cùng là mitigation review: đối chiếu từng bản sửa với nguyên nhân, thử lại PoC và kiểm tra regression/lỗi mới. Việc một dòng lỗi đã biến mất không chứng minh bản vá đã đúng.

### Chốt phạm vi trước khi đọc sâu

Ghi commit chính xác thay vì chỉ nhánh `main`; URL repo và hợp đồng được phép/loại trừ; solc; chain triển khai và opcode khác nhau; token ERC20/ERC721/ERC4626, rebasing hay fee-on-transfer; known issues; các vai trò và quyền; bộ test/coverage hiện có.

### Phương pháp mà nguồn gọi là “Tincho”

Hiểu giao thức bằng lời trước, rồi đọc hợp đồng đơn giản tới phức tạp. Ghi chú `// @audit` cho nghi vấn, `// @audit-ok` cho phần đã kiểm chứng và `// @note` cho điều cần nhớ; đừng dùng nhãn “ok” khi mới liếc qua. Dùng `cloc .` và Solidity Metrics để thấy quy mô/độ phức tạp, nhưng độ phức tạp chỉ giúp ưu tiên, không chứng minh có lỗi.

### Khung trình bày một finding

**[S-#] Tiêu đề — nguyên nhân và hậu quả.** Sau đó có mô tả với dòng mã cụ thể; tác động đã định lượng; PoC chạy được hoặc các bước đủ tái hiện; cách giảm thiểu/sửa chính xác, kèm diff nếu hữu ích. Tiêu đề theo mẫu nguyên nhân → hàm → ai được làm gì.

| Bài/codebase | Chủ đề nguồn gắn |
|---|---|
| Phần 3, PasswordStore | Phân quyền, dữ liệu private vẫn nằm trên chain |
| Phần 4, Puppy Raffle | Reentrancy, ngẫu nhiên yếu, số học, DoS |
| Phần 5, TSwap | Invariant AMM, token khác chuẩn |
| Phần 6, Thunder Loan | Proxy/storage, nguồn giá |
| Phần 7, Boss Bridge | Replay chữ ký, bridge |
| Phần 7.5, bài MEV | Chạy trước và sandwich |
| Phần 8, Vault Guardians | Quản trị và flash loan |

### Bốn ví dụ cần hiểu

Invariant của AMM phải phản ánh phí, làm tròn và các thao tác thêm/rút thanh khoản. Đẳng thức cứng trong mẫu sau chỉ phù hợp nếu thiết kế thực sự yêu cầu; nếu không, test có thể báo sai:

```bash
# Viết trước khi đọc hết mã:
function invariant_constantProduct() public {
    assertEq(
        tokenA.balanceOf(address(pool)) * tokenB.balanceOf(address(pool)),
        initialK
    );
}
```

So sánh storage layout trước/sau nâng cấp và cả biến riêng của proxy theo mô hình đang dùng:

```bash
forge inspect ContractName storage-layout
# So sánh bố cục lưu trữ của proxy và hợp đồng triển khai
# Hai biến khác nhau dùng trùng ô ngoài chủ đích có thể gây xung đột lưu trữ
```

Quyền biểu quyết lấy từ số dư hiện tại có thể bị vốn mượn tạm tác động:

```solidity
// CÓ LỖI: biểu quyết bằng token vay nhanh
function getVotes(address account) public view returns (uint256) {
    return token.balanceOf(account);  // Dùng số dư hiện tại → có thể tính cả token vừa vay nhanh
}

// Cách sửa: chụp quyền biểu quyết tại thời điểm tạo đề xuất
// ERC20Votes.getPastVotes(account, block.number - 1)
```

Hash dữ liệu block không tự tạo nguồn ngẫu nhiên không thể thao túng:

```solidity
// CÓ LỖI
uint256 winner = uint256(keccak256(abi.encodePacked(
    msg.sender, block.timestamp, block.difficulty
))) % players.length;

// Cách sửa cho nguồn ngẫu nhiên: Chainlink VRF hoặc cơ chế cam kết rồi công bố
```

Lệnh công cụ và cấu hình mẫu:

```bash
# Phân tích tĩnh
slither .
aderyn .

# Đo quy mô/độ phức tạp mã trước khi đọc
cloc .

# Cấu hình kiểm thử bất biến
# Trong foundry.toml:
[invariant]
runs = 128
depth = 15
fail_on_revert = true

# Đọc ô lưu trữ bất kỳ
cast storage 0xAddress SLOT_NUMBER --rpc-url $RPC_URL

# Giải mã calldata
cast 4byte-decode CALLDATA

# Kiểm tra địa chỉ có phải hợp đồng không
cast code 0xAddress --rpc-url $RPC_URL
```

### Mức nghiêm trọng và chuẩn bị vận hành

Nguồn tóm tắt Critical là mất tiền trực tiếp ít/không điều kiện, High là mất tiền/hỏng chức năng lõi có điều kiện, Medium là giảm giá trị/chức năng với điều kiện đáng kể, Low là tác động nhỏ/thực hành chưa tốt, Info/Gas là không có tác động bảo mật đáng kể. Đây chỉ là diễn giải học tập; tiêu chuẩn CodeHawks/cuộc thi cụ thể quyết định mức báo cáo.

“Rekt Test” trong nguồn hỏi giao thức đã ghi rõ vai trò/quyền, dịch vụ ngoài/oracle, cách pause, kế hoạch khi bị tấn công, giám sát ngoài chuỗi, chương trình bounty và quy trình ứng phó sự cố đã thử chưa. Các câu hỏi này giúp hiểu khả năng phát hiện/khôi phục, không thay thế audit mã.

Tài nguyên: [CodeHawks](https://codehawks.com/), [Solodit](https://solodit.xyz/), [DeFiHackLabs](https://github.com/SunWeb3Sec/DeFiHackLabs), [Weird ERC20](https://github.com/d-xo/weird-erc20), [Cyfrin Audit Checklist](https://github.com/Cyfrin/audit-checklist), [Solcurity](https://github.com/transmissions11/solcurity), [SC Exploits Minimized](https://github.com/Cyfrin/sc-exploits-minimized).

## 6. Đọc kho audit Lido và Nethermind

### Lido

Tham khảo [lidofinance/audits](https://github.com/lidofinance/audits). Nguồn ghi hơn 100 báo cáo giai đoạn 2020–2026 và TVL trên 20 tỷ USD. Đây là mốc nguồn dẫn, không phải thống kê hiện tại.

Nguồn nói mạnh rằng mọi finding `Acknowledged` là lỗi đang tồn tại production. Cần đọc thận trọng hơn: nhãn này cho biết phản hồi tại thời điểm audit; mã có thể đã đổi, tác động có thể được chấp nhận trong mô hình tin cậy hoặc triển khai khác. Phải đối chiếu commit, bản sửa và địa chỉ hiện hành trước khi kết luận.

Lệnh trích văn bản PDF và tìm nhãn:

```bash
# Tải PDF kiểm toán và trích các phát hiện đã được ghi nhận:
brew install poppler
pdftotext "AuditReport.pdf" - | grep -A 20 "Acknowledged\|Risk Accepted"

# Clone phiên bản mã hiện tại:
git clone https://github.com/lidofinance/lido-dao.git
git clone https://github.com/lidofinance/dual-governance.git
git clone https://github.com/lidofinance/community-staking-module.git
```

Các số liệu nguồn dùng để ưu tiên đọc: Certora V2 có 4 High được acknowledged; Statemind V2 có 1 Critical và 2 High; Oxorio V2 on-chain có 7 Major; MixBytes CSM có 23/41 mục. Không suy từ các số này rằng toàn bộ vấn đề còn khai thác được.

Sáu hướng đọc: dữ liệu report oracle ở `submitReportData()`; sổ hàng đợi `requestWithdrawal()/finalize()`; module Staking Router tự báo số validator; quyền admin trong trạng thái bất thường; finality của bridge L2; và cơ chế tiebreaker của Dual Governance với trạng thái veto. Mỗi hướng cần đối chiếu thiết kế và chứng minh hậu quả, không coi là cáo buộc lỗ hổng hiện tại.

```bash
# Ví dụ Oracle Database.
grep -rn "submitReportData\|handleConsensusReport" contracts/
# Chức năng rút tiền
grep -rn "finalize\|claimWithdrawal\|_finalize" contracts/
# Khoản bảo đảm CSM
grep -rn "getBondSummary\|penalize\|_chargeDepositFee" contracts/
# Máy trạng thái của Dual Governance
grep -rn "activateNextState\|_getDualGovernanceState" contracts/
# Các hàm thiếu kiểm tra trạng thái tạm dừng
grep -rn "whenNotPaused\|_requireNotPaused" contracts/ | wc -l
grep -rn "function.*external\|function.*public" contracts/ | grep -v "view\|pure" | wc -l
# Nếu số thứ hai lớn hơn nhiều số thứ nhất, tìm hàm thiếu cơ chế tạm dừng; cần xét hàm nào thực sự phải bảo vệ
```

### Nethermind

Tham khảo [PublicAuditReports](https://github.com/NethermindEth/PublicAuditReports). Nguồn ghi 166 audit, 428 issue; nhắc Vana, Royco, Panoptic V2, Worldcoin (11), Mellow (7), ZkLend (5), Lido ZK Oracle và hơn 50 giao thức khác.

**1. Mảng rỗng và bước reset trạng thái — Vana.** Thử `[]` để xem vòng lặp bị bỏ qua có làm thay đổi ý nghĩa cập nhật cờ không. Vị trí trước/trong/sau vòng lặp phải được đọc chính xác; cờ nằm sau vòng lặp vẫn chạy khi mảng rỗng, nên không thể chỉ dựa vào grep để kết luận “bị bỏ qua”.

   ```bash
   grep -rn "= true;" src/ -B10 | grep -B10 "for.*calldata"
   # Dấu hiệu cần rà: flag = true sau vòng lặp có thể rỗng
   ```

**2. ID trùng trong batch — Vana.** Cùng ID xuất hiện hai lần có được cộng/quy đổi hai lần không? Tìm cơ chế chống trùng hoặc đánh dấu đã xử lý trước khi bước tiếp.

   ```bash
   grep -rn "function.*migrate\|function.*batch" src/ --include="*.sol" -A20
   # Thiếu kiểm tra require(!seen[id]) bên trong vòng lặp
   ```

**3. Cache chưa khởi tạo — Royco.** `cachedTotalAssets` mặc định 0 có khiến lần gửi đầu tiên dùng tỷ giá sai không? Kiểm tra constructor và nhánh lần đầu, rồi so với tài sản thực.

   ```bash
   grep -rn "cached\|_cache\|Cache" src/ --include="*.sol"
   # Thiếu gán giá trị thực trong constructor hoặc bước khởi tạo khi cache == 0
   ```

**4. Sửa offer không có quyền — Mangrove.** Theo ID đến chủ sở hữu và toàn bộ đường kiểm tra người gọi; không thấy `require(owner[id] == msg.sender)` có thể là dấu hiệu nhưng quyền có thể được kiểm tra ở helper khác.

   ```bash
   grep -rn "function update\|function modify" src/ --include="*.sol"
   # Hàm nhận ID nhưng không kiểm tra chủ sở hữu có thể gây ảnh hưởng nghiêm trọng; cần kiểm chứng
   ```

**5. Sai thang decimals — Panoptic V2.** Đưa token 6 decimals vào phép toán giả định 18 decimals có thể làm tài sản bảo đảm bị làm tròn xuống 0 hoặc định giá sai.

   ```bash
   grep -rn "/ 1e18\|/ WAD\|/ 10\*\*18" src/ --include="*.sol"
   grep -rn "decimals()\|IERC20Metadata" src/ --include="*.sol"
   # Chia cho 1e18 mà không xét decimals() trong cùng hàm là manh mối sai độ chính xác
   ```

Các mẫu lặp mà nguồn ghi 9–18 lần mỗi nhóm: cache sửa khi gửi/rút nhưng không sửa khi lãi tăng; `mulDiv` chọn sai hướng làm tròn; public input ZK thiếu ràng buộc; đọc `currentEpoch` nhưng ghi kỳ khác; cộng thẳng số dư 6 và 18 decimals; catch lại revert làm chặn rút; hoặc phá quan hệ `claimed <= claimable <= queued`. Cần kiểm tra đơn vị và trạng thái thật cho từng invariant.

Lượt đọc nhanh năm phút chỉ nhằm tạo danh sách nghi vấn:

```bash
# 1. Cờ trạng thái sau khi xử lý mảng rỗng
grep -rn "= true;" src/ | grep -v "require\|assert\|if ("
# Sau đó kiểm tra cờ nằm trong hay sau vòng lặp

# 2. Thiếu loại bỏ phần tử trùng trong mảng
grep -rn "function.*batch\|function.*multi\|function.*bulk" src/ --include="*.sol" -A20

# 3. Bộ nhớ đệm chưa được khởi tạo
grep -rn "uint256.*cached\|uint128.*cached" src/ --include="*.sol" -B5

# 4. Không khớp số chữ số thập phân
grep -rn "/ 1e18" src/ && grep -rn "6.*decimals\|USDC\|USDT" src/

# 5. Hàm cập nhật thiếu kiểm tra quyền sở hữu
grep -rn "function update.*Id\|function modify.*Id" src/ --include="*.sol"
```

Nguồn còn nêu khoảng thưởng Critical để tham khảo: Worldcoin 50.000–2 triệu USD, Lido ZK Oracle 100.000–2 triệu, ZkLend 50.000–1 triệu, Panoptic V2 50.000–1 triệu và Eigenlayer 100.000–2 triệu. Đây không phải mức thưởng hiện hành được xác minh; không chọn mục tiêu chỉ theo bảng tiền thưởng cũ.

Chương kế tiếp có trong repo: [Case study cấu hình vai trò](07-case-study-role-misconfiguration.md). Bản gốc trỏ tới `07-live-hunt-ern.md` nhưng không có file đó trong cây hiện tại; liên kết ở đây trỏ đến tài liệu tương ứng đang tồn tại.
