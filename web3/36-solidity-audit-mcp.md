---
name: web3-solidity-audit-mcp
description: "Giới thiệu server solidity-audit-mcp đưa Slither, Aderyn, AST, detector SWC, invariant và báo cáo vào công cụ agent. Có cài đặt, mười tool, preset DeFi và ví dụ CI."
---

# Máy chủ MCP kiểm toán Solidity

Nguồn giới thiệu [mariano-aguero/solidity-audit-mcp](https://github.com/mariano-aguero/solidity-audit-mcp): server MCP để agent gọi scanner, gộp/loại trùng và xếp finding theo mức độ. Nguồn ghi 10 tool, 19 bộ giải thích, 86 detector SWC; con số và API phụ thuộc phiên bản công cụ ngoài.

## Các lớp phân tích

Slither phân tích luồng dữ liệu và Aderyn phân tích AST cần cài riêng; Echidna/ Halmos là tùy chọn fuzz/property/ký hiệu. Phần tích hợp có Slang AST, matcher SWC và gợi ý gas như packing/loop/calldata. Một báo cáo gộp giúp giảm đổi công cụ, không biến các heuristic thành lỗi đã xác nhận.

## Cài đặt/cấu hình

```bash
# Các thành phần cần có trước
pip install slither-analyzer solc-select
solc-select install 0.8.20 && solc-select use 0.8.20
curl -L https://foundry.paradigm.xyz | bash && foundryup

# Aderyn, công cụ viết bằng Rust
cargo install aderyn
# Hoặc: curl -L https://raw.githubusercontent.com/Cyfrin/aderyn/dev/cyfrinup/install | bash

# Máy chủ MCP
npm install -g solidity-audit-mcp
# Hoặc: npx solidity-audit-mcp

# Công cụ fuzz bổ sung nếu cần
brew install echidna    # Ví dụ trên macOS.
pip install halmos      # Thực thi tượng trưng
```

Mẫu cấu hình ~/.claude/mcp.json theo nguồn:

```json
{
  "mcpServers": {
    "audit": {
      "command": "npx",
      "args": ["solidity-audit-mcp"]
    }
  }
}
```

Hoặc .mcp.json ở gốc project:

```json
{
  "mcpServers": {
    "audit": {
      "command": "node",
      "args": ["/path/to/solidity-audit-mcp/dist/index.js"]
    }
  }
}
```

Docker kèm công cụ:

```bash
docker run -v $(pwd):/contracts solidity-audit-mcp audit /contracts/Token.sol
```

Đối chiếu đúng vị trí/schema mà client bạn dùng nhận; không chép thay toàn cấu hình đang có nếu chỉ cần thêm server.

## Mười tool

### 1. analyze_contract

```
analyze_contract(
  contractPath: "contracts/Vault.sol",
  analyzers: ["slither", "aderyn", "slang"],   # Hoặc bỏ tham số này để chọn tất cả
  runTests: true                                 # Chạy cả kiểm thử forge
)
```

Đọc metadata hàm/state/kế thừa; chạy Slither/Aderyn; tìm mẫu AST; loại trùng; xếp severity; trả báo cáo chung và JSON. Đây là điểm bắt đầu lượt phân tích toàn contract.

### 2. Lấy thông tin hợp đồng bằng get_contract_info

```
get_contract_info("contracts/Protocol.sol")
```

Map external/public/internal/private, payable, delegatecall, biến/modifier và kế thừa. Dùng để hiểu bề mặt trước audit; liệt kê hàm không modifier chưa tự xác nhận thiếu quyền.

### 3. check_vulnerabilities

```
check_vulnerabilities(
  contractPath: "contracts/Token.sol",
  detectors: ["SWC-107", "SWC-115", "CUSTOM-017"]  # Hoặc bỏ tham số để chọn đủ 86 mục theo phiên bản tài liệu gốc
)
```

Các finding explainer được nguồn liệt kê:

| ID | Nhóm | Mức gợi ý trong nguồn |
|---|---|---|
| SWC-107 | Gọi lại vào hợp đồng (reentrancy) | Nghiêm trọng |
| SWC-112 | Delegatecall tới bên không tin cậy | Critical |
| CUSTOM-017 | Thiếu quyền hàm quan trọng | Critical |
| CUSTOM-018 | Initializer ERC-7702 không bảo vệ | Critical |
| CUSTOM-004 | Giá oracle/flash loan | Critical |
| CUSTOM-032 | Rút giá trị paymaster ERC-4337 | Critical |
| SWC-101 | Tràn số hoặc giảm dưới giới hạn trong khối unchecked | Cao |
| SWC-104 | Bỏ kết quả call | High |
| SWC-115 | Auth bằng tx.origin | High |
| CUSTOM-001 | Mảng liên quan lệch độ dài | High |
| CUSTOM-011 | Chữ ký thiếu chống replay | High |
| CUSTOM-029 | Nhận Merkle claim hai lần | High |
| SWC-116 | Phụ thuộc block.timestamp | Medium |
| CUSTOM-005 | Thiếu kiểm tra địa chỉ zero | Medium |
| CUSTOM-013 | encodePacked tạo dữ liệu mơ hồ/hash collision theo cấu trúc | Medium |
| CUSTOM-015 | Chia trước nhân | Medium |
| CUSTOM-016 | Permit thiếu deadline | Medium |
| SWC-100 | Visibility mặc định ở phiên bản liên quan | Medium |
| SWC-103 | Pragma không cố định | Low |

Mức detector đặt là gợi ý xếp việc; mức finding cuối theo dữ liệu/quyền và PoC, không phải mọi timestamp hay floating pragma đều có tác động như bảng.

### 4. explain_finding

```
explain_finding(
  findingId: "CUSTOM-011",         # Hoặc dùng SWC-107 hay từ khóa reentrancy
  contractContext: "Vault ERC4626 có callback khi thu hoạch lợi nhuận"
)
```

Trả nguyên nhân→tác động→kịch bản→mã lỗi/mã sửa→mẫu Foundry→khắc phục/nguồn. Dùng để hiểu giả thuyết trước khi viết PoC. Từ khóa hỗ trợ nguồn nêu: reentrancy, overflow, flash loan, oracle, replay, nonce, encodepacked, precision loss, permit, access control, merkle, airdrop, erc-7702, paymaster, erc-4337, delegatecall, tx.origin, zero address, timestamp.

### 5. generate_invariants

```
generate_invariants(
  contractPath: "contracts/Vault.sol",
  protocolType: "vault"    # Các giá trị chế độ: auto, erc20, erc721, vault, lending, amm, governance, staking
)
```

Trả invariant_* cùng handler và lệnh test mẫu. Với vault: tài sản/giá trị share, giá share theo thiết kế và round-trip deposit/withdraw. Lending: khả năng trả nợ/thanh lý. AMM: quan hệ dự trữ/k và không tạo lợi nhuận vô cớ. Staking: reward, tổng stake, slashing. Governance: state machine/quorum. **Điều chỉnh invariant theo phí, lỗ, rebase và thiết kế thật**; giá share không giảm không phải bất biến đúng cho mọi vault.

### 6. diff_audit

```
diff_audit(
  oldContractPath: "v1/Vault.sol",
  newContractPath: "v2/Vault.sol",
  focusOnly: true   # Chỉ báo cáo vấn đề trong phần mã đã thay đổi
)
```

Đọc phần thêm/xóa/sửa và tín hiệu mới/đã sửa, hữu ích PR nâng cấp. Vẫn cần xem thay đổi tương tác với phần mã không đổi.

### 7. audit_project

```
audit_project(
  projectRoot: "./contracts",
  exclude: ["node_modules/**", "test/**", "mocks/**"]
)
```

Gộp finding các .sol, tách theo contract và điểm rủi ro dự án theo công cụ.

### 8. optimize_gas

```
optimize_gas("contracts/Protocol.sol", includeInformational: true)
```

Gợi packing storage, loop, calldata/memory, visibility và gas tiết kiệm ước lượng. Tối ưu không được đổi semantics/quyền; đọc diff và test trước áp dụng.

### 9. run_tests

```
run_tests(projectRoot: ".", contractName: "Vault")
```

Trả số pass/fail/skip, coverage, gas và thời gian theo cấu hình Forge. Test lỗi có thể do setup/invariant sai, không tự xác nhận Critical.

### 10. generate_report

```
generate_report(findings, contractInfo, format: "markdown", projectName: "Protocol")
```

Định dạng executive summary, risk, bảng finding và cách sửa. Chỉ dùng thông tin đã xác minh, đánh dấu rõ manh mối chưa có PoC.

## Preset DeFi

defi.json có mười detector nguồn gợi ý: oracle-manipulation, flash-loan-risk, slippage-check, reentrancy-erc777, donation-attack, price-stale-check (HIGH); unchecked-transfer, precision-loss, front-running-vulnerable, liquidity-removal-risk (MEDIUM). Ý nghĩa lần lượt là spot/staleness/TWAP, điều kiện vốn trong giao dịch, minOut, hook, balanceOf, kết quả transfer, làm tròn, thứ tự thao tác và kiểm tra reserve khi rút LP. Đây là dấu hiệu, cần đối chứng với bất biến thật.

```
analyze_contract("contracts/Vault.sol", analyzers: ["slither", "aderyn"], detectorPreset: "defi")
```

## Tích hợp CI bằng GitHub Actions

Workflow mẫu chặn PR khi detector vượt ngưỡng:

```yaml
name: Smart Contract Audit
on:
  pull_request:
    paths: ["**.sol"]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: "20" }
      - uses: actions/setup-python@v5
        with: { python-version: "3.11" }

      - name: Install tools
        run: |
          pip install slither-analyzer solc-select
          solc-select install 0.8.28 && solc-select use 0.8.28
          ADERYN_VER=$(curl -sf https://api.github.com/repos/Cyfrin/aderyn/releases/latest | grep '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/')
          curl -fL "https://github.com/Cyfrin/aderyn/releases/download/${ADERYN_VER}/aderyn-x86_64-unknown-linux-gnu.tar.xz" | tar -xJf - -C /tmp
          sudo install -m 755 /tmp/aderyn /usr/local/bin/aderyn
          npm install -g solidity-audit-mcp

      - name: Audit changed contracts
        run: |
          # Lấy danh sách tệp .sol đã thay đổi
          CHANGED=$(git diff --name-only origin/${{ github.base_ref }} | grep '\.sol$' || true)
          for f in $CHANGED; do
            solidity-audit-cli audit "$f" --severity-threshold high --format sarif --output results.sarif
          done

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: results.sarif }
```

Exit 0: không có mục trên ngưỡng; 1: có finding theo bộ quét; 2: lỗi chạy, cần điều tra. Không có cảnh báo không tự chứng nhận không có lỗi; khi chặn cần phân biệt lỗ hổng thật với false positive.

## CLI và server từ xa

CLI ngoài môi trường agent:

```bash
# Kiểm toán toàn bộ
solidity-audit-cli audit ./contracts/Token.sol

# Lọc theo mức độ nghiêm trọng
solidity-audit-cli audit ./contracts/Token.sol --severity-threshold high

# Các định dạng xuất kết quả
solidity-audit-cli audit ./contracts/Token.sol --format json
solidity-audit-cli audit ./contracts/Token.sol --format sarif --output results.sarif
solidity-audit-cli audit ./contracts/Token.sol --format markdown

# So sánh phiên bản
solidity-audit-cli diff ./v1/Token.sol ./v2/Token.sol

# Phân tích gas
solidity-audit-cli gas ./contracts/Token.sol
```

Chế độ remote/SSE theo nguồn:

```bash
# Khởi động
MCP_API_KEY=your-secret npm run saas:up  # → Mở http://localhost:3000

# Cấu hình ứng dụng khách
{
  "mcpServers": {
    "audit": {
      "transport": "sse",
      "url": "http://your-server:3000/sse",
      "headers": { "Authorization": "Bearer your-secret" }
    }
  }
}

# Kiểm tra trạng thái hoạt động
GET /health  → { "tools": 10, "slither": {"available": true}, "aderyn": {"available": true} }
```

Xác định phạm vi dữ liệu/quyền của server khi kết nối; mẫu command không tự cấu hình toàn bộ auth/triển khai cho một dịch vụ công khai.

## Ví dụ áp vào Ern trong nguồn

1. get_contract_info với ErnVault.sol để map payable/delegatecall/external.
2. analyze_contract với ErnDistributor.sol để đặt giả thuyết role chưa grant, transfer không check hoặc hàm distribute thiếu quyền.
3. generate_invariants cho vault để so tài sản/nợ, reward/share và round-trip.
4. explain_finding CUSTOM-011 trong ngữ cảnh chữ ký distributor để dựng PoC.
5. run_tests trên ErnVault và đọc nguyên nhân mỗi failure.

Các dòng nguồn “Slither sẽ flag…” là kỳ vọng minh họa, không phải kết quả chạy công cụ trong bản dịch. Invariant fail có thể do định nghĩa/setup, phải tái hiện vi phạm đúng thiết kế và tác động trước khi chấm Critical.

→ ĐỌC TIẾP: [00-START-HERE.md](00-START-HERE.md)
