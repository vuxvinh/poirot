---
name: web3-hunt-zksync-era
description: "Nhật ký nghiên cứu ZKsync Era trong nguồn: không có phát hiện đủ điều kiện gửi sau nhiều phiên. Dùng để học cách các lớp phòng vệ chặn 25 giả thuyết, đọc kiến trúc bridge và quyết định khi nào nên chuyển mục tiêu."
---

# Nhật ký ZKsync Era: không có phát hiện đủ điều kiện gửi

Theo bản gốc, đợt nghiên cứu kết thúc với **0 finding có thể gửi**, sau hơn 5 phiên, hơn 22 lượt agent, hơn 25 hợp đồng và 25 hướng tấn công. Đây là nhật ký do nguồn thuật lại, không phải kết quả một đợt audit được chạy lại trong bản dịch.

Mục đích là học từ cơ chế phòng vệ và cách quản lý thời gian nghiên cứu. Cụm “không thể săn ra lỗi” trong bản gốc diễn đạt quá tuyệt đối: không tìm thấy lỗi trong phạm vi đã thử không chứng minh giao thức không còn lỗi.

## 1. Hồ sơ tại thời điểm nguồn viết

| Mục | Giá trị nguồn ghi |
|---|---|
| Giao thức | ZKsync Era, rollup L2 |
| Nền tảng bounty | Immunefi |
| Giá trị được bảo vệ | 322 triệu USD theo TVS của L2BEAT; TVS không hoàn toàn đồng nghĩa TVL |
| Tiền thưởng | Critical tối thiểu 100.000 USD, tối đa 1,1 triệu USD |
| Quy mô | Khoảng 750.000 dòng Solidity, Rust và Yul |
| Audit | OpenZeppelin V29, tháng 6/2025, cùng các đợt trước |
| Phiên bản | V29.4 |
| Kho mã | [matter-labs/era-contracts](https://github.com/matter-labs/era-contracts) |
| Cách xét phạm vi | Nguồn ghi Primacy of Impact; cần đọc điều kiện cụ thể của chương trình |
| Khoản thưởng trước | Nguồn dẫn 50.000 USD cho lỗi circuit của ChainLight |

Các con số, phiên bản và quy định ở bảng là bối cảnh lịch sử của nguồn, chưa được đối chiếu hiện hành. “Primacy of Impact” không phải quyền kiểm tra không giới hạn: tài sản, hành động và điều kiện chương trình vẫn cần được xem xét.

### Bài học từ bảng chọn mục tiêu

Nguồn đánh dấu đạt ở các tiêu chí giá trị trên 500.000 USD, thưởng trên 10.000 USD và có đủ mã để nghiên cứu; nhưng hàng “giao thức đơn giản?” lại đánh dấu PASS dù bridge/ZK/quản trị rất phức tạp. Vì vậy nên đọc bảng như ghi chép chọn mục tiêu, không coi mọi PASS đều là lợi thế.

Điểm còn thiếu là mức đầu tư kiến thức và chất lượng audit đúng phiên bản. Với codebase hơn 500.000 dòng đã được đội chuyên sâu đọc đúng đường quan trọng, cần dự kiến thời gian dài hơn và chọn một phần mình hiểu sâu. Tên đơn vị audit là tín hiệu ưu tiên, không phải chứng nhận không có lỗi.

## 2. Kiến trúc được nghiên cứu

### Bridge phía L1

| Thành phần | Vai trò |
|---|---|
| `Bridgehub` | Điều phối yêu cầu tới các thành phần bridge |
| `L1AssetRouter` | Định tuyến tài sản |
| `L1Nullifier` | Ghi trạng thái deposit/withdraw và ngăn xử lý lặp |
| `L1NativeTokenVault` | Giữ token |
| `ChainTypeManager` | Quản lý đăng ký chain |
| `ValidatorTimelock` | Phân quyền và thời gian chờ thực thi |

### Hợp đồng hệ thống L2

Nguồn xác định vùng hệ thống `0x8000–0xFFFF`. `Bootloader` ở `0x8001` làm việc cùng `AccountCodeStorage`, `NonceHolder`, `KnownCodeStorage`, `ImmutableSimulator`, `ContractDeployer`, `L1Messenger` (`0x8008`), `MsgValueSimulator`, `L2BaseToken` (`0x800a`), `SystemContext` (`0x800b`), `BootloaderUtilities`, `Compressor` và `ComplexUpgrader`.

Vùng người dùng từ `0x10000` trở lên có các thành phần nguồn nêu như `Create2Factory`, `Bridgehub`, `AssetRouter`, `NativeTokenVault` và `MessageRoot`. Cần theo địa chỉ/triển khai của phiên bản nghiên cứu để biết thành phần nào chạy ở đâu.

### Proxy theo mẫu Diamond, tiêu chuẩn EIP-2535

Các facet Admin, Executor, Mailbox và Getters cùng truy cập `ZKChainStorage`; `DiamondCut` ánh xạ selector tới facet rõ ràng. Dùng struct chung giảm nguy cơ layout lệch giữa facet, nhưng vẫn phải kiểm tra layout, thư viện và mã nâng cấp. Không thể suy “không bao giờ có storage collision” chỉ từ tên mẫu proxy.

## 3. Hai mươi lăm giả thuyết và lý do nguồn loại chúng

Các bảng dưới ghi lại kết quả mà nguồn báo cáo trong phiên bản/phạm vi đã đọc. Chúng không xác nhận các kiểm tra này đã được lặp lại trong lần dịch.

### Tám đường quan trọng đầu tiên

| # | Giả thuyết | Điểm kiểm tra và lý do nguồn bác bỏ |
|---|---|---|
| 1 | `UnsafeBytes` tính lệch offset | Bên gọi `L1Nullifier._parseL2WithdrawalMessage` kiểm tra độ dài trước khi đọc |
| 2 | Rút hai lần qua ranh giới format cũ/mới | `_isLegacyTxDataHash` xử lý decode thất bại bằng try/catch; tiền tố phân biệt format |
| 3 | Làm giả giá trị trả về `secondBridgeAddress` | `requestL2TransactionTwoBridges` chặn địa chỉ hệ thống bằng kiểm tra `>0xFFFF`; phía L2 còn xác thực `msg.sender` |
| 4 | Claim tiền gửi thất bại với số lượng sai do encoding cũ | Hash legacy có nhánh xử lý decode; `depositHappened` được đối chiếu theo phiên bản encoding |
| 5 | Giả root interop V29 | `addChainBatchRoot` có `onlyChain` và `onlyL2`; root lịch sử cần proof Merkle |
| 6 | Hàm cùng họ thiếu phân quyền | Nguồn ghi đã đối chiếu hơn 50 hàm external và thấy guard phù hợp |
| 7 | Token thu phí chuyển làm sai sổ | Bridge so lượng nhận với `_amount` và revert `TokensWithFeesNotSupported()` nếu lệch |
| 8 | Vượt thời gian chờ quản trị | `ValidatorTimelock` dùng hệ năm vai trò và điều kiện `block.timestamp >= commitTimestamp + delay` |

### Các đường mở rộng

| # | Giả thuyết | Lý do nguồn loại trong cấu hình đang xét |
|---|---|---|
| 9 | Vượt `GatewayTransactionFilterer` | Mainnet Era khi đó đặt `transactionFilterer = address(0)`, không dùng thành phần này |
| 10 | Đụng giá trị sentinel của precommitment | `_revertBatches` reset đúng và giá trị đánh dấu không trùng trong luồng đã kiểm tra |
| 11 | Giả thông điệp L2→L1 qua `sendToL1` | Ai cũng có thể gửi, nhưng L1 xác minh log có sender hệ thống `0x8008` |
| 12 | Sửa state diff qua Compressor | `publishCompressedBytecode` chỉ được gọi trong bối cảnh bootloader |
| 13 | Facet tự leo quyền admin | Quyền admin proxy thuộc governance; không có đường tự sửa facet được nguồn tìm thấy |
| 14 | Overflow tính phí | Mã được xem dùng SafeMath hoặc số học có kiểm tra; vẫn cần xét công thức và `unchecked` nếu nghiên cứu lại |
| 15 | Dùng giao dịch L2 không trả phí | `reservedDynamic` được xử lý và bootloader kiểm tra gas |
| 16 | Encode phía L1 khác decode phía L2 | Nguồn ghi đã so 10 cặp encode/decode và thấy khớp |
| 17 | Tranh chấp đăng ký token ở NTV | `_ensureTokenRegistered` có tính idempotent: đăng ký lại giữ cùng assetId |
| 18 | Asset ID đụng nhau | ID hash chainId, địa chỉ NTV và token; giả thuyết đụng hash không khả thi theo giả định mật mã, nhưng vẫn cần encoding không mơ hồ |
| 19 | Beacon proxy CREATE2 trùng địa chỉ | Địa chỉ ràng buộc deployer, salt và hash mã; nguồn không tìm thấy đường lợi dụng |
| 20 | Reentrancy xuyên hợp đồng | Các hợp đồng được xem có guard và theo CEI; cần hiểu đây là kết quả đọc luồng cụ thể, vì khóa riêng không tự chặn mọi chuỗi xuyên hợp đồng |
| 21 | Đụng địa chỉ khi alias L1/L2 | Cộng/trừ offset modulo `2^160` tạo ánh xạ một-một trong miền tương ứng |
| 22 | Selector facet xung đột | `DiamondCut` quản lý ánh xạ rõ và từ chối trường hợp trùng mà nguồn thử |
| 23 | Sửa priority tree để xử lý sai thứ tự | Có Merkle range proof và `unprocessedIndex` chỉ tiến lên |
| 24 | Di chuyển chain làm sai trạng thái | `forwardedBridgeMint` kiểm tra nhất quán và revert toàn bộ khi lệch |
| 25 | Replay rút tiền xuyên chain | `isWithdrawalFinalized[chainId][batch][index]` đánh dấu đúng phạm vi và chặn xử lý lặp |

## 4. Năm mẫu phòng vệ đáng học

### Cập nhật trạng thái trước lời gọi ngoài

Ví dụ nguồn trích từ `L1Nullifier` đánh dấu đã xử lý trước khi gọi sang vault:

```solidity
// L1Nullifier._finalizeDeposit, dòng 411 trong phiên bản được mô tả
isWithdrawalFinalized[chainId][l2BatchNumber][l2MessageIndex] = true; // Cập nhật trạng thái trước
// ... sau đó gọi ra ngoài tới NTV
```

Điểm cần học là xác định thứ tự effect/interaction, rồi kiểm tra thất bại có revert toàn giao dịch hay cần xử lý riêng. Nguồn nhận xét các đường deposit/claim/withdraw đã xem áp dụng nhất quán.

### Phía L2 tự kiểm tra quyền, không chỉ tin L1

Theo nguồn, `L2BaseToken.transferFromTo` đối chiếu ba bên gọi được phép; `L1Messenger.sendToL1` mở nhưng log được L1 xác minh; `SystemContext` bảo vệ các hàm thay đổi trạng thái bằng `onlyCallFromBootloader`. Nhiều lớp kiểm tra giúp một giả định sai ở phía gọi không tự lan thành quyền không giới hạn.

### Encoding có dấu hiệu phiên bản rõ

Nguồn nêu `LEGACY_ENCODING_VERSION = 0x00` và `NEW_ENCODING_VERSION = 0x01` ở byte đầu. Nếu mọi đường decode thực sự kiểm tra đúng byte này và phần còn lại, dữ liệu không bị nhầm format chỉ vì có độ dài tương tự. Byte khác nhau chỉ có tác dụng khi bên đọc không bỏ qua nó.

### Ranh giới bridge cũ/mới có xử lý riêng

Ba thế hệ cùng tồn tại: `L1ERC20Bridge` là wrapper cũ chuyển tới AssetRouter; `L1SharedBridge` được tích hợp vào AssetRouter/Nullifier; thế hệ đang xét gồm `L1AssetRouter` và `L1Nullifier`. Nguồn ghi ranh giới có kiểm tra phiên bản, decode try/catch và fallback, thay vì giả định mọi thông điệp có chung dạng.

### Đọc chất lượng bản sửa sau audit

Nguồn nói audit OpenZeppelin V29 có ba High và bản sửa đi vào kiến trúc, không chỉ thêm guard ở dòng bị báo. Vì vậy giả định “mã vừa sửa thường ít được audit” không giúp được trong trường hợp này. Khi nghiên cứu lại, phải xem diff và test thật, không đánh giá chỉ từ danh tiếng đơn vị audit.

## 5. Quyết định khi nào nên chuyển mục tiêu

Nguồn gợi ý dừng sau 1–2 ngày nếu tám hướng chính đều bị chặn, phiên bản đúng đã được audit kỹ và các lớp encoding/quyền/CEI nhất quán. Đây là cách quản lý nguồn lực, không phải ngưỡng chứng minh an toàn. Nhiều agent trả kết quả “không thấy lỗi” cũng có thể cùng bỏ sót một giả định; số lượng agent không thay thế độ phủ và chất lượng kiểm chứng.

Gợi ý “soft kill” của nguồn: với codebase hơn 500.000 dòng đã có audit OZ/ToB/Cyfrin đúng phiên bản, dự kiến có thể hơn 40 giờ mà chưa có finding; chỉ nên đầu tư nếu phần thưởng tối thiểu và chuyên môn phù hợp. Nguồn dùng mốc 50.000 USD, nhưng đây là tiêu chí chủ quan của tác giả, không phải quy tắc bắt buộc.

### Những hướng nguồn cho rằng vẫn đáng nghiên cứu

1. **Circuit ZK/Rust/RISC-V:** cần kỹ năng khác Solidity; nguồn dẫn khoản thưởng ChainLight 50.000 USD như một ví dụ lịch sử.
2. **Bootloader Yul:** nguồn ghi hơn 5.000 dòng và logic gas phức tạp; nhận xét “ít audit hơn” cần đối chiếu đúng bản.
3. **Mã mới V30 trở đi:** thay đổi mới có giả định mới để kiểm tra, không có nghĩa chắc chắn có lỗi.
4. **Lớp giả lập EVM:** `EvmGasManager` và khác biệt opcode/gas với hành vi mong đợi.
5. **Interop:** nguồn khi đó mô tả `L2InteropRootStorage` còn nhỏ và dự kiến bề mặt tăng khi ra mắt; đây là kỳ vọng theo thời điểm viết.

Bài học thực dụng: ghi rõ từng giả thuyết, bằng chứng bác bỏ và phần chưa xét. Chuyển hướng khi chi phí học/kiểm chứng không còn phù hợp, đồng thời giữ lại nhật ký để lần sau không lặp lại cùng công việc.

Đọc thêm: [Công cụ AI](08-ai-tools.md).
