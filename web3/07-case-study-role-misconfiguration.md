---
name: web3-case-study-role-misconfig
description: "Case study cấu hình vai trò trong giao thức gom lợi nhuận: đọc kiến trúc, lần lượt kiểm tra 10 nhóm lỗi, phân tích vai trò chưa được cấp và harvest quá nhỏ, rồi xây PoC/báo cáo với điều kiện xác minh rõ ràng."
---

# Case study: vai trò chưa được cấp trong giao thức gom lợi nhuận

Tài liệu dùng một mục tiêu đã ẩn danh để minh họa cách áp dụng mười nhóm lỗi vào cùng một hệ thống. Trọng tâm là `DISTRIBUTOR_ROLE` được định nghĩa nhưng có thể chưa cấp cho ai, và tình huống harvest quá nhỏ. Đây là case study và mẫu kiểm chứng của nguồn, không phải kết quả kiểm tra triển khai được thực hiện trong lần dịch.

Nguồn gắn nhãn Critical/Medium và khoảng thưởng 10.000–50.000 USD ngay đầu chương. Cần đọc phần xác minh trước khi dùng các nhãn này: không có người giữ role chưa đủ chứng minh tiền khóa vĩnh viễn, và lợi nhuận bị chặn khác với mất vốn gốc.

## 1. Hồ sơ mục tiêu

| Thuộc tính | Bối cảnh nguồn đưa ra |
|---|---|
| Mô hình | Stablecoin → giao thức cho vay → thu lợi nhuận → đổi trên DEX → token thưởng |
| Thưởng tối đa | 50.000 USD cho Critical |
| TVL | Dưới 100.000 USD lúc nghiên cứu |
| Hợp đồng chính | `Vault.sol`, `RewardsDistributor.sol` |
| Tuổi chương trình | Khoảng 5 ngày |
| Audit trước | Đơn vị A: 16 finding; đơn vị B: 18 finding, nguồn ghi đều được chấp nhận rủi ro |

Bảng chấm điểm của nguồn cộng 2 điểm thưởng tối đa, 1 toán học tùy biến, 1 mã mới, 1 có audit cũ, 1 source công khai và 2 chương trình mới: tổng **8 điểm**, được nguồn ghi là 8/10 và chọn để nghiên cứu. Chương trình mới có thể ít cạnh tranh hơn nhưng không bảo đảm vậy; audit đã chấp nhận rủi ro cũng không mặc nhiên biến những lỗi đó thành bounty mới.

## 2. Luồng tiền và trạng thái

Khi người dùng gọi `deposit(amount)`, vault ghi tăng `deposits[user]` và `totalDeposited`, lưu `depositTimestamp[user]`, nhận stablecoin rồi supply vào giao thức cho vay. Vault giữ token sinh lãi; số dư token này tăng theo lợi nhuận.

Đến kỳ `_performHarvest()`, vault so số dư token sinh lãi với tổng tiền gốc và ngưỡng dust, rút phần được coi là lãi, đổi stablecoin sang token thưởng bằng `dex.exactInputSingle` rồi chuyển tới `RewardsDistributor.distribute`. Distributor cập nhật chỉ số thưởng chung và dùng `claimFor(user)` để trả phần người dùng được nhận. “Ai được gọi claimFor” chính là điều cần đối chiếu với vai trò đã cấp.

Khi rút tiền, `withdraw(amount)` áp phí nếu `block.timestamp < depositTimestamp[user] + LOCK_PERIOD`, ví dụ 0,5%, rồi rút stablecoin từ giao thức cho vay. Hãy kiểm tra phí và địa chỉ nhận theo mã thật, vì sơ đồ là mô tả giản lược.

| Biến | Ý nghĩa |
|---|---|
| `deposits[user]` | Tiền gốc stablecoin của người dùng |
| `totalDeposited` | Tổng tiền gốc |
| `depositTimestamp[user]` | Lần gửi gần nhất, có thể ảnh hưởng thời gian chịu phí |
| `cumulativeRewardPerShare` | Chỉ số thưởng tích lũy trên mỗi đơn vị quyền sở hữu |
| `lastClaimedReward[user]` | Mốc chỉ số thưởng đã quyết toán cho người dùng |

## 3. Kiểm tra lỗi đã biết trước khi tìm lỗi mới

Theo nguồn, audit A gồm các mục sự kiện, gas, quyền owner/pause, cách dùng guard và nguồn giá đơn. Audit B có:

- `HAL-01`: owner được thay `withdrawFee` — rủi ro quyền quản trị.
- `HAL-05`: nạp thêm tiền đặt lại `depositTimestamp`, kéo dài thời gian chịu khóa/phí của khoản cũ.
- `HAL-08`: thiếu kiểm tra role distributor đã được thiết lập.
- Các mục gas và sự kiện khác.

Nguồn coi khác biệt giữa “chưa kiểm tra role được thiết lập” và “triển khai thật không có role holder” là cơ hội tìm phát hiện mới. Cần đối chiếu nội dung `HAL-08`: nếu cùng nguyên nhân và hậu quả đã biết, trạng thái live chỉ củng cố lỗi cũ chứ không tự thành lỗi mới. Chỉ báo cáo mới khi có phần tác động/đường lỗi mới được chương trình chấp nhận.

## 4. Lần lượt kiểm tra mười nhóm lỗi

### 1) Sổ sách — phần dư một đơn vị và harvest quá nhỏ

Nguồn chỉ ra phép trừ cứng:

```solidity
// Trong _performHarvest():
harvestAmount = aToken.balanceOf(address(this)) - totalDeposited - 1; // Để kẹt lại 1 wei
```

Một đơn vị nhỏ nhất có thể không được rút/phân phối trong mỗi lần harvest. Hãy kiểm tra phần dư có được tính lại ở lần sau không, có đường thu hồi không và tổng thiệt hại thực tế. Nguồn xếp Low/Info; không nên nói không có mất mát người dùng nếu chưa xác định ai sở hữu phần dư.

Với **dust harvest**, kịch bản nguồn đề xuất là lợi nhuận rất nhỏ → swap đầu ra bằng 0 → `distribute(0)` revert → harvest thất bại. Để xác nhận cần chứng minh:

1. Ngưỡng harvest cho phép lượng nhỏ này đi qua.
2. DEX thật sự trả 0 ở đường swap đó, thay vì revert trước.
3. Distributor không nhận 0 hoặc cập nhật chỉ số sai.
4. Sau khi giao dịch thất bại, trạng thái có tiếp tục chặn các lần harvest sau không.
5. Có thể chờ lãi tăng, chỉnh tham số hoặc dùng thao tác khôi phục nào không.

Giao dịch revert thường hoàn tác thay đổi trạng thái; không được suy ra “khóa vĩnh viễn” chỉ từ một lần revert. Nguồn gợi ý Medium cho lỗi này, nhưng mức cuối phải theo hậu quả và khả năng khôi phục đã chứng minh.

### 2) Phân quyền — vai trò distributor chưa có người giữ

```solidity
// Trong RewardsDistributor.sol
bytes32 public constant DISTRIBUTOR_ROLE = keccak256("DISTRIBUTOR_ROLE");

function claimFor(address user) external {
    require(hasRole(DISTRIBUTOR_ROLE, msg.sender), "Not distributor");
    // ... phân phối rewardToken cho người dùng
}
```

Nếu `claimFor()` là đường duy nhất trả thưởng và không ai có role cần thiết, lời gọi sẽ thất bại. Tuy nhiên cần kiểm tra cả `grantRole` được kế thừa, admin của role, script triển khai, initializer, setter và các đường claim khác. Một admin vẫn có thể cấp role thì “chưa được cấp” là lỗi cấu hình có thể phục hồi, chưa đủ kết luận thưởng bị khóa vĩnh viễn.

Lệnh mẫu nguồn dùng để đọc số thành viên và sự kiện:

```bash
# Kiểm tra có địa chỉ nào mang DISTRIBUTOR_ROLE không; thay bằng địa chỉ thực tế
cast call <REWARDS_DISTRIBUTOR_ADDR> \
  "getRoleMemberCount(bytes32)(uint256)" \
  "$(cast keccak 'DISTRIBUTOR_ROLE')"
# Kết quả 0 gợi ý không có thành viên; cần đối chiếu cơ chế cấp quyền của triển khai

# Cách khác: Etherscan → Events → lọc RoleGranted
# Nếu không có sự kiện RoleGranted cho mã băm DISTRIBUTOR_ROLE, tiếp tục xác minh vai trò có từng được cấp theo cách khác không
```

`getRoleMemberCount` chỉ có trên giao diện hỗ trợ liệt kê vai trò, chẳng hạn AccessControlEnumerable; AccessControl thường không có hàm này. Nếu không hỗ trợ, cần đối chiếu sự kiện đầy đủ và `hasRole` cho các địa chỉ liên quan. Không thấy sự kiện trong một lượt truy vấn chưa chắc là không có grant: phải xét block triển khai, proxy, lịch sử và giới hạn dữ liệu RPC.

Nguồn chấm 3 × 3 × 3 = 27 và gọi Critical nếu đã harvest, High nếu chưa. Việc đã có thưởng trong distributor chỉ làm rõ tài sản đang bị ảnh hưởng; mức độ còn tùy loại tài sản (lợi nhuận hay vốn), quyền khôi phục, thời gian và quy định. Không dùng sự kiện harvest một mình để chọn Critical.

### 3) Nhánh xử lý thiếu — đã biết

`deposit()` đặt lại timestamp cho toàn bộ khoản gửi khi nạp thêm, như `HAL-05`. Nếu chương trình đã chấp nhận đúng hành vi này thì không gửi lại cùng phát hiện. Có thể kiểm tra liệu đường mới tạo thêm tác động chưa được ghi nhận không.

### 4) Điều kiện biên — nguồn chưa tìm thấy vấn đề

Nguồn nhận xét các dấu `>=`, `<` trong hai hợp đồng phù hợp. Đây là kết luận trong phạm vi đã đọc, không phải chứng minh mọi trường hợp biên an toàn; test đúng mốc vẫn cần nếu một giả thuyết mới xuất hiện.

### 5) Nguồn giá — không có đường định giá tài sản bảo đảm

Theo kiến trúc nguồn, không có cho vay/thanh lý dựa trên giá DEX; swap chủ yếu đổi lợi nhuận sang token thưởng. Vì vậy đường “giá sai → vay quá mức” không áp dụng. Tuy nhiên slippage/sandwich vẫn có thể gây mất giá trị thật; mức hợp lệ phụ thuộc cơ chế và phạm vi, không mặc định chỉ là vấn đề hiệu suất.

### 6) ERC4626 — không áp dụng biến thể chuẩn này

Vault dùng sổ tiền gốc 1:1 qua `deposits[user]`, không có giá share và không cho chuyển quyền giữa người dùng. Kịch bản người gửi đầu tiên thao túng tỷ giá ERC4626 không phù hợp với mô hình được mô tả. Các lỗi số học/sổ sách tùy biến khác vẫn có thể có.

### 7) Reentrancy — chưa có PoC khả thi

Nguồn ghi tăng số gửi trước `supply()` và giảm trước `withdraw()`, phù hợp CEI. Thiếu `nonReentrant` một mình không đủ báo lỗi. Nếu muốn theo hướng này, phải kiểm tra toàn bộ biến dùng chung, các callback và hàm khác có thể quan sát trạng thái dở; CEI ở hai dòng riêng chưa tự chứng minh toàn hệ thống an toàn.

### 8) Flash loan — đường pha loãng thưởng không có lãi theo nguồn

Nguồn thử giả thuyết gửi → hưởng harvest → rút và kết luận tiền thưởng thêm bằng 0 trong khi vẫn chịu phí rút. Cần tính từ trạng thái và công thức thật với vốn ví dụ 1 triệu USD, phí vay, phí rút và gas. Kết luận này chỉ loại chuỗi đã tính, không loại mọi cách dùng flash loan.

### 9) Replay chữ ký — không áp dụng

Nguồn không thấy hàm ký ngoài chuỗi, EIP-2612 permit hay meta-transaction. Khi không có cơ chế đó, không tiếp tục tìm replay trong phần hợp đồng này.

### 10) Proxy/nâng cấp — không áp dụng

Theo hồ sơ mục tiêu, hai hợp đồng không dùng proxy nâng cấp. Các lỗi riêng về storage giữa các phiên bản proxy không phù hợp ở đây.

## 5. Hai phát hiện nguồn đề xuất gửi

**Vai trò chưa cấp:** mô tả rõ role nào, ai đáng lẽ được cấp, đường nào cần role, tài sản đã ở distributor bao nhiêu và vì sao không thể claim/khôi phục. Chỉ dùng tiêu đề “khóa vĩnh viễn” sau khi đã loại được mọi đường cấp quyền/cứu tiền. Mức Critical/High trong nguồn là đề xuất cần thẩm định lại.

**Dust harvest:** đưa lượng đầu vào làm tròn về 0, các lời gọi chính xác, kết quả qua nhiều lần harvest và điều kiện phục hồi. Đừng đổi “có thể revert” thành “mọi harvest về sau chắc chắn hỏng”.

Nguồn khuyên không gửi lại phần dust nhỏ mang tính thông tin, timestamp đã được accepted, thiếu modifier khi chưa có đường khai thác, quyền admin theo thiết kế và các finding đã biết. Quy tắc chương trình cụ thể vẫn là căn cứ cuối.

## 6. Mẫu PoC cho vai trò chưa được cấp

Mã gốc được giữ dưới đây để thấy cấu trúc test. **Đây là template chưa chạy được ngay:** `0xYOUR_TARGET_ADDRESS` phải thay bằng địa chỉ hợp lệ, RPC cần thiết lập và giao diện cần đúng hợp đồng. Nên cố định block fork để người khác tái hiện cùng trạng thái.

```solidity
// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;
import "forge-std/Test.sol";
import "forge-std/console.sol";

interface IRewardsDistributor {
    function DISTRIBUTOR_ROLE() external view returns (bytes32);
    function hasRole(bytes32 role, address account) external view returns (bool);
    function getRoleMemberCount(bytes32 role) external view returns (uint256);
    function claimFor(address user) external;
}

contract RoleNeverGrantedTest is Test {
    // Thay bằng địa chỉ hợp đồng đã triển khai của mục tiêu
    address constant REWARDS_DISTRIBUTOR = address(0xYOUR_TARGET_ADDRESS);

    IRewardsDistributor distributor;

    function setUp() public {
        // Tạo bản fork tại block hiện tại
        vm.createSelectFork(vm.envString("MAINNET_RPC_URL"));
        distributor = IRewardsDistributor(REWARDS_DISTRIBUTOR);
    }

    function testDistributorRoleNeverGranted() public {
        bytes32 DISTRIBUTOR_ROLE = distributor.DISTRIBUTOR_ROLE();

        uint256 memberCount = distributor.getRoleMemberCount(DISTRIBUTOR_ROLE);
        console.log("Addresses with DISTRIBUTOR_ROLE:", memberCount);

        // Kiểm tra số lượng thành viên có bằng 0, khiến không ai gọi được claimFor() theo cơ chế vai trò này
        assertEq(memberCount, 0, "DISTRIBUTOR_ROLE has 0 members (confirmed bug)");

        // Xác minh claimFor() revert với người dùng không có vai trò
        address testUser = address(0x1234);
        vm.expectRevert(); // Thông báo lỗi dự kiến: AccessControl: account does not have role
        distributor.claimFor(testUser);

        console.log("CONFIRMED: claimFor() reverts for all users.");
        console.log("All rewards permanently locked.");
    }
}
```

```bash
forge test --match-test testDistributorRoleNeverGranted -vvvv \
  --fork-url $MAINNET_RPC_URL
```

Mẫu kiểm tra role count bằng 0 và một lời gọi claim bị revert. Nó chưa tự chứng minh “mọi người đều không gọi được” hoặc “không thể phục hồi vĩnh viễn”. Cần bổ sung kiểm tra role admin, grant, alternate claim, token balance và quyền thu hồi. Chỉ log dòng “CONFIRMED” trong mã không biến kết luận đó thành bằng chứng.

Đầu ra kỳ vọng của nguồn là: số địa chỉ có role bằng 0, claim bị revert và test PASS. Đây là mô tả kết quả mong đợi, không phải log thực thi từ bản dịch.

## 7. Khung báo cáo đã diễn giải

**Tiêu đề:** Thiếu cấp `DISTRIBUTOR_ROLE` khiến đường nhận thưởng qua `claimFor()` không hoạt động trong cấu hình triển khai đang xét.

**Mô tả:** `RewardsDistributor.sol` khai báo role và yêu cầu role đó để gọi claim. Chỉ ra nơi triển khai đáng lẽ cấp quyền nhưng không có, cùng dữ liệu on-chain xác nhận địa chỉ dự kiến chưa được cấp. Nêu rõ admin còn khả năng cấp role hay không.

**Nguyên nhân:** thiếu bước `grantRole(DISTRIBUTOR_ROLE, vaultContract)` trong quy trình phù hợp, nếu thiết kế xác định vault là bên phải gọi. Không đoán địa chỉ nhận role chỉ từ tên biến.

**Tác động:** vault vẫn đưa token thưởng vào distributor sau harvest nhưng người dùng không nhận được qua đường claim này. Ghi lượng token, người bị ảnh hưởng, thời gian và khả năng khôi phục; phân biệt lợi nhuận với vốn gốc. Chỉ chọn nhóm đóng băng vĩnh viễn nếu thực sự không có đường phục hồi.

**PoC:** đính kèm bản đã thay địa chỉ, cố định block và bổ sung assertion chứng minh tài sản/đường quyền, không chỉ dùng template chưa sửa.

**Sửa:** cấp role cho địa chỉ đúng trong constructor/initializer/script triển khai, hoặc có setter chỉ admin với kiểm tra phù hợp nếu thiết kế cần thay đổi bên phân phối. Với deployment không nâng cấp, thêm constructor trong mã nguồn mới không sửa được trạng thái hợp đồng cũ; phải nêu cách xử lý bản đang chạy.

## 8. Áp dụng lại bảy câu hỏi kiểm chứng

| Câu hỏi | Vai trò chưa cấp | Dust harvest |
|---|---|---|
| Xảy ra ngay được không? | Cần xác nhận tiền và trạng thái role thực tế | Cần tạo được lượng nhỏ qua mọi ngưỡng |
| Tác động trong phạm vi? | Phân biệt khóa thưởng/vốn và khả năng phục hồi | Chứng minh mức gián đoạn được chấp nhận |
| Đúng hợp đồng trong phạm vi? | Đối chiếu địa chỉ distributor | Đối chiếu vault/đường swap |
| Cần admin làm sai không? | Xem thiếu bước deployment hay cấu hình chưa hoàn tất | Công khai điều kiện cấu hình |
| Đã được biết chưa? | Đối chiếu kỹ `HAL-08` | Đối chiếu audit và known issues |
| Chi phí/điều kiện khả thi? | Có thể là thất bại thụ động, không cần tấn công | Tính gas, lượng dust và thời gian lãi tăng |
| Đã công khai chưa? | Kiểm tra lịch sử công bố | Kiểm tra lịch sử công bố |

Nguồn đánh dấu cả hai là “SUBMIT”. Cách dùng có ích hơn là coi bảng này thành công việc phải hoàn tất trước khi đưa ra kết luận đó.

## 9. Tìm cùng mẫu ở mục tiêu khác

Đối chiếu mọi `bytes32 public constant *_ROLE` với nơi cấp quyền, kể cả `_grantRole`, hàm kế thừa và bước deployment ngoài constructor. Số role nhiều hơn số dòng grant chỉ là dấu hiệu cần xem tiếp, không phải chứng minh thiếu quyền.

```bash
# Tìm mọi định nghĩa vai trò
grep -r "bytes32 public constant.*ROLE" ./src/

# Kiểm tra mỗi vai trò có được cấp bằng grantRole hoặc cơ chế tương ứng không
grep -r "grantRole" ./src/

# Nếu số vai trò nhiều hơn số lệnh grantRole, rà từng trường hợp thiếu cấp quyền
```

Ưu tiên đọc mối liên hệ giữa vault và hợp đồng riêng như `RewardsDistributor`, `FeeDistributor`, `YieldDistributor` hoặc `Distributor`; quy trình nhiều bước dễ bỏ sót cấu hình. Luôn hỏi “ai phải được cấp, ai hiện giữ role, ai có thể cấp lại và tài sản nào bị ảnh hưởng?”.

Tiếp theo: [Công cụ AI hỗ trợ nghiên cứu](08-ai-tools.md).
