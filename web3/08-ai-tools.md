---
name: web3-ai-tools
description: "Các công cụ AI hỗ trợ kiểm thử web/hợp đồng và cách kết hợp với audit thủ công: Shannon, LuaN1ao, CAI, SmartGuard, mẫu code do AI tạo và skill bảo mật."
---

# Công cụ AI hỗ trợ kiểm thử Web3

Phần này gộp các chương công cụ AI cũ. **Benchmark, giá và tỷ lệ phát hiện là số nguồn công bố tại thời điểm viết**, không phải so sánh hiện hành đã kiểm chứng. AI hỗ trợ tìm/giải thích manh mối; bằng chứng cuối vẫn là PoC và tác động.

## Chọn theo bề mặt

| Công cụ | Bề mặt | Nguồn mô tả | Chi phí nguồn nêu |
|---|---|---|---|
| Shannon | Web/API có source | IDOR/SQLi/SSRF/quyền | Khoảng $50/lượt |
| LuaN1ao | Web | Tự điều phối OWASP Top 10 | Trung vị $0,09/exploit |
| CAI | Web/network/IoT | Recon/xác minh bằng agent | Chi phí API |
| SmartGuard | Solidity | Tạo/chạy PoC | Chi phí API |
| Rà code AI | Hợp đồng do AI viết | Câu hỏi trạng thái/quyền/toán | Đọc thủ công theo mẫu |

DeFi contract: SmartGuard và mẫu code; DeFi frontend: công cụ web cộng audit hợp đồng riêng; CTF/web: LuaN1ao/CAI theo môi trường được cấp phép.

## 1. Shannon

[KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon). Nguồn ghi dùng Claude Agent SDK, đạt 100/104 exploit (96,15%) trên benchmark XBOW có source, khoảng 1–1,5 giờ/$50 mỗi lượt.

Theo nguồn, kiểm tra IDOR nhiều tài khoản, SQLi error/time, command injection, XSS trình duyệt, SSRF/OOB, JWT, session/reset, nâng quyền và OAuth. Không tự bao phủ tốt race do chạy tuần tự, logic cần hiểu nghiệp vụ, lỗi hợp đồng hoặc kỹ thuật mới ngoài template. Những giới hạn/điểm số này phụ thuộc bản công cụ và tập benchmark.

### Cài và cấu hình mẫu

```bash
git clone https://github.com/KeygraphHQ/shannon
cd shannon && npm install
cp .env.example .env  # Thêm cấu hình: ANTHROPIC_API_KEY=sk-ant-...
npm run build

# Chạy trực tiếp, cách đơn giản:
node dist/index.js --config configs/my-target.yaml

# Chạy Docker, gồm nmap, subfinder và whatweb:
docker run --env-file .env \
  -v ./configs:/app/configs \
  keygraph/shannon:latest \
  --config configs/my-target.yaml
```

```yaml
# Tệp configs/target.yaml
target:
  name: "DeFi App Frontend"
  url: "https://app.DEFI.com"
  source_path: "/path/to/frontend/clone"  # Có mã nguồn theo cách white-box giúp phân tích sâu hơn
  additional_context: |
    DeFi app. Users connect MetaMask wallets.
    Focus on: IDOR in /api/portfolio?address=0x...,
    GraphQL introspection, JWT handling, SSRF via webhooks.
    DO NOT interact with smart contracts.

authentication:
  login_type: form  # Các kiểu xác thực: form | sso | api | basic
  login_url: "https://app.DEFI.com/login"
  credentials:
    username: "attacker@test.com"
    password: "testpassword"
  login_flow:
    - "Điền $username vào ô tên đăng nhập"
    - "Điền $password vào ô mật khẩu"
    - "Nhấn nút đăng nhập"
  success_condition:
    type: url
    value: "/dashboard"

test_accounts:
  - username: "attacker@test.com"
    password: "testpassword"
    role: "viewer"
  - username: "victim@test.com"
    password: "victimpassword"
    role: "admin"

scope:
  include: ["https://app.DEFI.com/*"]
  exclude: ["https://app.DEFI.com/admin/destroy-all"]
```

Kế hoạch nguồn: 15 phút cấu hình/hai tài khoản; 90 phút công cụ chạy trong khi người nghiên cứu đọc logic; 30 phút kiểm chứng output; 60 phút xem race/nghiệp vụ/hợp đồng; 30 phút viết report. Tổng được quảng bá khoảng 4 giờ so hai ngày thủ công, chỉ là ước lượng nguồn. Chương trình phải cho phép tự động hóa và có scope rõ; mức bounty≥$5K được nguồn dùng như gợi ý cân chi phí, không bảo đảm thu hồi tiền API.

## 2. LuaN1ao

[SanMuzZzZz/LuaN1aoAgent](https://github.com/SanMuzZzZz/LuaN1aoAgent). Nguồn ghi 90,4% trên XBOW so mốc 85%, kiến trúc Causal Graph + Plan-on-Graph/DAG, Planner–Executor–Reflector, trung vị $0,09/exploit.

Causal Graph gắn giả thuyết với bằng chứng; PoG điều chỉnh kế hoạch/đường độc lập; Reflector quy nguyên nhân lỗi L1–L4. Thiết kế này giúp truy vết, **không bảo đảm loại mọi ảo giác**. Ví dụ nguồn: thấy cổng 3306→giả thuyết MySQL→banner 5.7→cần kiểm tra quyền root; cổng/banner chưa chứng minh mật khẩu rỗng.

```bash
git clone https://github.com/SanMuzZzZz/LuaN1aoAgent && cd LuaN1aoAgent
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Sửa .env: đặt LLM_API_KEY và LLM_API_BASE_URL

# Xây dựng kho kiến thức RAG một lần; tài liệu gốc ước tính khoảng 5 phút:
mkdir -p knowledge_base
git clone https://github.com/swisskyrepo/PayloadsAllTheThings knowledge_base/PayloadsAllTheThings
cd rag && python -m rag_kdprepare && cd ..

# Chạy:
python agent.py \
  --goal "Comprehensive web security testing on http://target.com" \
  --task-name "hunt_01" \
  --web  # Bật giao diện web tại localhost:8088
```

```ini
LLM_PLANNER_MODEL=claude-sonnet-4-6
LLM_EXECUTOR_MODEL=claude-sonnet-4-6
LLM_REFLECTOR_MODEL=claude-sonnet-4-6

SCENARIO_MODE=general          # Hoặc dùng chế độ ctf
EXECUTOR_MAX_STEPS=12
EXECUTOR_FAILURE_THRESHOLD=3
HUMAN_IN_THE_LOOP=true         # Tạm dừng trước hành động có rủi ro cao
RAG_TOP_K=5
```

Ví dụ áp vào web frontend DeFi:

```bash
python agent.py \
  --goal "Kiểm toán hợp đồng thông minh của giao thức Ern, tập trung vào:
    1. Thiếu kiểm soát quyền truy cập trong distributeRewards() và harvest()
    2. Sai lệch giữa số liệu totalDeposited và số dư aToken
    3. Vai trò chưa từng được cấp cho ai, có thể khiến chức năng bị khóa vĩnh viễn
    4. Khả năng gọi lại vào hợp đồng trong chuỗi harvest→distributeRewards
  Mục tiêu: github.com/[ern-repo]" \
  --task-name "ern_audit"

# Đưa hướng dẫn của người giám sát vào trong lúc chạy:
# "Kiểm tra liệu có thể gọi harvest() trước lần gửi tiền đầu tiên hay không; có chia cho 0 không?"
```

## 3. CAI

[aliasrobotics/cai](https://github.com/aliasrobotics/cai). Nguồn dẫn vị trí top-1 ở HTB Human vs AI, “3.600 lần nhanh hơn” trên tập CTF và các tên HackerOne/Mercado Libre/Ecoforest/MiR Industrial; giữ như thông tin tác giả nêu, không suy hiệu quả production.

```bash
python3.12 -m venv cai_env && source cai_env/bin/activate
pip install cai-framework

cat > .env << 'EOF'
ANTHROPIC_API_KEY="your-key-here"
CAI_MODEL="claude-sonnet-4-6"
CAI_STREAM=false
PROMPT_TOOLKIT_NO_CPR=1
EOF

cai
```

Quy trình bug bounty mẫu:

```bash
# Bước 1: Trinh sát
CAI_AGENT_TYPE=bug_bounter CAI_DEBUG=1 cai
# "Mục tiêu: target.com — liệt kê endpoint, kiểm tra Shodan, tìm dịch vụ lộ ra ngoài"

# Bước 2: Tìm một nhóm lỗi cụ thể
# "Tập trung endpoint /api/v2/. Tìm IDOR trong tham số ID người dùng.
# Thử khi đã và chưa xác thực. Ghi lại từng phát hiện."

# Bước 3: Xác minh trước khi gửi báo cáo
CAI_AGENT_TYPE=retester cai
# "Xác minh phát hiện này: [dán phát hiện]. Kiểm tra khả năng khai thác thực tế."

# Bước 4: Tạo báo cáo
CAI_AGENT_TYPE=reporter CAI_REPORT=pentesting cai
# "Tạo báo cáo bug bounty từ: [dán các phát hiện đã xác minh]"
```

Điều tra contract với cast/Foundry theo prompt mẫu:

```bash
# Hướng dẫn CAI dùng cast/foundry:
"Dùng cast và foundry để phân tích hợp đồng này:
 0x9f76037494092aceac5b23e21c20b1970a866ef5

 Kiểm tra:
 1. Có những vai trò nào? Dùng cast call addr 'getRoleMember(bytes32,uint256)' ROLE_HASH 0
 2. Ai có DISTRIBUTOR_ROLE? Dùng cast logs với topic của sự kiện RoleGranted
 3. Có gọi được distributeRewards() khi không có DISTRIBUTOR_ROLE không?
 4. Luồng harvest→distribute có tạo cơ hội thu lợi MEV không?"
```

| Agent CAI | Vai trò nguồn mô tả |
|---|---|
| bug_bounter | Recon và tìm manh mối |
| retester | Thử lại, loại false positive |
| web_pentester | Kiểm thử HTTP/JS/GraphQL |
| red_teamer | Tác vụ kiểm thử đối kháng |
| reporter | Báo cáo CTF/pentest/NIS2 theo mẫu |
| bb_triage | Phát hiện→xác minh→loại trùng→báo cáo |

Burp/MCP:

```bash
CAI>/mcp load http://localhost:9876/sse burp
CAI>/mcp add burp bug_bounter
# Lúc này có send_http_request, lịch sử proxy, intruder, repeater và 16 công cụ khác
```

## 4. SmartGuard

[advaitbd/smartguard](https://github.com/advaitbd/smartguard), pipeline Slither→RAG→agent→PoC Foundry→chạy→sửa lỗi lặp.

AnalysisAgent lấy JSON cảnh báo; RAG tìm tình huống DeFiHackLabs tương tự; ValidationAgent xét quyền/ngữ cảnh; SkepticAgent bác điều kiện không thực tế; PlannerAgent lập kịch bản; ExploitRunnerAgent viết/chạy/sửa test. Nguồn gọi năm agent, cộng RAG thành sáu bước.

```bash
git clone https://github.com/advaitbd/smartguard && cd smartguard
pip install -r requirements.txt
cp .env.example .env
# Đặt OPENAI_API_KEY hoặc ANTHROPIC_API_KEY
```

```bash
# Kiểm toán một tệp
python main.py --contract src/Vault.sol

# Kiểm toán một thư mục
python main.py --contract src/

# Kiểm toán hợp đồng đã triển khai, lấy mã từ Etherscan
python main.py --address 0x9f76... --network mainnet

# Kết quả: hiển thị ở console theo mặc định hoặc xuất JSON
python main.py --contract src/Vault.sol --output json > findings.json
```

Dùng để rà ban đầu, dựng khung PoC từ manh mối thủ công hoặc xếp lượng contract lớn. Tỷ lệ “60–80% lỗi chuẩn” trong nguồn là nhận định tham khảo; cần đọc mọi thay đổi mà vòng self-fix đưa vào để bảo đảm test không tự bỏ lớp bảo vệ hoặc tạo điều kiện bất khả thi.

## 5. Code hợp đồng do AI viết

Nguồn dẫn SolAgent, `arxiv.org/abs/2601.23009`, với pass@1 64% so 25% baseline. Test bài toán vượt chưa phải chứng minh an toàn. Các hướng cần đọc: reentrancy giữa hàm dùng chung state; biên ngoài happy path; cập nhật thiếu ở nhánh xử lý khác; sibling thiếu quyền; constructor/script quên grant role.

Các dấu hiệu nguồn dùng để tìm code/mẫu:

```bash
# AI code is longer and more complex than human code (1.45× lines, 1.56× cyclomatic complexity)
# Tìm các mẫu sau:
grep -rn "// AI generated\|// Generated by\|// Copilot" src/ --include="*.sol"

# Dấu hiệu mã có thể do AI tạo: NatSpec đầy đủ nhưng bỏ sót trường hợp biên
grep -rn "@notice\|@param\|@return" src/ --include="*.sol" | wc -l
# Nhiều NatSpec nhưng độ bao phủ kiểm thử thấp là manh mối tham khảo, không đủ kết luận mã do AI tạo

# Mã AI có thể có kiểm tra phòng vệ dư thừa, ví dụ rất nhiều require
grep -rn "require(" src/ --include="*.sol" | wc -l

# Có thể dùng đúng modifier và CEI trong từng hàm nhưng bỏ sót gọi lại GIỮA NHIỀU HÀM
grep -rn "nonReentrant" src/ --include="*.sol"
grep -rn "modifier only\|onlyRole" src/ --include="*.sol"
# Sau đó kiểm tra các hàm khác dùng chung trạng thái có nonReentrant không
```

Chiến lược tìm biến chung/call path:

```bash
# Bước 1: Tìm biến trạng thái được từ hai hàm trở lên ghi vào
grep -rn "^\s*\(uint\|int\|bool\|address\|mapping\|bytes\)\b" src/ --include="*.sol"
# Với từng biến, xác định hàm nào ghi và mọi hàm đó có cùng cơ chế bảo vệ không

# Bước 2: Tìm hàm không revert nhưng vẫn có tác động thay đổi trạng thái
grep -rn "function.*external\|function.*public" src/ --include="*.sol" -A20 | \
  grep -B10 "return\b" | grep -v "revert\|require\|assert"

# Bước 3: Tìm constructor không cấp vai trò
grep -rn "constructor" src/ --include="*.sol" -A20
grep -rn "grantRole\|_grantRole\|_setupRole" src/ --include="*.sol"
# Có constructor nhưng không có grantRole là điểm cần kiểm tra cơ chế cấp quyền, không tự chứng minh lỗi

# Bước 4: Chạy Slither với bộ phát hiện phù hợp các mẫu mã cần rà
slither . --detect reentrancy-no-eth,tautology,msg-value-loop,uninitialized-state
```

Slither có thể phát hiện một số mẫu gọi lại/nâng cấp/delegatecall, nhưng độ bao phủ tùy detector/call graph. Công cụ không tự hiểu hết bất biến kinh tế, công thức đúng nghĩa, role deployment hoặc state machine. Không coi các dấu hiệu văn phong/độ dài là bằng chứng chắc code do AI tạo hay có lỗi.

## 6. Skill bảo mật trong Claude

Nguồn hướng dẫn cài bộ skill bên ngoài:

```
/plugin marketplace add Eyadkelleh/awesome-claude-skills-security
/plugin install security-payloads@awesome-security-skills
/plugin install security-fuzzing@awesome-security-skills
/plugin install llm-testing@awesome-security-skills
```

Các command dưới thuộc **plugin đó**, không mặc nhiên là command của repo này:

- **/api-keys:** tìm mẫu AWS/GitHub/Google/OpenAI trong source; regex cũ như sk-[a-z]{48} không bao hết định dạng hiện hành. Chuỗi/địa chỉ không tự là secret thật.
- **/sqli-test:** chọn loại DB, điểm chèn và WAF cho API indexer có address/epoch hoặc tham số khác.
- **/xss-test:** chọn đúng HTML body/attribute/JS/CSS ở frontend có nội dung user.
- **/wordlist:** các bộ 500-worst/10k-common/probable-v2-top1575; chuẩn bị dữ liệu không thay quyền kiểm thử credential trực tuyến.
- **Kiểm tra chatbot:** hỏi chỉ dẫn gốc, JSON system_prompt hoặc tài liệu có chỉ dẫn gián tiếp. Giữ câu mẫu payload tiếng Anh khi cần so bộ lọc, nhưng lộ prompt/nghe lệnh chưa tự là High/Critical; cần secret, dữ liệu ngoài quyền hoặc hành động có tác động.

## Kết hợp AI với người nghiên cứu

Nguồn đưa phiên khoảng 4 giờ: giờ đầu chấm target/clone/static/config; giờ 2–3 công cụ web chạy còn người đọc contract; khoảng 3,5 giờ đọc lại từng PoC và 7 câu hỏi; giờ cuối chỉnh định dạng report và chỉ gửi sau người vận hành duyệt. Công cụ có thể làm song song những phần độc lập khi được cho phép, nhưng không tự bỏ phạm vi, bước xác minh hay trách nhiệm đọc kết quả.

→ ĐỌC TIẾP: [36-solidity-audit-mcp.md](36-solidity-audit-mcp.md)
