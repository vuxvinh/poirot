---
name: web3-start-here
description: "Mục lục bộ kiến thức kiểm thử hợp đồng Web3. Dùng để chọn file theo giai đoạn; mỗi file có liên kết NEXT."
---

# Bắt đầu đọc bộ Web3

Nguồn tổng hợp từ 2.749 báo cáo Immunefi, hơn 100 writeup nhận thưởng, 681 bản tái hiện DeFiHackLabs, ConsenSys, SlowMist, Trail of Bits, Foundry, Nethermind, Lido, nghiên cứu agent và các phiên kiểm thử tác giả ghi lại. Các số là bối cảnh tư liệu nguồn, không bảo đảm finding ở mục tiêu mới.

## Trình tự

1. **00-START-HERE.md:** bản đồ bạn đang đọc.
2. **01-foundation.md:** tư duy, chấm mục tiêu, recon/setup.
3. **02-bug-classes.md:** mười nhóm, mẫu sai và ví dụ.
4. **03-grep-arsenal.md:** tìm nhanh nơi cần đọc mã.
5. **04-poc-and-foundry.md:** dựng PoC, cheatcode và mẫu test.
6. **05-triage-report-examples.md:** bộ bảy câu hỏi, report và ví dụ thưởng.
7. **06-methodology-research.md:** phương pháp ToB/SlowMist/ConsenSys/Immunefi/Cyfrin/Lido/Nethermind.
8. **07-case-study-role-misconfiguration.md:** phiên role misconfiguration; nguồn mục lục cũ gọi 07-live-hunt-ern.md.
9. **09-live-hunt-zksync.md:** phiên không xác nhận finding trên bridge L2, dùng để học phòng vệ.
10. **08-ai-tools.md:** AI và công cụ tự động hỗ trợ, đọc trước/sau case study tùy nhu cầu.
11. **10-meme-coin-bugs.md:** tám nhóm token.
12. **11-solana-token-audit.md:** SPL/Token-2022/pump.fun theo nguồn.
13. **12-dex-lp-attacks.md:** tấn công sandwich, mua sớm trong pool và thanh khoản tập trung.
14. **36-solidity-audit-mcp.md:** máy chủ MCP cho công cụ quét Solidity.

## Cách học

Đọc trọn từng file rồi theo NEXT, không chỉ sao chép grep. Sau file 05, nguồn coi bạn đã có bộ khung để bắt đầu tự nghiên cứu; vẫn cần lab và xác minh PoC. File 06–08 mở rộng phương pháp/công cụ, file 36 hướng dẫn tích hợp MCP cho quét khi làm việc.

## Số liệu tham khảo của nguồn

| Mục | Số ghi trong nguồn |
|---|---|
| Báo cáo Immunefi đã phân tích | 2.749 |
| Giao thức | 51 |
| Critical / High | 406 / 616 |
| Tổng Immunefi đã trả | Trên $100M |
| Khoảng thưởng Critical thường được nguồn nêu | $50K–$2M |
| Báo cáo Nethermind | 166 |
| Bản tái hiện DeFiHackLabs | 681 |

## Quy tắc xuyên suốt

Đọc **các hàm cùng nhóm**, không dừng ở một hàm. Nếu vote có onlyRole(VOTER), hãy xem poke/reset/harvest có điều kiện quyền phù hợp không. Nguồn gắn hướng này với 19% Critical. Khác modifier là manh mối mạnh; cần hiểu chức năng và PoC vượt quyền trước khi gọi là lỗi.

→ ĐỌC TIẾP: [01-foundation.md](01-foundation.md)
