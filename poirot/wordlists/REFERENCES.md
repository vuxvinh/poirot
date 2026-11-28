# Nguồn tham khảo về danh sách từ và payload

Các danh sách đi kèm trong thư mục này được giữ gọn để thuận tiện sử dụng. Khi cần kiểm tra rộng hơn hoặc tập trung vào một công nghệ cụ thể, có thể lấy thêm dữ liệu từ những bộ sưu tập bên dưới, chẳng hạn danh sách dành cho GraphQL, đám mây hoặc ứng dụng di động.

*Wordlist* là danh sách giá trị để công cụ thử lần lượt. *Payload* là đầu vào được thiết kế nhằm kiểm tra một hành vi hoặc một giả thuyết lỗi cụ thể. Chọn bộ phù hợp với tham số đầu vào của công cụ như ffuf; với nuclei, sử dụng mẫu kiểm tra và các nguồn dữ liệu mà mẫu đó hỗ trợ. Các con số quy mô dưới đây được giữ theo mô tả của tài liệu gốc.

## Những bộ danh sách lớn hơn

| Nguồn | Nội dung và mục đích sử dụng | Lệnh mẫu để lấy hoặc cài |
|---|---|---|
| `danielmiessler/SecLists` | Bộ tham khảo phổ biến, gồm danh sách phục vụ web, khám phá tài nguyên, mật khẩu, tên người dùng và payload. | `git clone https://github.com/danielmiessler/SecLists $HOME/SecLists` |
| `six2dez/OneListForAll` | Gộp nhiều nguồn thành một danh sách lớn để fuzzing web; tài liệu gốc mô tả khoảng 5 triệu mục, ví như bộ rockyou dành cho việc tìm đường dẫn web. | `git clone https://github.com/six2dez/OneListForAll` |
| `0xPugal/fuzz4bounty` | Bộ danh sách chọn lọc cho bug bounty, gồm tham số, tên miền phụ và thư mục. | `git clone https://github.com/0xPugal/fuzz4bounty` |
| `n0kovo/n0kovo_subdomains` | Danh sách tên miền phụ thu thập từ nhật ký minh bạch chứng chỉ SSL; tài liệu gốc nêu khoảng 3 triệu mục. | `git clone https://github.com/n0kovo/n0kovo_subdomains` |
| `BrownBearSec/SDTO-realworld-subdomains` | Danh sách tên miền phụ phục vụ nghiên cứu các trường hợp chiếm quyền tên miền phụ ngoài thực tế. | `git clone https://github.com/BrownBearSec/SDTO-realworld-subdomains` |
| `Bo0oM/fuzz.txt` | Tên tệp và đường dẫn có thể liên quan tới tài nguyên nhạy cảm hoặc nguy hiểm nếu bị công khai. | `curl -O https://raw.githubusercontent.com/Bo0oM/fuzz.txt/master/fuzz.txt` |
| `glitchedgitz/cook` | Công cụ tạo danh sách bằng cách kết hợp tiền tố, hậu tố và các mẫu đã biết. | `go install github.com/glitchedgitz/cook@latest` |
| `D4Vinci/CWFF` | Tạo danh sách riêng cho từng mục tiêu từ những từ xuất hiện trên chính các trang của mục tiêu đó. | `pipx install cwff` |
| `musana/fuzzuli` | Sinh danh sách tên tệp sao lưu dựa trên tên miền để kiểm tra các bản sao có thể bị lộ. | `go install github.com/musana/fuzzuli@latest` |

## Các bộ sưu tập payload

| Nguồn | Nội dung và mục đích sử dụng | Lệnh mẫu để lấy hoặc cài |
|---|---|---|
| `swisskyrepo/PayloadsAllTheThings` | Thư viện tham khảo về payload và cách kiểm tra việc vượt bộ lọc cho nhiều nhóm lỗ hổng. | `git clone https://github.com/swisskyrepo/PayloadsAllTheThings` |
| `ZephrFish/Wordlists` | Tập hợp danh sách payload cho XSS, XXE, chèn lệnh và duyệt vượt thư mục. | `git clone https://github.com/ZephrFish/Wordlists` |
| `thegsoinfosec/BurpSuite_payloads` | Các danh sách dùng với Burp Intruder, được tổng hợp từ PayloadsAllTheThings. | `git clone https://github.com/thegsoinfosec/BurpSuite_payloads` |
| `0xacb/recollapse` | Công cụ fuzzing hộp đen để kiểm tra sự khác biệt trong chuẩn hóa dữ liệu, biểu thức chính quy và xác minh đầu vào. | `pipx install recollapse` |

## Mẫu kiểm tra của nuclei

Nuclei có bộ mẫu cộng đồng riêng. Các nguồn sau giúp tìm mẫu kiểm tra, quy trình kết hợp công cụ và bằng chứng khai thác để tham khảo:

| Nguồn | Nội dung và mục đích sử dụng |
|---|---|
| `projectdiscovery/nuclei-templates` | Bộ mẫu cộng đồng mặc định; lệnh `nuclei -update-templates` dùng để cập nhật mẫu. |
| `0xKayala/NucleiFuzzer` | Kết hợp nuclei với ParamSpider để thu thập tham số rồi thực hiện lượt kiểm tra tương ứng. |
| `trickest/cve` | Tập hợp PoC cho các CVE; tài liệu gốc ghi nhận một số PoC có thể xuất hiện ở đây trước khi có mẫu nuclei tương ứng. |

## Cách bố trí thư mục tham khảo

```text
$HOME/wordlists/
  SecLists/          # Bộ danh sách tham khảo đầy đủ.
  OneListForAll/
  fuzz4bounty/
  PayloadsAllTheThings/
nuclei-templates/    # Theo bố trí mẫu trong nguồn, đây là nơi chứa các mẫu được cập nhật.
```

Đặt `WORDLIST_BASE=$HOME/wordlists` để các script có hỗ trợ biến này tìm được thư mục chứa danh sách. Khi một script yêu cầu đường dẫn tệp cụ thể, chọn đúng tệp trong bộ danh sách tương ứng và truyền theo cú pháp của script đó.
