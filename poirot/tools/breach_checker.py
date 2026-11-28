#!/usr/bin/env python3
"""Tra tần suất xuất hiện mật khẩu qua HIBP theo cơ chế k-anonymity.

Đọc wordlist, băm từng mật khẩu bằng SHA-1 và chỉ gửi năm ký tự đầu tới API /range/ của HaveIBeenPwned. Ghép hậu tố trả về để lấy số lần xuất hiện rồi ghi danh sách đã xếp hạng. Không gửi trực tiếp toàn bộ mật khẩu hoặc toàn bộ hash.

Nguồn dùng số lần xuất hiện để phân nhóm: trên một triệu là rất phổ biến; 1–1.000 là từng xuất hiện nhưng ít phổ biến hơn; 0 là chưa thấy trong dữ liệu được tra, không chứng minh mật khẩu chưa từng bị lộ. Đây là cách ưu tiên của công cụ, không chứng minh nhân viên mục tiêu sử dụng mật khẩu đó.

Cách dùng:
  tools/breach_checker.py <wordlist.txt>
  tools/breach_checker.py <wordlist.txt> -o ranked.txt --with-counts
  tools/breach_checker.py <wordlist.txt> --min-count 1 --max-count 1000000
  tools/breach_checker.py <wordlist.txt> --limit 5000
"""
from __future__ import annotations
import argparse
import hashlib
import random
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

API_URL = "https://api.pwnedpasswords.com/range/{}"
USER_AGENT = "poirot/breach_checker"


def sha1_prefix_suffix(password: str) -> tuple[str, str]:
    """Trả tiền tố năm ký tự và hậu tố 35 ký tự của SHA-1 dạng chữ hoa."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def query_range(prefix: str, retries: int = 3) -> dict[str, int]:
    """Gọi HIBP /range/{prefix}, trả dict hậu tố → số lần xuất hiện.
    
    Dùng Add-Padding để phản hồi có thêm mục giả, hạn chế việc suy đoán kết quả thật từ kích thước phản hồi.
    """
    req = urllib.request.Request(
        API_URL.format(prefix),
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    )
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                body = resp.read().decode("utf-8")
            return {
                suffix: int(count)
                for line in body.splitlines()
                if ":" in line
                for suffix, count in [line.strip().split(":", 1)]
                if int(count) > 0  # Bỏ mục giả dùng để padding có count=0.
            }
        except urllib.error.HTTPError as e:
            if e.code == 429:  # API đang giới hạn tốc độ.
                time.sleep(2 ** attempt)
                continue
            raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == retries - 1:
                raise
            time.sleep(2 ** attempt)
    return {}


def check_batch(passwords: list[str], concurrent: int) -> dict[str, int]:
    """Tra danh sách mật khẩu và trả dict mật khẩu → count.
    
    Gộp theo tiền tố SHA-1 để giảm số request. Tiền tố năm ký tự hex có 1.048.576 giá trị; các ước lượng tỷ lệ trùng trong chú thích nguồn chỉ mang tính xấp xỉ, số request thực phụ thuộc wordlist.
    """
    prefix_groups: dict[str, list[tuple[str, str]]] = {}
    for pwd in passwords:
        prefix, suffix = sha1_prefix_suffix(pwd)
        prefix_groups.setdefault(prefix, []).append((pwd, suffix))

    results: dict[str, int] = {}
    completed = 0
    total = len(prefix_groups)
    start = time.time()

    with ThreadPoolExecutor(max_workers=concurrent) as executor:
        futures = {executor.submit(query_range, p): p for p in prefix_groups}
        for future in as_completed(futures):
            prefix = futures[future]
            completed += 1
            try:
                bucket = future.result()
                for pwd, suffix in prefix_groups[prefix]:
                    results[pwd] = bucket.get(suffix, 0)
            except Exception as e:
                # Đánh dấu kết quả chưa biết bằng -1 để có thể lọc hoặc xem lại.
                print(
                    f"\r    [!] Prefix {prefix} failed ({type(e).__name__}): {e}",
                    file=sys.stderr,
                    flush=True,
                )
                for pwd, _ in prefix_groups[prefix]:
                    results[pwd] = -1

            if completed % 500 == 0 or completed == total:
                elapsed = time.time() - start
                rate = completed / elapsed if elapsed > 0 else 0
                eta = (total - completed) / rate if rate > 0 else 0
                print(
                    f"\r    [*] {completed:,}/{total:,} prefixes "
                    f"({rate:.0f}/s, ETA {eta:.0f}s)",
                    end="",
                    file=sys.stderr,
                    flush=True,
                )

    print("", file=sys.stderr)
    return results


def main() -> int:
    p = argparse.ArgumentParser(
        description="HIBP k-anonymity breach checker for password wordlists",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("wordlist", type=Path, help="Input wordlist (one password per line)")
    p.add_argument("-o", "--output", type=Path,
                   help="Output ranked file (default: <input>-ranked.txt)")
    p.add_argument("--min-count", type=int, default=0,
                   help="Keep passwords with breach count >= N (default: 0 = keep all)")
    p.add_argument("--max-count", type=int, default=None,
                   help="Keep passwords with breach count <= N (e.g. 1000000 drops generic)")
    p.add_argument("--concurrent", type=int, default=20,
                   help="Parallel HIBP requests (default: 20; HIBP allows ~25/sec)")
    p.add_argument("--limit", type=int, default=None,
                   help="Process only first N unique passwords (testing/preview)")
    p.add_argument("--shuffle", action="store_true",
                   help="Shuffle wordlist before --limit (avoids ASCII-sort bias on samples)")
    p.add_argument("--seed", type=int, default=None,
                   help="Seed for --shuffle (default: non-deterministic)")
    p.add_argument("--with-counts", action="store_true",
                   help="Also write <output>-counts.tsv with breach counts")
    args = p.parse_args()

    if not args.wordlist.is_file():
        print(f"[-] Wordlist not found: {args.wordlist}", file=sys.stderr)
        return 1

    output = args.output or args.wordlist.with_name(args.wordlist.stem + "-ranked.txt")

    with args.wordlist.open() as f:
        passwords = list(dict.fromkeys(
            line.strip() for line in f if line.strip()
        ))

    if args.shuffle:
        rng = random.Random(args.seed)
        rng.shuffle(passwords)

    if args.limit:
        passwords = passwords[: args.limit]

    if not passwords:
        print("[-] Wordlist is empty", file=sys.stderr)
        return 1

    unique_prefixes = len({sha1_prefix_suffix(p)[0] for p in passwords})
    est_secs = unique_prefixes / 20  # Ước lượng thời gian thô theo 20 request/giây.

    print(f"[*] Wordlist: {args.wordlist}  ({len(passwords):,} unique passwords)")
    print(f"[*] Unique SHA-1 prefixes: {unique_prefixes:,}  "
          f"({len(passwords)/unique_prefixes:.1f}x grouping factor)")
    print(f"[*] Estimated time: {est_secs:.0f}s "
          f"({est_secs/60:.1f}m) at {args.concurrent} concurrent")
    print(f"[*] Querying HaveIBeenPwned (k-anonymity, no full passwords sent)...")

    start = time.time()
    results = check_batch(passwords, args.concurrent)
    elapsed = time.time() - start

    print(f"[+] Done in {elapsed:.1f}s")

    # Lọc theo điều kiện.
    filtered = [(pwd, c) for pwd, c in results.items() if c >= args.min_count]
    if args.max_count is not None:
        filtered = [(pwd, c) for pwd, c in filtered if c <= args.max_count]

    # Sắp count giảm dần rồi mật khẩu tăng dần để thứ tự ổn định.
    filtered.sort(key=lambda x: (-x[1], x[0]))

    with output.open("w") as f:
        for pwd, _ in filtered:
            f.write(pwd + "\n")

    if args.with_counts:
        counts_out = output.with_name(output.stem + "-counts.tsv")
        with counts_out.open("w") as f:
            f.write("count\tpassword\n")
            for pwd, c in filtered:
                f.write(f"{c}\t{pwd}\n")

    # Thống kê kết quả.
    in_breach = sum(1 for _, c in filtered if c > 0)
    sweet = sum(1 for _, c in filtered if 1 <= c <= 1000)
    generic = sum(1 for _, c in filtered if c > 1_000_000)
    unknown = sum(1 for _, c in filtered if c < 0)

    print()
    print("=" * 60)
    print("  Breach Check Summary")
    print("=" * 60)
    print(f"  Output:           {output}")
    if args.with_counts:
        print(f"  Counts TSV:       {output.with_name(output.stem + '-counts.tsv')}")
    print(f"  Total ranked:     {len(filtered):,}")
    if filtered:
        in_pct = 100 * in_breach / len(filtered)
        print(f"  In any breach:    {in_breach:,} ({in_pct:.1f}%)")
        print(f"  Sweet spot (1-1k):  {sweet:,}  "
              f"-- used by some humans, not in every spray list")
        print(f"  Generic (>1M):      {generic:,}  "
              f"-- skip these, already in every spray list")
        print(f"  Never seen (0):     {len(filtered)-in_breach-unknown:,}  "
              f"-- possibly company-specific")
        if unknown:
            print(f"  Unknown (API err):  {unknown:,}")
    print("=" * 60)

    return 0


if __name__ == "__main__":
    sys.exit(main())
