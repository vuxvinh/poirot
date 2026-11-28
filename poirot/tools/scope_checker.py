"""Bộ kiểm tra phạm vi bằng mã và quy tắc xác định, không dựa vào phán đoán LLM.

Đối chiếu URL với allowlist trước khi gửi request. Mục tiêu bảo vệ là không thực thi lưu lượng ngoài phạm vi; đầu vào rỗng, sai dạng, mơ hồ hoặc không hỗ trợ đều bị coi ngoài scope. Việc bảo vệ thực tế còn yêu cầu mọi đường gửi mạng đều dùng kết quả kiểm tra.

Quy tắc hỗ trợ:
  target.com: khớp đúng hostname, không tự gồm subdomain.
  *.target.com: subdomain thật, không gồm target.com hoặc evil-target.com.
  api.target.com:8443: thu hẹp thêm port.
  target.com/api/: thu hẹp theo tiền tố path có ranh giới.
  10.0.0.0/24 và 2001:db8::/32: dải CIDR IPv4/IPv6.
  10.0.0.5 và 2001:db8::1: địa chỉ đơn.

Gia cố theo docs/phase2-scope-hardening.md: dùng chung một parser; từ chối backslash, khoảng trắng/ký tự điều khiển, scheme ngoài HTTP(S), hostname Unicode/không ASCII hoặc sai dạng; chuẩn hóa một dấu chấm FQDN cuối; chặn encoding IP thập phân/hex/bát phân/rút gọn mơ hồ; không cho wildcard trên public suffix như *.com; kiểm IP/CIDR bằng ipaddress. Danh sách public suffix trong mã là bộ chặn tối thiểu, không phải toàn bộ PSL.
"""
from __future__ import annotations  # Hỗ trợ chú thích kiểu union PEP 604 trong môi trường Python 3.9 theo cơ chế import ở đây.

import sys
import argparse
import ipaddress
import json
import re
from urllib.parse import urlparse, urlsplit


class ScopeError(ValueError):
    """Lỗi cấu hình scope nguy hiểm hoặc không dùng được. Ném khi khởi tạo để lộ lỗi ngay, thay vì âm thầm mở rộng phạm vi hoặc chặn hết lúc gửi request. Kế thừa ValueError để mã đang bắt ValueError vẫn xử lý được."""


# Các public suffix không cho wildcard. Đây không phải PSL đầy đủ,
# chỉ là lớp chặn các cấu hình dễ nhầm như *.com hoặc *.co.uk
# có thể vô tình mở quyền cho cả một miền công cộng rất rộng.
_PUBLIC_SUFFIXES = {
    "com", "net", "org", "io", "co", "dev", "app", "xyz", "info", "biz", "me",
    "ai", "gov", "edu", "mil", "int", "eu", "us", "uk", "de", "fr", "nl", "ru",
    "cn", "jp", "in", "br", "au", "ca", "es", "it", "se", "no", "fi", "pl",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.nz", "com.br", "co.in", "com.cn", "com.mx", "com.tr",
    "co.za", "com.sg", "com.hk", "com.tw",
}

# Bộ ký tự DNS ASCII sau khi đổi chữ thường. Ký tự ngoài tập này
# như Unicode nhìn giống nhau, %, khoảng trắng làm hostname không rõ cách hiểu
# nên bị từ chối theo nguyên tắc không chắc thì chặn.
_HOSTNAME_CHARS = re.compile(r"^[a-z0-9._-]+$")

# Chặn NUL/CR/LF/TAB, khoảng trắng, DEL/C1 và backslash.
# Backslash quan trọng vì browser/curl và urlparse có thể xử lý khác
# khiến một URL có target.com rồi backslash/@evil.com
# bị kiểm như một host nhưng kết nối host khác; từ chối toàn URL nếu có.
_FORBIDDEN_URL_CHARS = re.compile(r"[\x00-\x20\x7f-\x9f\\]")

_ALLOWED_SCHEMES = {"http", "https"}

_PORT_RE = re.compile(r"^[0-9]{1,5}$")


def _warn(msg: str) -> None:
    print(f"WARNING: scope checker {msg}", file=sys.stderr)


def _try_ip_network(text: str):
    """Trả ip_network cho IP/CIDR hợp lệ, nếu không trả None. Domain như target.com và wildcard không phải IP; IPv6 vẫn có thể chứa ký tự hex a–f."""
    if not text or "*" in text:
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _is_public_suffix(base: str) -> bool:
    return base in _PUBLIC_SUFFIXES


def _normalize_and_parse(url: str):
    """Chuẩn hóa URL/host thành (kind, host, port, path, scheme), hoặc None nếu không hợp lệ. kind là ip với object ipaddress hoặc domain với chuỗi; port là số hoặc None; path mặc định /; scheme chỉ http/https. Mọi quyết định scope phải dùng cùng parser này để tránh lệch cách hiểu."""
    if not url or not isinstance(url, str):
        return None

    # Chặn backslash, khoảng trắng và ký tự điều khiển trước khi parse.
    if _FORBIDDEN_URL_CHARS.search(url):
        return None

    candidate = url if "://" in url else f"https://{url}"

    try:
        parsed = urlsplit(candidate)
        scheme, netloc, path, _, _ = parsed
        # Giữ cách urlparse tách path và tham số.
        if ";" in path:
            path = urlparse(candidate).path
    except ValueError:
        return None

    if scheme not in _ALLOWED_SCHEMES:
        return None

    path = path or "/"
    if ":" not in netloc and "@" not in netloc and "[" not in netloc:
        # Không có dấu phân cách authority thì toàn netloc được xem là host.
        hostname = netloc
        port = None
    else:
        try:
            hostname = parsed.hostname
            port = parsed.port
        except ValueError:
            return None

    if not hostname:
        return None

    host = hostname.lower()

    # Chuẩn hóa đúng một dấu chấm cuối: target.com. tương đương target.com.
    if host[-1] == ".":
        host = host[:-1]
    if not host:
        return None

    # IPv6 có dấu hai chấm; urlparse đã bỏ cặp ngoặc vuông.
    if ":" in host:
        try:
            ip = ipaddress.IPv6Address(host)
        except ValueError:
            return None
        return ("ip", ip, port, path, scheme)

    # Thử IPv4 trước khi chốt cách hiểu nhãn cuối.
    if host[-1].isdecimal():
        try:
            ip = ipaddress.IPv4Address(host)
        except ValueError:
            if host.rpartition(".")[2].isdecimal():
                return None
        else:
            return ("ip", ip, port, path, scheme)

    last = host.rpartition(".")[2]
    # Chỉ chấp nhận hostname ASCII để chặn Unicode giả dạng chữ giống nhau.
    if not _HOSTNAME_CHARS.match(host):
        return None

    if not last or host[0] == "." or ".." in host:
        return None  # Nhãn rỗng do dấu chấm đầu/cuối hoặc hai dấu liên tiếp.

    # Nhãn cuối bắt đầu bằng tiền tố hex cũng có thể là cách viết IP mơ hồ.
    if last.startswith("0x"):
        return None

    return ("domain", host, port, path, scheme)



def _domain_matches(hostname: str, pattern: str) -> bool:
    """Khớp domain theo ranh giới: *.target.com nhận sub.target.com và a.b.target.com, không nhận domain gốc hoặc evil-target.com. Quy tắc target.com chỉ khớp đúng target.com."""
    if pattern.startswith("*."):
        suffix = pattern[1:]  # Hậu tố có dấu chấm phân ranh giới .target.com.
        # Phải là domain con thật: kết thúc bằng .target.com và không phải
        # domain gốc. Dấu chấm trong hậu tố giúp chặn
        # evil-target.com, vì tên đó kết thúc bằng -target.com chứ không phải .target.com.
        return hostname.endswith(suffix) and hostname != suffix[1:]
    return hostname == pattern


def _exclusion_matches(hostname: str, pattern: str) -> bool:
    """Quy tắc loại trừ có phạm vi rộng: blog.target.com chặn cả host đó lẫn cdn.blog.target.com để wildcard allow không cho nhánh con lọt lại. Exclusion wildcard vẫn dùng ranh giới domain như bình thường."""
    if pattern.startswith("*."):
        return _domain_matches(hostname, pattern)
    return hostname == pattern or hostname.endswith("." + pattern)


def _path_matches(url_path: str, pattern_path: str | None) -> bool:
    """Khớp tiền tố theo ranh giới đoạn path để /api không nhận /apixyz. Không đặt path hoặc đặt / thì cho mọi path theo quy tắc này."""
    if not pattern_path or pattern_path == "/":
        return True
    up = url_path or "/"
    if pattern_path.endswith("/"):
        return up == pattern_path[:-1] or up.startswith(pattern_path)
    return up == pattern_path or up.startswith(pattern_path + "/")


def _parse_pattern(raw: str) -> dict | None:
    """Đọc một pattern thành rule có cấu trúc. Pattern không dùng được trả None và có cảnh báo, nên allow đó không khớp gì. Pattern nguy hiểm như wildcard public suffix ném ScopeError để lỗi cấu hình xuất hiện ngay."""
    if raw is None:
        return None
    p = raw.strip().lower()
    if not p:
        return None

    # Bỏ scheme nếu người dùng dán cả URL làm pattern.
    if "://" in p:
        p = p.split("://", 1)[1]

    # Thử IP/CIDR IPv4/IPv6 trước khi hiểu dấu / là
    # phân cách path, vì CIDR cũng dùng dấu này.
    net = _try_ip_network(p)
    if net is not None:
        return {"kind": "ip", "raw": raw, "network": net}

    # Cấu trúc domain[:port][/path].
    host_port, sep, rest = p.partition("/")
    path = ("/" + rest) if sep else None

    host = host_port
    port: int | None = None
    if ":" in host_port:
        host, _, port_s = host_port.rpartition(":")
        if not _PORT_RE.match(port_s) or int(port_s) > 65535:
            _warn(f"ignoring pattern with invalid port: {raw!r}")
            return None
        port = int(port_s)

    if host.endswith("."):
        host = host[:-1]

    # IP có kèm port/path có thể bị ip_network phía trên từ chối;
    # đưa nó về rule IP thay vì để thành rule domain không bao giờ khớp.
    # Nhánh hiện tại bỏ port/path không hỗ trợ: cần lưu ý giới hạn này khi cấu hình thu hẹp IP.
    ip_from_host = _try_ip_network(host)
    if ip_from_host is not None:
        if port is not None or path is not None:
            _warn(f"port/path not supported on IP scope patterns; using host only: {raw!r}")
        return {"kind": "ip", "raw": raw, "network": ip_from_host}

    if host.startswith("*."):
        base = host[2:]
        if not base or "*" in base:
            raise ScopeError(f"invalid wildcard pattern: {raw!r}")
        if not _HOSTNAME_CHARS.match(base) or "" in base.split("."):
            _warn(f"ignoring unparseable wildcard pattern: {raw!r}")
            return None
        if "." not in base:
            raise ScopeError(
                f"refusing overly broad wildcard {raw!r} — a single-label base "
                f"would match an entire TLD"
            )
        if _is_public_suffix(base):
            raise ScopeError(
                f"refusing wildcard over public suffix {base!r} in {raw!r} — "
                f"this would put the entire suffix in scope"
            )
    else:
        if "*" in host:
            raise ScopeError(f"unsupported wildcard placement in {raw!r}")
        if not host or not _HOSTNAME_CHARS.match(host) or "" in host.split("."):
            _warn(f"ignoring unparseable pattern: {raw!r}")
            return None

    return {"kind": "domain", "raw": raw, "host": host, "port": port, "path": path}


def extract_host_port(url: str) -> str:
    """Trả host hoặc host:port chuẩn, chuỗi rỗng nếu không parse được. Dùng chung cho bên lấy host làm khóa như circuit breaker để không tự viết parser khác với checker scope."""
    parsed = _normalize_and_parse(url)
    if parsed is None:
        return ""
    _, host, port, _, _ = parsed
    host_str = str(host)
    return f"{host_str}:{port}" if port is not None else host_str


class ScopeChecker:
    """Bộ xác thực phạm vi target theo quy tắc xác định."""

    def __init__(
        self,
        domains: list[str],
        excluded_domains: list[str] | None = None,
        excluded_classes: list[str] | None = None,
    ):
        """domains: pattern cho phép, ví dụ *.target.com hoặc api.target.com.
        excluded_domains: pattern loại trừ, ví dụ blog.target.com.
        excluded_classes: nhóm lỗi chương trình không cho phép, ví dụ dos.
        Ném ScopeError nếu pattern nguy hiểm, chẳng hạn wildcard trên public suffix.
        """
        self._allow_domain_rules: list[dict] = []
        self._allow_ip_rules: list[dict] = []
        for raw in domains or []:
            rule = _parse_pattern(raw)
            if rule is None:
                continue
            if rule["kind"] == "ip":
                self._allow_ip_rules.append(rule)
            else:
                self._allow_domain_rules.append(rule)

        self._exclude_domain_rules: list[dict] = []
        self._exclude_ip_rules: list[dict] = []
        for raw in excluded_domains or []:
            rule = _parse_pattern(raw)
            if rule is None:
                continue
            if rule["kind"] == "ip":
                self._exclude_ip_rules.append(rule)
            else:
                self._exclude_domain_rules.append(rule)

        # Giữ thuộc tính tương thích cho các bên đang đọc trực tiếp.
        self.domains = [d.lower() for d in (domains or [])]
        self.excluded_domains = [d.lower() for d in (excluded_domains or [])]
        self.excluded_classes = [c.lower() for c in (excluded_classes or [])]

    def explain(self, url: str) -> dict:
        """Quyết định scope có giải thích và rule gây ra kết quả. Dict gồm in_scope, host, kind (domain/ip/invalid), matched_rule và reason. Đây là nơi quyết định chính; is_in_scope() chỉ bọc lại. UI có thể hiển thị vì sao cho/chặn, nhưng việc thực thi phải đúng ngay trong lớp mã này, không phụ thuộc giao diện."""
        parsed = _normalize_and_parse(url)
        if parsed is None:
            return {
                "in_scope": False,
                "host": None,
                "kind": "invalid",
                "matched_rule": None,
                "reason": (
                    "URL is empty, malformed, or uses an ambiguous/unsupported "
                    "form (bad scheme, encoding trick, or alternate IP encoding) "
                    "— failing closed"
                ),
            }

        kind, host, _port, path, scheme = parsed

        if kind == "ip":
            host_str = str(host)
            for rule in self._exclude_ip_rules:
                if host in rule["network"]:
                    return {
                        "in_scope": False, "host": host_str, "kind": "ip",
                        "matched_rule": rule["raw"],
                        "reason": f"{host_str} is inside excluded range {rule['raw']}",
                    }
            for rule in self._allow_ip_rules:
                if host in rule["network"]:
                    return {
                        "in_scope": True, "host": host_str, "kind": "ip",
                        "matched_rule": rule["raw"],
                        "reason": f"{host_str} is inside in-scope range {rule['raw']}",
                    }
            return {
                "in_scope": False, "host": host_str, "kind": "ip",
                "matched_rule": None,
                "reason": f"{host_str} matches no in-scope IP/CIDR rule",
            }

        # Nhánh xử lý domain.
        for rule in self._exclude_domain_rules:
            if _exclusion_matches(host, rule["host"]):
                return {
                    "in_scope": False, "host": host, "kind": "domain",
                    "matched_rule": rule["raw"],
                    "reason": f"{host} matches exclusion {rule['raw']}",
                }

        eff_port = _port if _port is not None else (443 if scheme == "https" else 80)
        for rule in self._allow_domain_rules:
            if not _domain_matches(host, rule["host"]):
                continue
            if rule["port"] is not None and rule["port"] != eff_port:
                continue
            if not _path_matches(path, rule["path"]):
                continue
            return {
                "in_scope": True, "host": host, "kind": "domain",
                "matched_rule": rule["raw"],
                "reason": f"{host} matches in-scope rule {rule['raw']}",
            }

        return {
            "in_scope": False, "host": host, "kind": "domain",
            "matched_rule": None,
            "reason": f"{host} matches no in-scope rule",
        }

    def is_in_scope(self, url: str) -> bool:
        """Trả True chỉ khi host khớp một allow rule và không bị exclusion chặn; mọi trường hợp khác, kể cả mơ hồ hoặc sai dạng, trả False."""
        return self.explain(url)["in_scope"]

    def is_vuln_class_allowed(self, vuln_class: str) -> bool:
        """Kiểm tra nhóm lỗ hổng có được chương trình cho phép không."""
        return vuln_class.lower() not in self.excluded_classes

    def filter_urls(self, urls: list[str]) -> tuple[list[str], list[str]]:
        """Tách danh sách URL thành nhóm trong phạm vi và ngoài phạm vi."""
        in_scope = []
        out_of_scope = []
        for url in urls:
            if self.is_in_scope(url):
                in_scope.append(url)
            else:
                out_of_scope.append(url)
        return in_scope, out_of_scope

    def filter_file(self, input_path: str, output_path: str | None = None) -> tuple[int, int]:
        """Lọc file mỗi dòng một URL. input_path là file nguồn; có output_path thì ghi URL hợp lệ sang file đó, nếu None thì lọc tại chỗ. Trả số URL trong scope và số URL bị loại."""
        with open(input_path, "r") as f:
            lines = [line.strip() for line in f if line.strip()]

        in_scope, out_of_scope = self.filter_urls(lines)

        dest = output_path or input_path
        with open(dest, "w") as f:
            for url in in_scope:
                f.write(url + "\n")

        if out_of_scope:
            print(
                f"WARNING: filtered {len(out_of_scope)} out-of-scope URLs from {input_path}",
                file=sys.stderr,
            )

        return len(in_scope), len(out_of_scope)


def _split_patterns(values: list[str]) -> list[str]:
    """Mở rộng pattern CLI phân cách bằng dấu phẩy, giữ thứ tự."""
    patterns: list[str] = []
    for value in values:
        for part in value.split(","):
            part = part.strip()
            if part:
                patterns.append(part)
    return patterns


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministically check assets against bug bounty scope."
    )
    parser.add_argument("asset", nargs="?", help="URL or hostname to check")
    parser.add_argument(
        "--domain",
        "-d",
        action="append",
        default=[],
        help="Allowed domain pattern. Repeat or comma-separate, e.g. target.com,*.target.com",
    )
    parser.add_argument(
        "--exclude-domain",
        "-x",
        action="append",
        default=[],
        help="Excluded domain pattern. Repeat or comma-separate.",
    )
    parser.add_argument(
        "--exclude-class",
        action="append",
        default=[],
        help="Excluded vulnerability class. Repeat or comma-separate.",
    )
    parser.add_argument("--vuln-class", help="Optional vulnerability class to check")
    parser.add_argument("--input-file", help="Filter URLs from a file, one per line")
    parser.add_argument("--output", help="Output path for filtered in-scope URLs")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    parser.add_argument("--explain", action="store_true", help="Print the matched rule + reason")
    args = parser.parse_args(argv)

    domains = _split_patterns(args.domain)
    excluded_domains = _split_patterns(args.exclude_domain)
    excluded_classes = _split_patterns(args.exclude_class)

    if not domains:
        parser.error("at least one --domain pattern is required")
    if not args.asset and not args.input_file and not args.vuln_class:
        parser.error("provide an asset, --input-file, or --vuln-class")

    try:
        checker = ScopeChecker(domains, excluded_domains, excluded_classes)
    except ScopeError as exc:
        parser.error(str(exc))

    result: dict[str, object] = {
        "domains": domains,
        "excluded_domains": excluded_domains,
        "excluded_classes": excluded_classes,
    }
    exit_code = 0

    if args.asset:
        verdict = checker.explain(args.asset)
        in_scope = verdict["in_scope"]
        result["asset"] = args.asset
        result["in_scope"] = in_scope
        result["matched_rule"] = verdict["matched_rule"]
        result["reason"] = verdict["reason"]
        if not in_scope:
            exit_code = 2

    if args.vuln_class:
        allowed = checker.is_vuln_class_allowed(args.vuln_class)
        result["vuln_class"] = args.vuln_class
        result["vuln_class_allowed"] = allowed
        if not allowed:
            exit_code = 2

    if args.input_file:
        try:
            in_count, out_count = checker.filter_file(args.input_file, args.output)
        except OSError as exc:
            parser.error(str(exc))
        result["input_file"] = args.input_file
        result["output"] = args.output or args.input_file
        result["in_scope_count"] = in_count
        result["out_of_scope_count"] = out_count

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        if "asset" in result:
            verdict_str = "IN SCOPE" if result["in_scope"] else "OUT OF SCOPE"
            print(f"{verdict_str}: {result['asset']}")
            if args.explain:
                print(f"  rule:   {result.get('matched_rule')}")
                print(f"  reason: {result.get('reason')}")
        if "vuln_class" in result:
            verdict_str = "ALLOWED" if result["vuln_class_allowed"] else "EXCLUDED"
            print(f"{verdict_str}: vulnerability class {result['vuln_class']}")
        if "input_file" in result:
            print(
                "Filtered URLs: "
                f"{result['in_scope_count']} in scope, "
                f"{result['out_of_scope_count']} out of scope -> {result['output']}"
            )

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
