#!/usr/bin/env python3
"""Bộ điều phối kiểm thử bug bounty: nối chọn mục tiêu, recon, scanner và báo cáo.

Cách dùng:
  python3 hunt.py                              : chọn mục tiêu rồi chạy pipeline.
  python3 hunt.py --target <domain>            : kiểm tra mục tiêu cụ thể.
  python3 hunt.py --quick --target <domain>    : chế độ nhanh.
  python3 hunt.py --recon-only --target <domain> : chỉ recon.
  python3 hunt.py --scan-only --target <domain>  : chỉ scanner, cần recon trước.
  python3 hunt.py --status                     : xem tiến độ.
  python3 hunt.py --setup-wordlists            : tải wordlist dùng chung.
  python3 hunt.py --cve-hunt --target <domain> : quét CVE bằng nuclei.
  python3 hunt.py --zero-day --target <domain> : chạy fuzzer, kết quả cần xác minh.
  python3 hunt.py --graphql --target <domain>  : audit GraphQL khi tìm thấy endpoint.
  python3 hunt.py --skip-leads --target <domain> : bỏ ingest lead/EOL sau recon.
"""

import argparse
import itertools
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import uuid as _uuid
from datetime import datetime

# Lớp auth_session được đóng gói cùng công cụ, có thể import khi chạy script
# nhờ tools/__init__.py đánh dấu package.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tools.auth_session import AuthSession, add_cli_args, session_from_args  # noqa: E402
from tools.banner import print_banner  # noqa: E402
from tools.scope_checker import ScopeChecker, ScopeError  # noqa: E402

# AuthSession dùng chung trong tiến trình, được main() tạo sau khi đọc cờ
# và run_recon/run_vuln_scan dùng để mọi tiến trình con nhận cùng
# biến môi trường phiên. Dùng phép gán thường để giữ cú pháp tương thích 3.9;
# các phần khác có thể dùng kiểu union 3.10+, nhưng hunt.py trước đây không dùng.
_AUTH_SESSION = None

# Checker scope dùng chung cho đường CLI trực tiếp python3 tools/hunt.py.
# Đường agent chặn tại agent.ToolDispatcher, MCP chặn trong adapter;
# checker này bảo vệ điểm vào thứ ba để CLI không tự gửi lưu lượng
# ngoài phạm vi. Dùng cùng lớp ScopeChecker, không viết bộ kiểm tra thứ hai.
# None nghĩa là chưa có cấu hình scope: giữ hành vi cũ và cảnh báo rõ.
# Khi đã cấu hình, target ngoài phạm vi bị từ chối trước lúc tạo tiến trình
# và file URL từ recon được lọc trước khi scanner đọc.
_SCOPE_CHECKER = None

# Các file đầu ra recon mà scanner về sau sẽ đọc; danh sách phải khớp
# agent.ToolDispatcher._filter_recon_urls_to_scope và adapter MCP
# để ba điểm vào lọc cùng tập dữ liệu.
_RECON_URL_RELPATHS = (
    ("urls", "all.txt"),
    ("urls", "with_params.txt"),
    ("urls", "js_files.txt"),
    ("urls", "api_endpoints.txt"),
    ("urls", "graphql.txt"),
    ("live", "urls.txt"),
)


def set_scope_checker(checker) -> None:
    """Gắn ScopeChecker dùng chung cho đường CLI trực tiếp."""
    global _SCOPE_CHECKER
    _SCOPE_CHECKER = checker


def _scope_blocks_target(domain) -> bool:
    """Trả True nếu có cấu hình scope nhưng target gốc không được phép.
    
    Khi có scope, phải chặn nếu không xác định được quyền: domain/IP đơn đối chiếu allowlist; CIDR chỉ được phép khi mọi host mở rộng nằm trong scope; file danh sách chỉ được phép khi mọi mục hợp lệ. Scope chỉ có domain không tự cấp quyền quét CIDR.
    """
    if _SCOPE_CHECKER is None:
        return False

    ttype = detect_target_type(domain)

    if ttype == "cidr":
        try:
            hosts = expand_cidr(domain)
        except ValueError as exc:
            log("err", f"BLOCKED: CIDR {domain} unusable under scope enforcement: {exc}")
            return True
        oos = [h for h in hosts if not _SCOPE_CHECKER.is_in_scope(f"https://{h}")]
        if oos:
            log("err", f"BLOCKED: {len(oos)}/{len(hosts)} host(s) in {domain} are out of "
                       "scope — refusing (add matching IP/CIDR scope rules)")
            return True
        return False

    if ttype == "list":
        try:
            with open(domain, "r", encoding="utf-8") as f:
                entries = [ln.strip() for ln in f
                           if ln.strip() and not ln.lstrip().startswith("#")]
        except OSError as exc:
            log("err", f"BLOCKED: cannot read target list {domain} under scope enforcement: {exc}")
            return True
        oos = [e for e in entries
               if not _SCOPE_CHECKER.is_in_scope(e if "://" in e else f"https://{e}")]
        if oos:
            log("err", f"BLOCKED: {len(oos)}/{len(entries)} host(s) in list {domain} are out "
                       "of scope — refusing")
            return True
        return False

    candidate = domain if "://" in domain else f"https://{domain}"
    if not _SCOPE_CHECKER.is_in_scope(candidate):
        log("err", f"BLOCKED: {domain} is out of scope — refusing (scope enforcement on)")
        return True
    return False


def _filter_recon_scope(domain) -> None:
    """Lọc trực tiếp file recon để bỏ URL ngoài scope; không làm gì nếu chưa đặt scope."""
    if _SCOPE_CHECKER is None:
        return
    try:
        recon_dir = _resolve_recon_dir(domain)
    except ValueError:
        return
    for parts in _RECON_URL_RELPATHS:
        f = os.path.join(recon_dir, *parts)
        if os.path.isfile(f):
            try:
                _SCOPE_CHECKER.filter_file(f)
            except OSError:
                continue


def _normalize_argv(argv):
    if not argv:
        return argv
    if argv[0] in {"help", "-help"}:
        return ["--help", *argv[1:]]
    return ["--help" if item == "-help" else item for item in argv]


# ── Nhận diện domain, IP đơn và CIDR ──

MAX_CIDR_HOSTS = 254

def detect_target_type(target: str) -> str:
    """Trả list, local, cidr, ip hoặc domain. list là file host đọc được, mỗi dòng một host; local gồm loopback/private/*.local nên không cần tìm subdomain public. Dùng tools.target_normalize chung với shell và engine.py, chuẩn hóa scheme/port trước để http://10.0.0.5:3000/ được nhận là local."""
    from tools.target_normalize import detect_target_type as _dtt
    return _dtt(target)


def expand_cidr(cidr: str, max_hosts: int = MAX_CIDR_HOSTS) -> list[str]:
    """Mở rộng CIDR thành các IP host; từ chối dải vượt max_hosts."""
    net = ipaddress.ip_network(cidr, strict=False)
    hosts = [str(host) for host in itertools.islice(net.hosts(), max_hosts + 1)]

    if len(hosts) > max_hosts:
        raise ValueError(
            f"CIDR {cidr} expands beyond the supported limit of {max_hosts} hosts; "
            "use /24 or smaller ranges"
        )

    if not hosts:
        return [str(net.network_address)]
    return hosts

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(TOOLS_DIR)
# Đầu ra có thể ghi dùng POIROT_HOME; nếu không đặt thì dùng thư mục cài
# khi ghi được, còn bản pip chỉ đọc dùng ~/.poirot.
def _bh_home():
    env = os.environ.get("POIROT_HOME")
    if env:
        return os.path.expanduser(env)
    if os.access(BASE_DIR, os.W_OK):
        return BASE_DIR
    return os.path.join(os.path.expanduser("~"), ".poirot")
_DATA_HOME = _bh_home()
TARGETS_DIR = os.path.join(_DATA_HOME, "targets")
RECON_DIR = os.path.join(_DATA_HOME, "recon")
FINDINGS_DIR = os.path.join(_DATA_HOME, "findings")
REPORTS_DIR = os.path.join(_DATA_HOME, "reports")
# Wordlist là dữ liệu chỉ đọc đi kèm package nên luôn tìm tương đối theo package.
WORDLIST_DIR = os.path.join(BASE_DIR, "wordlists")


def _validate_domain_for_path(domain: str) -> str:
    """Từ chối chuỗi không phải một thành phần path đơn trước khi đưa vào os.path.join. Chặn target đi lùi/thoát thư mục khi ghép RECON_DIR hoặc FINDINGS_DIR; xem finding #0/#7, SECURITY-REVIEW-2026-08-22.md."""
    if not domain or "/" in domain or "\\" in domain or ".." in domain:
        raise ValueError(f"invalid domain for path resolution: {domain!r}")
    return domain


# Các ký tự có ý nghĩa đặc biệt với /bin/sh không thuộc target mà nhánh này chấp nhận
# như hostname, IP, CIDR hoặc đường dẫn file đơn giản. Từ chối chúng để
# đóng lỗ chèn lệnh của issue #153, khi target do người dùng kiểm soát
# được đưa vào chuỗi shell=True ở recon/scan/cve/zero-day/graphql/lead-board
# và các dạng $(), backtick, dấu chấm phẩy, pipe hoặc & bị shell đánh giá.
_TARGET_DENY = frozenset(" \t\r\n$`;|&<>(){}[]!*?~\"'\\")


def _validate_target(target: str) -> str:
    """Chặn ký tự điều khiển shell và khoảng trắng trong target trước khi ghép vào chuỗi lệnh. Cho qua hostname, IP, CIDR và path Unix theo bộ ký tự mà hàm hỗ trợ; payload chèn lệnh bị từ chối."""
    if not target or len(target) > 255:
        raise ValueError(f"invalid target: {target!r}")
    bad = _TARGET_DENY & set(target)
    if bad:
        raise ValueError(
            f"invalid target {target!r}: contains disallowed "
            f"character(s) {''.join(sorted(bad))!r}"
        )
    return target


def _resolve_recon_dir(domain: str) -> str:
    domain = _validate_domain_for_path(domain)
    return os.path.join(RECON_DIR, domain)


def _resolve_findings_dir(domain: str, create: bool = False) -> str:
    domain = _validate_domain_for_path(domain)
    path = os.path.join(FINDINGS_DIR, domain)
    if create:
        os.makedirs(path, exist_ok=True)
    return path


def _activate_recon_session(
    domain: str, requested_session_id: str = "latest", create: bool = False
) -> tuple[str, str]:
    """Tìm và tùy chọn tạo RECON_DIR/<domain>/sessions/<session_id>/ để agent.py tiếp tục phiên qua --resume. ID có tiền tố thời gian ISO nên thứ tự tên thư mục cũng là thứ tự tạo; latest lấy tên cuối."""
    domain = _validate_domain_for_path(domain)
    sessions_dir = os.path.join(RECON_DIR, domain, "sessions")

    if create and requested_session_id in (None, "latest", ""):
        session_id = f"{datetime.now().strftime('%Y%m%dT%H%M%S%f')}-{_uuid.uuid4().hex[:8]}"
        session_dir = os.path.join(sessions_dir, session_id)
        os.makedirs(session_dir, exist_ok=True)
        return session_id, session_dir

    if not os.path.isdir(sessions_dir):
        raise ValueError(f"no sessions exist for domain {domain!r}")
    existing = sorted(
        d for d in os.listdir(sessions_dir) if os.path.isdir(os.path.join(sessions_dir, d))
    )
    if not existing:
        raise ValueError(f"no sessions exist for domain {domain!r}")

    if requested_session_id in (None, "latest", ""):
        session_id = existing[-1]
    elif requested_session_id in existing:
        session_id = requested_session_id
    else:
        raise ValueError(f"unknown session id {requested_session_id!r} for domain {domain!r}")

    session_dir = os.path.join(sessions_dir, session_id)
    if create:
        os.makedirs(session_dir, exist_ok=True)
    return session_id, session_dir

# Mã màu terminal.
GREEN = "\033[0;32m"
RED = "\033[0;31m"
YELLOW = "\033[1;33m"
CYAN = "\033[0;36m"
BOLD = "\033[1m"
NC = "\033[0m"


def log(level, msg):
    colors = {"ok": GREEN, "err": RED, "warn": YELLOW, "info": CYAN}
    symbols = {"ok": "+", "err": "-", "warn": "!", "info": "*"}
    print(f"{colors.get(level, '')}{BOLD}[{symbols.get(level, '*')}]{NC} {msg}")


def run_cmd(cmd, cwd=None, timeout=600):
    """Chạy lệnh, trả (thành công, đầu ra).
    
    Nếu có dữ liệu người dùng/target, cmd phải là danh sách argv và shell=False để không bị shell diễn giải cú pháp. Chuỗi vẫn được hỗ trợ cho lệnh shell gán cứng như command -v, nhưng không ghép dữ liệu không đáng tin vào chuỗi đó.
    
    Dùng nhóm tiến trình os.setsid; khi timeout, os.killpg dừng cả cây con để tránh bỏ lại tiến trình mồ côi trong phiên dài.
    """
    use_shell = isinstance(cmd, str)
    proc = None
    try:
        proc = subprocess.Popen(
            cmd, shell=use_shell, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, cwd=cwd, preexec_fn=os.setsid,
        )
        stdout, _ = proc.communicate(timeout=timeout)
        return proc.returncode == 0, stdout or ""
    except subprocess.TimeoutExpired:
        if proc is not None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                proc.kill()
            proc.wait()
        return False, f"Command timed out after {timeout}s: {str(cmd)[:120]}"
    except Exception as e:
        if proc is not None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                proc.kill()
            proc.wait()
        return False, f"Command failed ({type(e).__name__}): {e}"


def check_tools():
    """Kiểm tra công cụ đã cài. Ưu tiên registry external_arsenal.sh với khoảng 50 công cụ theo nguồn; nếu script thiếu/lỗi thì kiểm danh sách cốt lõi ngắn hơn."""
    arsenal = os.path.join(TOOLS_DIR, "external_arsenal.sh")
    if os.path.isfile(arsenal):
        # Đọc dòng tool|category|... rồi kiểm từng executable.
        installed, missing = [], []
        try:
            with open(arsenal, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line.startswith('"') or "|" not in line:
                        continue
                    # Định dạng dòng: name|category|hint|url.
                    inner = line.strip(' ",')
                    name = inner.split("|", 1)[0].strip()
                    if not name or name.startswith("#"):
                        continue
                    success, _ = run_cmd(f"command -v {name}")
                    (installed if success else missing).append(name)
            if installed or missing:
                return installed, missing
        except OSError:
            pass

    tools = [
        "subfinder", "httpx", "nuclei", "ffuf", "nmap", "amass", "gau",
        "dalfox", "subjack", "katana", "arjun", "trufflehog", "gitleaks",
    ]
    installed, missing = [], []
    for tool in tools:
        success, _ = run_cmd(f"command -v {tool}")
        (installed if success else missing).append(tool)
    return installed, missing


def setup_wordlists():
    """Tải wordlist thông dụng để thử đầu vào."""
    os.makedirs(WORDLIST_DIR, exist_ok=True)

    wordlists = {
        "common.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt",
        "raft-medium-dirs.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-medium-directories.txt",
        "api-endpoints.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/api/api-endpoints.txt",
        "params.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/burp-parameter-names.txt",
    }

    for name, url in wordlists.items():
        filepath = os.path.join(WORDLIST_DIR, name)
        if os.path.exists(filepath):
            log("ok", f"Wordlist exists: {name}")
            continue

        log("info", f"Downloading {name}...")
        success, output = run_cmd(["curl", "-sL", url, "-o", filepath])
        if success and os.path.getsize(filepath) > 100:
            lines = sum(1 for _ in open(filepath))
            log("ok", f"Downloaded {name} ({lines} entries)")
        else:
            log("err", f"Failed to download {name}")

    log("ok", f"Wordlists ready in {WORDLIST_DIR}")


def select_targets(top_n=10):
    """Chạy bộ chọn mục tiêu."""
    log("info", "Running target selector...")
    script = os.path.join(TOOLS_DIR, "target_selector.py")
    success, output = run_cmd(
        f'python3 "{script}" --top {top_n}',
        timeout=60
    )
    print(output)

    if not success:
        log("err", f"Target selection failed: {output[:200]}")
        return []

    # Đọc danh sách mục tiêu đã chọn.
    targets_file = os.path.join(TARGETS_DIR, "selected_targets.json")
    if os.path.exists(targets_file):
        try:
            with open(targets_file) as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            log("err", f"Could not read targets file {targets_file}: {e}")
            return []
        return data.get("targets", [])

    log("err", f"Targets file not found: {targets_file}")
    return []


def run_recon(domain, quick=False, scope_lock=False):
    """Chạy recon cho domain, IP đơn hoặc CIDR."""
    if _scope_blocks_target(domain):
        return False
    log("info", f"Running recon on {domain}...")
    script = os.path.join(TOOLS_DIR, "recon_engine.sh")
    quick_flag = "--quick" if quick else ""

    # Nhận diện loại target rồi truyền cho recon_engine.sh.
    target_type = detect_target_type(domain)
    if target_type in ("ip", "cidr", "list", "local"):
        scope_lock = True  # IP, CIDR, file host và host local không cần tìm subdomain public.
        log("info", f"Target type: {target_type.upper()} — subdomain enum skipped")
        if target_type == "cidr":
            try:
                hosts = expand_cidr(domain)
            except ValueError as exc:
                log("err", str(exc))
                return False
            log("info", f"CIDR {domain} → {len(hosts)} host(s) to scan")
        elif target_type == "list":
            try:
                with open(domain, "r", encoding="utf-8") as f:
                    n = sum(
                        1 for line in f
                        if line.strip() and not line.lstrip().startswith("#")
                    )
            except OSError as exc:
                log("err", f"Could not read domain list {domain}: {exc}")
                return False
            if n == 0:
                log("err", f"Domain list {domain} has no usable entries")
                return False
            log("info", f"Domain list {domain} → {n} host(s) to scan")

    # Truyền biến môi trường xác thực nếu có để helper Bash đọc. Cấu hình đi qua
    # môi trường, không ghép vào chuỗi lệnh shell.
    # domain do người dùng kiểm soát; đưa nó vào shell=True dù có nháy kép
    # từng tạo đường chèn lệnh. Dùng danh sách argv
    # với shell=False để target chỉ là đối số, không biến thành cú pháp shell.
    child_env = os.environ.copy()
    child_env["TARGET_TYPE"] = target_type
    if scope_lock:
        child_env["SCOPE_LOCK"] = "1"
    # Có ScopeChecker thì yêu cầu recon_engine.sh bật chế độ thực thi scope:
    # httpx không được tự theo redirect, tránh host hợp lệ trả 302
    # dẫn probe sang host ngoài phạm vi.
    if _SCOPE_CHECKER is not None:
        child_env["SCOPE_ENFORCED"] = "1"
    if _AUTH_SESSION is not None:
        _AUTH_SESSION.export_to_env(child_env)
        if not _AUTH_SESSION.is_empty():
            log("info", _AUTH_SESSION.describe())

    cmd = ["bash", script, domain]
    if quick_flag:
        cmd.append(quick_flag)

    # Chạy và hiển thị đầu ra trực tiếp.
    try:
        proc = subprocess.Popen(cmd, shell=False, cwd=BASE_DIR, env=child_env)
        proc.wait(timeout=3600)  # Timeout 60 phút vì dải CIDR có thể lớn.
        ok = proc.returncode == 0
        # Lọc URL recon theo scope trước khi bất kỳ scanner nào đọc.
        _filter_recon_scope(domain)
        return ok
    except subprocess.TimeoutExpired:
        proc.kill()
        log("err", f"Recon timed out for {domain}")
        return False


def check_cicd_results(domain):
    """Đọc và hiển thị kết quả quét CI/CD từ phase 8 của recon."""
    cicd_dir = os.path.join(RECON_DIR, domain, "cicd")
    if not os.path.isdir(cicd_dir):
        return
    for root, dirs, files in os.walk(cicd_dir):
        for f in files:
            if f == "summary.txt":
                summary_path = os.path.join(root, f)
                with open(summary_path) as sf:
                    content = sf.read()
                if "Total findings: 0" not in content:
                    log("warn", f"CI/CD findings detected — review: {summary_path}")


def ingest_lead_board(domain):
    """Đưa dữ liệu recon vào sổ lead bền vững rồi in lead ưu tiên đầu."""
    script = os.path.join(TOOLS_DIR, "lead_board.py")
    if not os.path.isfile(script):
        log("warn", "lead_board.py missing — skip lead ingest")
        return False

    recon_dir = os.path.join(RECON_DIR, domain)
    if not os.path.isdir(recon_dir):
        log("warn", f"No recon dir for {domain} — skip lead ingest")
        return False

    log("info", f"Ingesting lead board for {domain}...")
    ok, out = run_cmd(
        ["python3", script, "ingest", domain, "--recon-dir", recon_dir],
        timeout=120,
    )
    if out.strip():
        print(out.rstrip())
    if not ok:
        log("warn", f"lead_board ingest returned non-zero for {domain}")
        return False

    ok2, out2 = run_cmd(["python3", script, "next", domain], timeout=30)
    if out2.strip():
        log("info", "Top untouched lead:")
        print(out2.rstrip())
    return ok2


def run_swarm(domain, workers=6):
    """Chạy các worker xác minh ngắn hạn song song trên sổ lead. Mỗi worker nhận một lead chưa xử lý rồi dùng bộ xác minh theo quy tắc; chỉ VERIFIED khi có bằng chứng ngoài kết luận AI. Scope được cố định theo domain gốc. Đây là mô tả chức năng mã, không tự khởi chạy worker trong bản dịch."""
    script = os.path.join(TOOLS_DIR, "swarm.py")
    if not os.path.isfile(script):
        log("warn", "swarm.py missing — skip swarm")
        return False
    log("info", f"Swarm: fanning out verifiers for {domain} ({workers} workers)...")
    scope = (_SCOPE_CHECKER.domains if _SCOPE_CHECKER and getattr(_SCOPE_CHECKER, "domains", None)
             else [domain])
    scope_args = " ".join(f'--scope-domain "{d}"' for d in scope)
    ok, out = run_cmd(
        f'python3 "{script}" "{domain}" --workers {int(workers)} {scope_args}',
        timeout=1800,
    )
    if out.strip():
        print(out.rstrip())
    if not ok:
        log("warn", f"swarm returned non-zero for {domain}")
    return ok


def _tech_pairs_from_recon(domain):
    """Rút các cặp product=version từ recon/technologies.txt theo khả năng nhận diện."""
    candidates = [
        os.path.join(RECON_DIR, domain, "technologies.txt"),
        os.path.join(RECON_DIR, f"{domain}-technologies.txt"),
    ]
    lines = []
    for path in candidates:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines.extend(ln.strip() for ln in fh if ln.strip())
        except OSError:
            continue

    pairs = []
    seen = set()
    for raw in lines:
        # Nhận dạng php=7.4, php:7.4, PHP/7.4 hoặc nginx 1.18.0.
        m = re.match(
            r"(?i)^([a-z][a-z0-9_.+-]+)\s*[=:/]\s*([0-9][0-9a-zA-Z._+-]*)",
            raw,
        )
        if not m:
            m = re.match(
                r"(?i)^([a-z][a-z0-9_.+-]+)\s+([0-9][0-9a-zA-Z._+-]*)",
                raw,
            )
        if not m:
            continue
        product, version = m.group(1).lower(), m.group(2)
        key = f"{product}={version}"
        if key not in seen:
            seen.add(key)
            pairs.append(key)
    return pairs


def run_eol_check(domain):
    """Tra vòng đời EOL cho công nghệ/phiên bản thu được từ recon."""
    script = os.path.join(TOOLS_DIR, "eol_check.py")
    if not os.path.isfile(script):
        return False
    pairs = _tech_pairs_from_recon(domain)
    if not pairs:
        log("info", "No product=version fingerprints for EOL check")
        return False

    tech = ",".join(pairs[:20])
    log("info", f"EOL check: {tech}")
    ok, out = run_cmd(["python3", script, "--tech", tech], timeout=60)
    if out.strip():
        print(out.rstrip())
    return ok


def run_graphql_audit(domain):
    """Chạy graphql_audit.sh với các URL GraphQL tìm được trong recon."""
    if _scope_blocks_target(domain):
        return False
    script = os.path.join(TOOLS_DIR, "graphql_audit.sh")
    if not os.path.isfile(script):
        log("warn", "graphql_audit.sh missing")
        return False

    recon_dir = os.path.join(RECON_DIR, domain)
    gql_files = [
        os.path.join(recon_dir, "urls", "graphql.txt"),
        os.path.join(recon_dir, "graphql.txt"),
    ]
    urls = []
    for path in gql_files:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    u = line.strip()
                    if u.startswith("http"):
                        urls.append(u)
        except OSError:
            continue

    # Đồng thời tìm path /graphql trong danh sách all-urls.
    for path in (
        os.path.join(recon_dir, "urls", "all.txt"),
        os.path.join(recon_dir, "all-urls.txt"),
    ):
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if re.search(r"/graphql|/gql|/graphiql", line, re.I):
                        u = line.strip().split()[0]
                        if u.startswith("http"):
                            urls.append(u)
        except OSError:
            continue

    # Loại trùng nhưng giữ thứ tự.
    seen, uniq = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    urls = uniq[:5]

    if not urls:
        log("info", "No GraphQL endpoints found — skip graphql audit")
        return False

    child_env = os.environ.copy()
    if _AUTH_SESSION is not None:
        _AUTH_SESSION.export_to_env(child_env)

    any_ok = False
    for url in urls:
        log("info", f"GraphQL audit: {url}")
        out_dir = os.path.join(FINDINGS_DIR, domain, "graphql")
        os.makedirs(out_dir, exist_ok=True)
        try:
            proc = subprocess.Popen(
                ["bash", str(script), url, "--output-dir", out_dir],
                shell=False, cwd=BASE_DIR, env=child_env,
            )
            proc.wait(timeout=600)
            any_ok = any_ok or proc.returncode == 0
        except subprocess.TimeoutExpired:
            proc.kill()
            log("err", f"GraphQL audit timed out for {url}")
    return any_ok


def run_vuln_scan(domain, quick=False):
    """Chạy scanner lỗ hổng trên dữ liệu recon."""
    if _scope_blocks_target(domain):
        return False
    recon_dir = os.path.join(RECON_DIR, domain)
    if not os.path.isdir(recon_dir):
        log("err", f"No recon data found for {domain}. Run recon first.")
        return False

    # Lọc scope lại trước quét chủ động, kể cả đường --scan-only
    # không chạy bộ lọc của run_recon trong phiên này.
    _filter_recon_scope(domain)

    log("info", f"Running vulnerability scanner on {domain}...")
    script = os.path.join(TOOLS_DIR, "vuln_scanner.sh")

    child_env = os.environ.copy()
    if _AUTH_SESSION is not None:
        _AUTH_SESSION.export_to_env(child_env)

    # Dùng argv và shell=False vì recon_dir có chứa domain do người dùng đưa vào;
    # ghép thành chuỗi shell sẽ tạo đường chèn lệnh.
    cmd = ["bash", script, recon_dir]
    if quick:
        cmd.append("--quick")
    try:
        proc = subprocess.Popen(cmd, shell=False, cwd=BASE_DIR, env=child_env)
        proc.wait(timeout=1800)
        return proc.returncode == 0
    except subprocess.TimeoutExpired:
        proc.kill()
        log("err", f"Vulnerability scan timed out for {domain}")
        return False


def generate_reports(domain):
    """Tạo báo cáo cho các finding."""
    log("warn", "report_generator.py has been removed. Use /report in Claude Code to generate reports.")
    return 0


def show_status():
    """Hiển thị trạng thái hiện tại của pipeline."""
    print(f"\n{BOLD}{'='*50}{NC}")
    print(f"{BOLD}  Bug Bounty Pipeline Status{NC}")
    print(f"{BOLD}{'='*50}{NC}\n")

    # Kiểm tra công cụ.
    installed, missing = check_tools()
    print(f"  Tools: {len(installed)}/{len(installed)+len(missing)} installed")
    if missing:
        print(f"  Missing: {', '.join(missing)}")

    # Kiểm tra mục tiêu.
    targets_file = os.path.join(TARGETS_DIR, "selected_targets.json")
    if os.path.exists(targets_file):
        with open(targets_file) as f:
            data = json.load(f)
        print(f"  Selected targets: {data.get('total_targets', 0)}")
    else:
        print("  Selected targets: None (run target selector first)")

    # Kiểm tra kết quả recon.
    if os.path.isdir(RECON_DIR):
        recon_targets = [d for d in os.listdir(RECON_DIR) if os.path.isdir(os.path.join(RECON_DIR, d))]
        print(f"  Recon completed: {len(recon_targets)} targets")
        for t in recon_targets:
            subs_file = os.path.join(RECON_DIR, t, "subdomains", "all.txt")
            live_file = os.path.join(RECON_DIR, t, "live", "urls.txt")
            subs = sum(1 for _ in open(subs_file)) if os.path.exists(subs_file) else 0
            live = sum(1 for _ in open(live_file)) if os.path.exists(live_file) else 0
            print(f"    - {t}: {subs} subdomains, {live} live hosts")

    # Kiểm tra finding.
    if os.path.isdir(FINDINGS_DIR):
        finding_targets = [d for d in os.listdir(FINDINGS_DIR) if os.path.isdir(os.path.join(FINDINGS_DIR, d))]
        print(f"  Scanned targets: {len(finding_targets)}")
        for t in finding_targets:
            summary = os.path.join(FINDINGS_DIR, t, "summary.txt")
            if os.path.exists(summary):
                with open(summary) as f:
                    content = f.read()
                total_match = content.split("TOTAL FINDINGS:")
                if len(total_match) > 1:
                    total = total_match[1].strip().split("\n")[0].strip()
                    print(f"    - {t}: {total} findings")

    # Kiểm tra báo cáo.
    if os.path.isdir(REPORTS_DIR):
        report_targets = [d for d in os.listdir(REPORTS_DIR) if os.path.isdir(os.path.join(REPORTS_DIR, d))]
        print(f"  Reports generated: {len(report_targets)} targets")
        for t in report_targets:
            reports = [f for f in os.listdir(os.path.join(REPORTS_DIR, t)) if f.endswith(".md") and f != "SUMMARY.md"]
            print(f"    - {t}: {len(reports)} reports")

    print(f"\n{'='*50}\n")


def print_dashboard(results):
    """In dashboard tổng kết cuối."""
    print(f"\n{BOLD}{'='*60}{NC}")
    print(f"{BOLD}  HUNT COMPLETE — Summary Dashboard{NC}")
    print(f"{BOLD}{'='*60}{NC}\n")
    print(f"  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    total_findings = 0
    total_reports = 0

    for r in results:
        status_icon = f"{GREEN}OK{NC}" if r["success"] else f"{RED}FAIL{NC}"
        print(f"  [{status_icon}] {r['domain']}")
        print(f"       Recon: {'Done' if r.get('recon') else 'Skipped'} | "
              f"Leads: {'Done' if r.get('leads') else '—'} | "
              f"Scan: {'Done' if r.get('scan') else 'Skipped'} | "
              f"Reports: {r.get('reports', 0)}")
        total_findings += r.get("findings", 0)
        total_reports += r.get("reports", 0)

    print(f"\n  Total reports generated: {total_reports}")
    print(f"\n  Reports directory: {REPORTS_DIR}/")
    print(f"\n{'='*60}")

    if total_reports > 0:
        print(f"\n  {YELLOW}Next steps:{NC}")
        print("  1. Review each report in the reports/ directory")
        print("  2. Manually verify findings before submitting")
        print("  3. Add PoC screenshots where applicable")
        print("  4. Submit via HackerOne program pages")
        print(f"\n{'='*60}\n")


def run_cve_hunt(domain):
    """Chạy lượt nuclei CVE tập trung qua cve_scan.sh."""
    if _scope_blocks_target(domain):
        return False
    script = os.path.join(TOOLS_DIR, "cve_scan.sh")
    if not os.path.isfile(script):
        log("warn", "cve_scan.sh missing — use /intel for CVE intelligence")
        return False

    log("info", f"Running CVE sweep on {domain}...")
    child_env = os.environ.copy()
    if _AUTH_SESSION is not None:
        _AUTH_SESSION.export_to_env(child_env)

    # Dùng argv với shell=False vì domain là dữ liệu người dùng.
    try:
        proc = subprocess.Popen(
            ["bash", script, domain],
            shell=False, cwd=BASE_DIR, env=child_env,
        )
        proc.wait(timeout=900)
        return proc.returncode == 0
    except subprocess.TimeoutExpired:
        proc.kill()
        log("err", f"CVE sweep timed out for {domain}")
        return False


def run_zero_day_fuzzer(domain, deep=False):
    """Chạy fuzzer zero-day cho target; tên chế độ không chứng minh có lỗi mới."""
    if _scope_blocks_target(domain):
        return False
    log("info", f"Running zero-day fuzzer on {domain}...")
    script = os.path.join(TOOLS_DIR, "zero_day_fuzzer.py")

    # Dùng argv với shell=False vì domain là dữ liệu người dùng.
    recon_dir = os.path.join(RECON_DIR, domain)
    cmd = ["python3", script, f"https://{domain}"]
    if os.path.isdir(recon_dir):
        cmd += ["--recon-dir", recon_dir]
    if deep:
        cmd.append("--deep")

    try:
        proc = subprocess.Popen(cmd, shell=False, cwd=BASE_DIR)
        proc.wait(timeout=900)
        return proc.returncode == 0
    except subprocess.TimeoutExpired:
        proc.kill()
        log("err", f"Zero-day fuzzer timed out for {domain}")
        return False


def hunt_target(
    domain,
    quick=False,
    recon_only=False,
    scan_only=False,
    cve_hunt=False,
    zero_day=False,
    skip_leads=False,
    graphql=False,
    swarm=False,
    swarm_workers=6,
):
    """Chạy toàn bộ pipeline trên một mục tiêu."""
    try:
        domain = _validate_target(domain)
    except ValueError as exc:
        log("err", str(exc))
        return {
            "domain": domain,
            "success": False,
            "recon": False,
            "scan": False,
            "leads": False,
            "reports": 0,
        }

    result = {
        "domain": domain,
        "success": True,
        "recon": False,
        "scan": False,
        "leads": False,
        "swarm": False,
        "reports": 0,
    }

    if not scan_only:
        result["recon"] = run_recon(domain, quick=quick)
        if not result["recon"]:
            log("warn", f"Recon had issues for {domain}, continuing anyway...")

        # Bổ sung sau recon: lưu lead để không bỏ quên và đánh dấu công nghệ EOL.
        if not skip_leads and os.path.isdir(os.path.join(RECON_DIR, domain)):
            result["leads"] = ingest_lead_board(domain)
            run_eol_check(domain)

    if recon_only:
        return result

    check_cicd_results(domain)

    if graphql:
        run_graphql_audit(domain)

    result["scan"] = run_vuln_scan(domain, quick=quick)

    # Swarm chia các lead có bộ xác minh tự động cho worker ngắn hạn
    # để kiểm chứng hoặc bác bỏ dựa trên bằng chứng theo quy tắc.
    if swarm:
        result["swarm"] = run_swarm(domain, workers=swarm_workers)

    # Chỉ quét CVE khi được chọn rõ ràng.
    if cve_hunt:
        run_cve_hunt(domain)

    # Fuzzer zero-day tắt mặc định vì dễ có tín hiệu báo nhầm.
    if zero_day:
        log("warn", "Zero-day fuzzer enabled — results require manual verification")
        run_zero_day_fuzzer(domain, deep=not quick)

    result["reports"] = generate_reports(domain)

    return result


def main():
    argv = _normalize_argv(sys.argv[1:])
    parser = argparse.ArgumentParser(
        description="Bug Bounty Hunt Orchestrator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 hunt.py                            Full pipeline (select + hunt)
  python3 hunt.py --target example.com       Hunt specific target
  python3 hunt.py --quick --target example.com  Quick scan
  python3 hunt.py --status                   Show progress
  python3 hunt.py --setup-wordlists          Download wordlists
  python3 hunt.py --graphql --target example.com  Audit GraphQL endpoints from recon
  python3 hunt.py --cve-hunt --target example.com Focused nuclei CVE sweep
        """
    )
    parser.add_argument("--target", type=str, help="Target: FQDN, IP, or CIDR (e.g. example.com, 192.168.1.1, 10.0.0.0/24)")
    parser.add_argument("--quick", action="store_true", help="Quick scan mode (fewer checks)")
    parser.add_argument("--recon-only", action="store_true", help="Only run reconnaissance")
    parser.add_argument("--scan-only", action="store_true", help="Only run vulnerability scanner")
    parser.add_argument("--report-only", action="store_true", help="Only generate reports")
    parser.add_argument("--status", action="store_true", help="Show pipeline status")
    parser.add_argument("--setup-wordlists", action="store_true", help="Download wordlists")
    parser.add_argument("--cve-hunt", action="store_true", help="Run focused nuclei CVE sweep (cve_scan.sh)")
    parser.add_argument("--zero-day", action="store_true", help="Run zero-day fuzzer")
    parser.add_argument("--graphql", action="store_true",
                        help="Run graphql_audit.sh on GraphQL URLs found in recon")
    parser.add_argument("--skip-leads", action="store_true",
                        help="Skip lead_board ingest + EOL check after recon")
    parser.add_argument("--swarm", action="store_true",
                        help="After scan, fan out parallel ephemeral verifiers over the "
                             "lead board (deterministic confirm/kill)")
    parser.add_argument("--swarm-workers", type=int, default=6,
                        help="Number of parallel swarm workers (default 6)")
    parser.add_argument("--select-targets", action="store_true", help="Only run target selection")
    parser.add_argument("--top", type=int, default=10, help="Number of targets to select")
    parser.add_argument("--no-banner", action="store_true",
                        help="Suppress the startup banner (useful for CI / piped output)")
    parser.add_argument("--scope-domain", action="append", default=[],
                        help="In-scope pattern (host, *.host, host:port, host/path, IP, or CIDR). "
                             "Repeat or comma-separate. Enables fail-closed scope enforcement: "
                             "out-of-scope targets are refused and recon URLs are filtered.")
    parser.add_argument("--scope-exclude", action="append", default=[],
                        help="Out-of-scope pattern. Repeat or comma-separate.")
    add_cli_args(parser)
    args = parser.parse_args(argv)

    # Gắn cùng một ScopeChecker cho tiến trình CLI này.
    def _flatten(vals):
        out = []
        for v in vals:
            out += [p.strip() for p in v.split(",") if p.strip()]
        return out

    scope_domains = _flatten(args.scope_domain)
    scope_excludes = _flatten(args.scope_exclude)
    if scope_domains:
        try:
            set_scope_checker(ScopeChecker(scope_domains, excluded_domains=scope_excludes or None))
        except ScopeError as exc:
            parser.error(f"unsafe scope configuration: {exc}")

    # Tạo phiên xác thực một lần rồi truyền cho tiến trình con qua
    # POIROT_AUTH_HEADERS/POIROT_SESSION_ID ở từng lần gọi,
    # giữ cùng session_id giữa recon, scan và bản ghi audit.
    global _AUTH_SESSION
    _AUTH_SESSION = session_from_args(args)

    # Không in banner ở --status/--setup-wordlists hoặc khi bị tắt rõ ràng
    # vì các nhánh tiện ích không cần màn chào.
    _banner_suppressed = args.no_banner or args.status or args.setup_wordlists
    if args.no_banner:
        os.environ["POIROT_NO_BANNER"] = "1"
    if not _banner_suppressed:
        print_banner(
            "Bug Bounty Automation Pipeline",
            target=args.target or "(target selector)",
            steps=[
                ("Recon",    "subdomain enum, URL crawl, tech fingerprint, CVE sweep"),
                ("Leads",    "lead_board ingest → route signals to hunt-* skills"),
                ("Hunt",     "XSS · SQLi · SSRF · IDOR · auth bypass · GraphQL · LLM"),
                ("Validate", "7-Question Gate · 4-gate checklist · kill weak findings"),
                ("Report",   "H1/Bugcrowd/Intigriti template · CVSS 3.1 · PoC + repro"),
            ],
        )

    # Xem trạng thái.
    if args.status:
        show_status()
        return

    # Chuẩn bị wordlist.
    if args.setup_wordlists:
        setup_wordlists()
        return

    if not any((
        args.target,
        args.recon_only,
        args.scan_only,
        args.report_only,
        args.cve_hunt,
        args.zero_day,
        args.select_targets,
    )):
        print("\nQuick start:")
        print("  python3 tools/hunt.py --target target.com")
        print("  python3 tools/hunt.py --scan-only --target target.com")
        print("  python3 tools/hunt.py --status")

    # Kiểm tra công cụ.
    installed, missing = check_tools()
    log("info", f"Tools: {len(installed)}/{len(installed)+len(missing)} installed")
    if missing:
        log("warn", f"Missing tools: {', '.join(missing[:12])}{'…' if len(missing) > 12 else ''}")
        log("warn", "Run: bash tools/external_arsenal.sh  (or --install-hint <tool>)")

    # Hiển thị rõ trạng thái scope: CLI cũ cho phép người vận hành chủ động chạy
    # khi chưa cấu hình, nên phải cảnh báo để không diễn ra âm thầm.
    # Agent và MCP vẫn áp hành vi thiếu scope thì chặn độc lập với CLI.
    _will_send_traffic = any((
        args.target, args.recon_only, args.scan_only,
        args.cve_hunt, args.zero_day, args.select_targets,
    )) and not args.report_only
    if _SCOPE_CHECKER is not None:
        log("info", f"Scope enforcement ON: {', '.join(scope_domains)}")
    elif _will_send_traffic:
        log("warn", "Scope enforcement is OFF — no --scope-domain given. Outbound traffic "
                    "will NOT be scope-filtered. Pass --scope-domain to enforce.")

    # Chỉ chọn mục tiêu.
    if args.select_targets:
        select_targets(top_n=args.top)
        return

    # Chỉ tạo báo cáo.
    if args.report_only:
        if args.target:
            generate_reports(args.target)
        else:
            if os.path.isdir(FINDINGS_DIR):
                for d in os.listdir(FINDINGS_DIR):
                    if os.path.isdir(os.path.join(FINDINGS_DIR, d)):
                        generate_reports(d)
        return

    # Kiểm thử target cụ thể.
    if args.target:
        log("info", f"Hunting target: {args.target}")

        # Chuẩn bị wordlist nếu còn thiếu.
        if not os.path.exists(os.path.join(WORDLIST_DIR, "common.txt")):
            setup_wordlists()

        result = hunt_target(
            args.target,
            quick=args.quick,
            recon_only=args.recon_only,
            scan_only=args.scan_only,
            cve_hunt=args.cve_hunt,
            zero_day=args.zero_day,
            skip_leads=args.skip_leads,
            graphql=args.graphql,
            swarm=args.swarm,
            swarm_workers=args.swarm_workers,
        )
        print_dashboard([result])
        return

    # Pipeline đầy đủ: chọn mục tiêu rồi lần lượt xử lý.
    log("info", "Starting full pipeline...")

    # Chuẩn bị wordlist.
    if not os.path.exists(os.path.join(WORDLIST_DIR, "common.txt")):
        setup_wordlists()

    # Chọn mục tiêu.
    targets = select_targets(top_n=args.top)
    if not targets:
        log("err", "No targets selected. Exiting.")
        sys.exit(1)

    # Kiểm thử từng target.
    results = []
    for i, target in enumerate(targets):
        domains = target.get("scope_domains", [])
        if not domains:
            log("warn", f"No domains for {target.get('name', 'unknown')} — skipping")
            continue

        # Kiểm thử domain chính.
        primary_domain = domains[0]
        log("info", f"[{i+1}/{len(targets)}] Hunting: {target.get('name', primary_domain)}")
        log("info", f"  Domain: {primary_domain}")
        log("info", f"  Program: {target.get('url', 'N/A')}")

        result = hunt_target(
            primary_domain,
            quick=args.quick,
            skip_leads=args.skip_leads,
            graphql=args.graphql,
            swarm=args.swarm,
            swarm_workers=args.swarm_workers,
        )
        results.append(result)

    print_dashboard(results)


if __name__ == "__main__":
    main()
