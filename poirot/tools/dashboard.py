#!/usr/bin/env python3
"""Dashboard TUI cập nhật trực tiếp cho /recon và /hunt.

Dùng mã ANSI để vẽ lại cùng một khung terminal. Mỗi giai đoạn chuyển từ chờ [ ], sang chạy với spinner, rồi hoàn thành với số lượng và thời gian; dòng Latest hiển thị log gần nhất.

Có hai cách dùng:
1. Python API: tạo Dashboard(title='HUNT', target='target.com', phases=[('subdomain_enum', 'Tìm subdomain')]); gọi start(), phase_start(), phase_update(), phase_done(), latest() rồi stop().
2. Nối đầu ra script qua chế độ tail:
   POIROT_DASHBOARD=1 bash tools/recon_engine.sh target.com | python3 tools/dashboard.py --tail --kind recon --target target.com

Parser nhận các marker log_info/log_done/log_ok sẵn có của recon_engine.sh và vuln_scanner.sh. Khi stdout không phải TTY, chẳng hạn pipe/file/CI hoặc bị ứng dụng thu lại, công cụ chuyển sang đầu ra văn bản; các dòng log thật vẫn được chuyển tiếp. Dashboard chỉ là lớp trình bày.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

# ── Mã điều khiển ANSI ──

ESC = "\033"
CSI = ESC + "["
HIDE_CURSOR = CSI + "?25l"
SHOW_CURSOR = CSI + "?25h"
CLEAR_LINE = CSI + "2K"
CURSOR_UP = lambda n: f"{CSI}{n}A"
CURSOR_COL1 = "\r"

# Màu khớp script Bash để giao diện nhất quán.
GREEN = CSI + "0;32m"
RED = CSI + "0;31m"
YELLOW = CSI + "1;33m"
CYAN = CSI + "0;36m"
DIM = CSI + "2m"
BOLD = CSI + "1m"
RESET = CSI + "0m"

SPINNER_FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


# ── Tính độ rộng có xét ANSI, dùng chung cho banner và dashboard ──

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _visible_len(s: str) -> int:
    return len(_ANSI_RE.sub("", s))


def _pad_to(s: str, width: int) -> str:
    vis = _visible_len(s)
    if vis >= width:
        plain = _ANSI_RE.sub("", s)
        return plain[:width]
    return s + " " * (width - vis)


# ── Banner lúc khởi động ──
#
# Chữ khối màu xanh poirot được vẽ sẵn để không cần dependency
# như figlet/pyfiglet. Mỗi chữ rộng bảy cột, cộng một cột cách.
# Muốn đổi chữ thì sửa bảng LETTERS; có giới hạn theo độ rộng terminal.

_LETTERS = {'V': ['██   ██', '██   ██', '██   ██', '██   ██', ' ██ ██ ', '  ███  '], 'I': ['███████', '  ███  ', '  ███  ', '  ███  ', '  ███  ', '███████'], 'E': ['███████', '██     ', '██████ ', '██     ', '██     ', '███████']}
_LETTERS.update({
    "B": [
        "██████ ",
        "██   ██",
        "██████ ",
        "██████ ",
        "██   ██",
        "██████ ",
    ],
    "H": [
        "██   ██",
        "██   ██",
        "███████",
        "███████",
        "██   ██",
        "██   ██",
    ],
    "U": [
        "██   ██",
        "██   ██",
        "██   ██",
        "██   ██",
        "██   ██",
        "███████",
    ],
    "N": [
        "███   █",
        "████  █",
        "██ ██ █",
        "██  ███",
        "██   ██",
        "██   ██",
    ],
    "T": [
        "███████",
        "  ███  ",
        "  ███  ",
        "  ███  ",
        "  ███  ",
        "  ███  ",
    ],
    " ": [
        "       ",
        "       ",
        "       ",
        "       ",
        "       ",
        "       ",
    ],
})


_LETTERS.update({
    "A": [
        " █████ ",
        "██   ██",
        "██   ██",
        "███████",
        "██   ██",
        "██   ██"
    ],
    "G": [
        " ██████",
        "██     ",
        "██  ███",
        "██   ██",
        "██   ██",
        " █████ "
    ],
    "E": [
        "███████",
        "██     ",
        "██████ ",
        "██     ",
        "██     ",
        "███████"
    ],
    "N": [
        "███   █",
        "████  █",
        "██ ██ █",
        "██  ███",
        "██   ██",
        "██   ██"
    ],
    "T": [
        "███████",
        "  ███  ",
        "  ███  ",
        "  ███  ",
        "  ███  ",
        "  ███  "
    ],
    "I": [
        "███████",
        "  ███  ",
        "  ███  ",
        "  ███  ",
        "  ███  ",
        "███████"
    ],
    "C": [
        " ██████",
        "██     ",
        "██     ",
        "██     ",
        "██     ",
        " ██████"
    ],
    "P": [
        "██████ ",
        "██   ██",
        "██   ██",
        "██████ ",
        "██     ",
        "██     "
    ],
    "S": [
        " ██████",
        "██     ",
        " █████ ",
        "     ██",
        "     ██",
        "██████ "
    ]
})

_LETTERS.update({
    "P": [
        "██████ ",
        "██   ██",
        "██   ██",
        "██████ ",
        "██     ",
        "██     "
    ],
    "O": [
        " █████ ",
        "██   ██",
        "██   ██",
        "██   ██",
        "██   ██",
        " █████ "
    ],
    "I": [
        "███████",
        "  ███  ",
        "  ███  ",
        "  ███  ",
        "  ███  ",
        "███████"
    ],
    "R": [
        "██████ ",
        "██   ██",
        "██   ██",
        "██████ ",
        "██  ██ ",
        "██   ██"
    ],
    "T": [
        "███████",
        "  ███  ",
        "  ███  ",
        "  ███  ",
        "  ███  ",
        "  ███  "
    ]
})

def _render_bigtext(text: str) -> list:
    """Vẽ chữ ASCII dạng khối cao sáu dòng; ký tự chưa hỗ trợ thành khoảng trắng."""
    rows = ["", "", "", "", "", ""]
    for ch in text.upper():
        glyph = _LETTERS.get(ch, _LETTERS[" "])
        for i in range(6):
            rows[i] += glyph[i] + " "
    return rows


def print_banner(
    target: str = "",
    mode: str = "full",
    output_dir: str = "",
    auth: bool = False,
    extra_lines: Optional[list] = None,
    title: str = "poirot",
    tagline: str = "+ Recon. Hunt. Validate. Report. +",
    version: str = "v4.3",
):
    """In banner khởi động theo phong cách OpenClaude: chữ khối xanh, dòng giới thiệu, bảng target/mode/output/auth, trạng thái và phiên bản. Kết quả gửi tới stdout; cách hiển thị màu phụ thuộc terminal."""
    out = []

    # Tiêu đề lớn.
    for row in _render_bigtext(title):
        out.append(f"{GREEN}{BOLD}{row}{RESET}")

    # Dòng giới thiệu.
    out.append("")
    out.append(f"{DIM}{tagline}{RESET}")
    out.append("")

    # Khung thông tin tương tự Provider/Model/Endpoint của OpenClaude.
    panel = []
    if target:
        panel.append(("Target",  f"{CYAN}{target}{RESET}"))
    panel.append(("Mode",    f"{YELLOW}{mode}{RESET}"))
    if output_dir:
        panel.append(("Output", f"{CYAN}{output_dir}{RESET}"))
    panel.append(("Auth",    f"{GREEN}session loaded{RESET}" if auth else f"{DIM}none{RESET}"))
    if extra_lines:
        for k, v in extra_lines:
            panel.append((k, v))

    label_width = max(len(k) for k, _ in panel) + 2
    panel_width = 56
    out.append(f"{GREEN}┌{'─' * (panel_width - 2)}┐{RESET}")
    for k, v in panel:
        label = f"{DIM}{k:<{label_width}}{RESET}"
        line = f" {label}{v}"
        pad = panel_width - 2 - _visible_len(line)
        out.append(f"{GREEN}│{RESET}{line}{' ' * max(0, pad)}{GREEN}│{RESET}")
    out.append(f"{GREEN}└{'─' * (panel_width - 2)}┘{RESET}")

    # Nhãn trạng thái: chấm xanh, Ready và gợi ý.
    out.append("")
    status = f" {GREEN}●{RESET} local   {GREEN}Ready{RESET}   {DIM}type /hunt to begin{RESET}"
    out.append(status)
    out.append("")
    out.append(f"{DIM}poirot {version}{RESET}")
    out.append("")

    sys.stdout.write("\n".join(out) + "\n")
    sys.stdout.flush()


# ── Dữ liệu ──

@dataclass
class Phase:
    key: str
    label: str
    state: str = "pending"  # Trạng thái: pending, running, done, failed hoặc skipped.
    note: str = ""
    elapsed: str = ""
    started_at: float = 0.0


@dataclass
class Dashboard:
    title: str
    target: str
    phases: list  # Danh sách cặp (key, label), giữ thứ tự khai báo.
    width: int = 64
    refresh_hz: float = 10.0

    # Dữ liệu dùng nội bộ.
    _phases: dict = field(default_factory=dict, init=False)
    _phase_order: list = field(default_factory=list, init=False)
    _latest: str = field(default="", init=False)
    _start_ts: float = field(default=0.0, init=False)
    _spinner_idx: int = field(default=0, init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _thread: Optional[threading.Thread] = field(default=None, init=False)
    _stop: threading.Event = field(default_factory=threading.Event, init=False)
    _rendered_lines: int = field(default=0, init=False)
    _is_tty: bool = field(default=False, init=False)
    _failed: bool = field(default=False, init=False)

    def __post_init__(self):
        self._is_tty = sys.stdout.isatty() and os.environ.get("TERM", "") != "dumb"
        for key, label in self.phases:
            self._phases[key] = Phase(key=key, label=label)
            self._phase_order.append(key)

        cols = shutil.get_terminal_size((self.width, 24)).columns
        # Khung khó đọc dưới 50 cột; giới hạn chiều rộng theo terminal với min/max phù hợp.
        self.width = max(50, min(self.width, cols))

    # ── Vòng đời dashboard ──

    def start(self):
        self._start_ts = time.time()
        if not self._is_tty:
            # Không phải TTY: chỉ in banner một lần rồi trả về;
            # chuyển trạng thái sẽ thành dòng văn bản qua _emit_plain().
            print(f"{BOLD}{self.title}{RESET}  {self.target}", flush=True)
            return
        sys.stdout.write(HIDE_CURSOR)
        sys.stdout.flush()
        self._thread = threading.Thread(target=self._render_loop, daemon=True)
        self._thread.start()

    def stop(self, ok: bool = True):
        if self._is_tty:
            self._stop.set()
            if self._thread:
                self._thread.join(timeout=1.0)
            with self._lock:
                self._render(final=True)
            sys.stdout.write(SHOW_CURSOR)
            sys.stdout.flush()
        else:
            elapsed = self._fmt_elapsed(time.time() - self._start_ts)
            status = "DONE" if ok else "FAILED"
            print(f"{BOLD}{self.title} {status}{RESET}  {self.target}  elapsed {elapsed}", flush=True)

    # ── Sự kiện của từng giai đoạn ──

    def phase_start(self, key: str, note: str = ""):
        with self._lock:
            p = self._phases.get(key)
            if not p:
                return
            p.state = "running"
            p.note = note
            p.started_at = time.time()
        self._emit_plain(f"{CYAN}[*]{RESET} {p.label}")

    def phase_update(self, key: str, note: str):
        with self._lock:
            p = self._phases.get(key)
            if not p:
                return
            p.note = note
            if p.state == "pending":
                p.state = "running"
                p.started_at = time.time()

    def phase_done(self, key: str, note: str = "", elapsed: Optional[str] = None):
        with self._lock:
            p = self._phases.get(key)
            if not p:
                return
            if elapsed is None and p.started_at:
                elapsed = self._fmt_elapsed(time.time() - p.started_at)
            p.state = "done"
            p.note = note or p.note
            p.elapsed = elapsed or ""
        self._emit_plain(f"  {GREEN}[✓]{RESET} {p.label}  {p.note}  {p.elapsed}")

    def phase_skip(self, key: str, reason: str = ""):
        with self._lock:
            p = self._phases.get(key)
            if not p:
                return
            p.state = "skipped"
            p.note = reason
        self._emit_plain(f"  {DIM}[—] {p.label}  {reason}{RESET}")

    def phase_fail(self, key: str, reason: str = ""):
        with self._lock:
            p = self._phases.get(key)
            if p:
                p.state = "failed"
                p.note = reason
                if p.started_at:
                    p.elapsed = self._fmt_elapsed(time.time() - p.started_at)
            self._failed = True
        self._emit_plain(f"  {RED}[✗]{RESET} {p.label}  {reason}")

    def latest(self, line: str):
        with self._lock:
            self._latest = line.strip()

    # ── Kết xuất ──

    def _render_loop(self):
        interval = 1.0 / max(1.0, self.refresh_hz)
        while not self._stop.is_set():
            with self._lock:
                self._spinner_idx = (self._spinner_idx + 1) % len(SPINNER_FRAMES)
                self._render()
            time.sleep(interval)

    def _render(self, final: bool = False):
        # Đưa con trỏ lên để ghi đè khung trước.
        out = []
        if self._rendered_lines:
            out.append(CURSOR_UP(self._rendered_lines))
            out.append(CURSOR_COL1)

        w = self.width
        inner = w - 2  # Tính cả hai ký tự góc khung.

        elapsed = self._fmt_elapsed(time.time() - self._start_ts)
        header = f"  {BOLD}{self.title}{RESET}  {self.target}"
        right = f"elapsed {elapsed}  "
        header_padded = self._pad_to(header, inner - self._visible_len(right)) + right

        spinner = SPINNER_FRAMES[self._spinner_idx]
        lines = []
        lines.append("╔" + "═" * (w - 2) + "╗")
        lines.append("║" + header_padded + "║")
        lines.append("╠" + "═" * (w - 2) + "╣")

        for key in self._phase_order:
            p = self._phases[key]
            if p.state == "done":
                mark = f"{GREEN}[✓]{RESET}"
            elif p.state == "running":
                mark = f"{CYAN}[{spinner}]{RESET}"
            elif p.state == "failed":
                mark = f"{RED}[✗]{RESET}"
            elif p.state == "skipped":
                mark = f"{DIM}[—]{RESET}"
            else:
                mark = f"{DIM}[ ]{RESET}"

            label = p.label
            note = p.note if p.state != "pending" else ""
            elapsed_col = p.elapsed if p.state == "done" else ("running" if p.state == "running" else "")
            row = f" {mark} {label:<22} {note:<22}{elapsed_col}"
            lines.append("║" + self._pad_to(row, inner) + "║")

        lines.append("╠" + "═" * (w - 2) + "╣")
        latest = self._latest or ""
        latest_disp = f" {DIM}Latest:{RESET} {latest}"
        lines.append("║" + self._pad_to(latest_disp, inner) + "║")
        lines.append("╚" + "═" * (w - 2) + "╝")

        # Xóa từng dòng trước khi ghi để không còn ký tự thừa
        # khi nội dung mới ngắn hơn khung trước.
        for ln in lines:
            out.append(CLEAR_LINE + ln + "\n")

        sys.stdout.write("".join(out))
        sys.stdout.flush()
        self._rendered_lines = len(lines)

    # ── Hàm hỗ trợ ──

    def _emit_plain(self, line: str):
        """Ở chế độ không TTY, in chuyển giai đoạn thành dòng thường để log vẫn đủ thông tin khi đưa vào file hoặc được ứng dụng thu lại."""
        if not self._is_tty:
            print(line, flush=True)

    @staticmethod
    def _fmt_elapsed(seconds: float) -> str:
        if seconds < 60:
            return f"{int(seconds)}s"
        m, s = divmod(int(seconds), 60)
        if m < 60:
            return f"{m:02d}:{s:02d}"
        h, m = divmod(m, 60)
        return f"{h:02d}:{m:02d}:{s:02d}"

    # Hàm tính chiều rộng ở cấp module, dùng chung cho banner và dashboard.
    _visible_len = staticmethod(_visible_len)
    _pad_to = staticmethod(_pad_to)


# ── Đọc log Bash ở chế độ tail ──

# Các phase recon khớp dòng log_info dạng Phase N: Name của recon_engine.sh.
# Thứ tự theo đúng pipeline script.
RECON_PHASES = [
    ("subdomain_enum", "Subdomain enum"),
    ("live_probe",     "Live host probe"),
    ("port_scan",      "Port scan"),
    ("url_collect",    "URL collection"),
    ("js_analysis",    "JS analysis"),
    ("dir_fuzz",       "Directory fuzz"),
    ("config_expose",  "Config exposure"),
    ("param_discover", "Parameter discovery"),
    ("cicd_scan",      "CI/CD scan"),
    ("nuclei",         "Nuclei sweep"),
    ("takeover",       "Takeover check"),
]

# Ánh xạ Phase N tới khóa phase; phase 6.5 gộp vào config_expose.
RECON_PHASE_BY_NUM = {
    "1":   "subdomain_enum",
    "2":   "live_probe",
    "3":   "port_scan",
    "4":   "url_collect",
    "5":   "js_analysis",
    "6":   "dir_fuzz",
    "6.5": "config_expose",
    "7":   "param_discover",
    "8":   "cicd_scan",
    "9":   "nuclei",
    "10":  "takeover",
}

# Các giai đoạn của scanner lỗ hổng.
SCAN_PHASES = [
    ("upload",  "Upload surface"),
    ("xss",     "XSS"),
    ("sqli",    "SQL injection"),
    ("ssti",    "SSTI"),
    ("cms",     "CMS / MSF"),
    ("mfa",     "MFA bypass"),
    ("saml",    "SAML / SSO"),
]

SCAN_CHECK_BY_NUM = {
    "0": "upload",
    "1": "xss",
    "2": "sqli",
    "3": "xss",  # Tiêu đề Check 3: XSS thuộc cùng phase.
    "4": "ssti",
    "7": "cms",
    "8": "mfa",
    "9": "saml",
}

PHASE_RE = re.compile(r"\bPhase\s+([0-9]+(?:\.[0-9]+)?)\s*:\s*(.+)$")
CHECK_RE = re.compile(r"\bCheck\s+([0-9]+)\s*:\s*(.+)$")
DONE_RE = re.compile(r"\[✓\]\s+(.+)$")
INFO_RE = re.compile(r"\[\*\]\s+(.+)$")
OK_RE = re.compile(r"\[\+\]\s+(.+)$")


def _strip_ansi(s: str) -> str:
    return _ANSI_RE.sub("", s)


def _summarize_done(text: str) -> str:
    """Thử rút số lượng/ghi chú ngắn từ log_done, ví dụ subfinder: 1019 subdomains hoặc Live hosts: 318."""
    # Bỏ ANSI và khoảng trắng thừa phía cuối.
    text = text.strip()
    return text[:30]


class TailParser:
    """Đọc đầu ra Bash từng dòng và cập nhật Dashboard."""

    def __init__(self, dashboard: Dashboard, phase_map: dict):
        self.db = dashboard
        self.phase_map = phase_map  # Ánh xạ chuỗi số phase sang khóa phase.
        self._current: Optional[str] = None

    def feed(self, raw: str):
        line = _strip_ansi(raw).rstrip("\n")
        if not line:
            return

        # Luôn chuyển tiếp dòng log khi không phải TTY để người dùng xem đủ
        # đầu ra script dưới dashboard. Ở TTY, dashboard quản lý stdout,
        # nên chỉ lưu dòng mới nhất để hiển thị ở Latest
        # thay vì in thêm ra ngoài khung.
        if self.db._is_tty:
            self.db.latest(line.strip())
        else:
            print(raw, end="" if raw.endswith("\n") else "\n", flush=True)

        m = PHASE_RE.search(line) or CHECK_RE.search(line)
        if m:
            num = m.group(1)
            key = self.phase_map.get(num)
            if key:
                # Nếu đang ở phase trước thì đánh dấu hoàn thành theo suy đoán,
                # vì script Bash không có marker kết thúc phase riêng.
                if self._current and self._current != key:
                    self.db.phase_done(self._current)
                self._current = key
                self.db.phase_start(key)
            return

        d = DONE_RE.search(line)
        if d and self._current:
            self.db.phase_update(self._current, note=_summarize_done(d.group(1)))
            return


# ── CLI: chế độ --tail ──

def _cli_tail(kind: str, target: str):
    if kind == "recon":
        phases = RECON_PHASES
        phase_map = RECON_PHASE_BY_NUM
        title = "RECON"
    elif kind == "scan":
        phases = SCAN_PHASES
        phase_map = SCAN_CHECK_BY_NUM
        title = "HUNT (scan)"
    else:
        print(f"Unknown --kind: {kind}", file=sys.stderr)
        sys.exit(2)

    db = Dashboard(title=title, target=target, phases=phases)
    db.start()
    parser = TailParser(db, phase_map)
    try:
        for raw in sys.stdin:
            parser.feed(raw)
        # Hết luồng: đóng phase cuối nếu nó vẫn đang chạy.
        if parser._current:
            db.phase_done(parser._current)
        db.stop(ok=True)
    except KeyboardInterrupt:
        db.stop(ok=False)
        sys.exit(130)


def main():
    p = argparse.ArgumentParser(description="Live TUI dashboard for /recon and /hunt")
    p.add_argument("--tail", action="store_true",
                   help="Read bash script output from stdin and render a dashboard")
    p.add_argument("--kind", choices=["recon", "scan"], default="recon",
                   help="Which phase map to use (default: recon)")
    p.add_argument("--target", default="(unknown)",
                   help="Target label to display in the dashboard header")
    args = p.parse_args()

    if args.tail:
        _cli_tail(args.kind, args.target)
        return

    # Không có --tail: in hướng dẫn rồi kết thúc.
    p.print_help()


if __name__ == "__main__":
    main()
