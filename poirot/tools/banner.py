"""Banner CLI dùng chung: logo ASCII poirot với chuyển màu đỏ sang vàng.

Ví dụ:
    from tools.banner import print_banner
    print_banner(
        'Quy trình kiểm thử bug bounty',
        target='example.com',
        steps=[('Recon', 'Tìm subdomain, URL và công nghệ'),
               ('Hunt', 'Thử XSS, SQLi, SSRF, IDOR và LLM')],
    )

Tôn trọng NO_COLOR và dùng văn bản đơn giản khi stdout không phải terminal tương tác.
"""

from __future__ import annotations

import os
import sys
from typing import Iterable, Optional, Sequence, Tuple, Union

_LOGO = [
    "██████   █████  ███████ ██████   █████  ███████",
    "██   ██ ██   ██   ███   ██   ██ ██   ██   ███  ",
    "██   ██ ██   ██   ███   ██   ██ ██   ██   ███  ",
    "██████  ██   ██   ███   ██████  ██   ██   ███  ",
    "██      ██   ██   ███   ██  ██  ██   ██   ███  ",
    "██       █████  ███████ ██   ██  █████    ███  "
]
_LOGO_WIDTH = max(len(line) for line in _LOGO)

# Dải đỏ → cam → vàng cho terminal hỗ trợ 256 màu.
_GRADIENT_256 = [
    "\033[38;5;196m", "\033[38;5;202m", "\033[38;5;208m",
    "\033[38;5;214m", "\033[38;5;220m", "\033[38;5;226m",
]
# Bảng tám màu dự phòng khi terminal không hỗ trợ 256 màu.
_GRADIENT_8 = [
    "\033[1;31m", "\033[0;31m", "\033[1;33m",
    "\033[0;33m", "\033[1;33m", "\033[0;33m",
]

_CYAN = "\033[1;36m"
_MAGENTA = "\033[1;35m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_NC = "\033[0m"

_TAG = "poirot · Trợ lý kiểm thử bảo mật bằng AI"


def _use_color(stream) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def _should_skip(stream) -> bool:
    # Không in banner lặp lại trong cùng cây tiến trình cha–con.
    if os.environ.get("POIROT_BANNER_SHOWN"):
        return True
    # Không in banner vào pipe/file để log và dữ liệu cho parser không bị nhiễu.
    if not getattr(stream, "isatty", lambda: False)():
        return True
    if os.environ.get("POIROT_NO_BANNER"):
        return True
    return False


def _palette(stream):
    if not _use_color(stream):
        return [""] * 6, "", "", "", "", ""
    term = os.environ.get("TERM", "")
    colorterm = os.environ.get("COLORTERM", "")
    use_256 = "256" in term or colorterm in ("truecolor", "24bit") or term.startswith("xterm")
    grad = _GRADIENT_256 if use_256 else _GRADIENT_8
    return grad, _CYAN, _MAGENTA, _BOLD, _DIM, _NC


def _center(text: str, width: int) -> str:
    pad = max(0, (width - len(text)) // 2)
    return " " * pad + text


Step = Union[str, Tuple[str, str]]


def print_banner(subtitle: Optional[str] = None, target: Optional[str] = None,
                 steps: Optional[Sequence[Step]] = None, stream=None) -> None:
    """In banner poirot.
    
    subtitle: chú thích một dòng màu cyan dưới logo.
    target: host/domain đang kiểm tra, in màu magenta.
    steps: danh sách nhãn hoặc cặp (nhãn, mô tả), hiển thị thành quy trình đánh số bên dưới.
    """
    if stream is None:
        stream = sys.stdout
    if _should_skip(stream):
        return
    grad, cyan, magenta, bold, dim, nc = _palette(stream)

    print(file=stream)
    for index, row in enumerate(_LOGO):
        color = grad[index % len(grad)]
        print(f"  {color}{row}{nc}", file=stream)

    if subtitle:
        bar = "─" * _LOGO_WIDTH
        print(f"  {cyan}{bar}{nc}", file=stream)
        print(f"  {cyan}{_center(subtitle, _LOGO_WIDTH)}{nc}", file=stream)

    print(f"  {dim}{_center(_TAG, _LOGO_WIDTH)}{nc}", file=stream)
    if target:
        line = f"▸ target: {target}"
        print(f"  {magenta}{_center(line, _LOGO_WIDTH)}{nc}", file=stream)

    if steps:
        normalized: list = []
        for s in steps:
            if isinstance(s, tuple):
                normalized.append((str(s[0]), str(s[1]) if len(s) > 1 else ""))
            else:
                normalized.append((str(s), ""))
        label_width = max(len(label) for label, _ in normalized)
        print(file=stream)
        print(f"  {dim}{_center('── Workflow ──', _LOGO_WIDTH)}{nc}", file=stream)
        for idx, (label, desc) in enumerate(normalized, 1):
            num = f"{cyan}{idx}.{nc}"
            label_col = f"{bold}{label:<{label_width}}{nc}"
            desc_col = f"{dim}{desc}{nc}" if desc else ""
            print(f"   {num}  {label_col}  {desc_col}", file=stream)

    print(file=stream)
    # Đánh dấu đã in để tiến trình con qua subprocess.run/os.execvp bỏ qua.
    os.environ["POIROT_BANNER_SHOWN"] = "1"


if __name__ == "__main__":
    # Xem trước: python3 -m tools.banner [subtitle] [target].
    sub = sys.argv[1] if len(sys.argv) > 1 else "Bug Bounty Automation Pipeline"
    tgt = sys.argv[2] if len(sys.argv) > 2 else None
    demo_steps = [
        ("Recon",    "subdomain enum, URL crawl, tech fingerprint, CVE sweep"),
        ("Hunt",     "XSS · SQLi · SSRF · IDOR · auth bypass · LLM probes"),
        ("Validate", "7-Question Gate · 4-gate checklist · kill weak findings"),
        ("Report",   "H1/Bugcrowd/Intigriti template · CVSS 3.1 · PoC + repro"),
    ]
    print_banner(sub, target=tgt, steps=demo_steps)
