#!/usr/bin/env python3
"""verifier.py: cổng báo cáo, yêu cầu chứng minh lại finding trước khi cho qua.

Trong luồng nguồn mô tả, /poc tạo gói evidence qua poc_bundler; /verify lấy lại phản hồi và kiểm chứng; /bench đo hành vi cổng trên bộ mẫu; bước report chỉ nhận kết quả đủ điều kiện. Benchmark không tự chứng minh tỷ lệ báo nhầm bằng 0 ngoài mọi tình huống.

Các verdict:
PROVEN: có gói bằng chứng, marker phù hợp có trong cả phản hồi gốc và lần lấy mới; được qua cổng.
REFUTED: đã lấy lại nhưng bằng chứng không còn theo tiêu chí này; giữ khỏi báo cáo.
UNPROVEN: không có gói hoặc không có marker đủ để kiểm chứng; giữ khỏi báo cáo.
INCONCLUSIVE: chưa kiểm lại được vì host không tới được, thiếu secret hoặc method đổi trạng thái chưa được cho phép gửi lại; giữ chờ, không coi là lỗi đã hết.

Chỉ PROVEN là reportable. Marker phải đại diện đúng tác động, không chỉ banner hay dữ liệu người thử tự đưa vào. Khác replay theo dõi một lỗi đã biết qua thời gian, verify quyết định cho một lần liệu finding có được chuyển bước báo cáo. decide() là hàm chính sách có unit test; rederive() mới truy cập mạng qua poc_bundler.capture.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse

_PKG = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # Đường dẫn thư mục poirot.
_TOOLS = os.path.join(_PKG, "tools")
for _p in (_PKG, _TOOLS):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import poc_bundler as poc  # noqa: E402  (merged: capture / parse_raw_request / sha256_hex)
from safe_http import _is_blocked_redirect_target  # noqa: E402  (same SSRF blocklist)


def initial_host_blocked(url: str) -> bool:
    """Kiểm host ban đầu có phải metadata/private/loopback/link-local không. safe_urlopen bảo vệ các hop redirect, nhưng URL trong bundle cũng không đáng tin; phải kiểm host đầu trước khi gửi để bundle bị sửa không dẫn verifier vào 169.254.169.254 hoặc localhost."""
    try:
        return _is_blocked_redirect_target(urlparse(url).hostname)
    except ValueError:
        return True


def _searchable(headers: list[tuple[str, str]], body: str) -> str:
    """Ghép các dòng header với body để kiểm marker của Location, ACAO hoặc Set-Cookie, không chỉ nội dung body."""
    head = "\n".join(f"{n}: {v}" for n, v in (headers or []))
    return head + "\n" + (body or "")

# Các kết luận verifier.
PROVEN = "PROVEN"
REFUTED = "REFUTED"
UNPROVEN = "UNPROVEN"
INCONCLUSIVE = "INCONCLUSIVE"

_REPORTABLE = {PROVEN}
_ICON = {PROVEN: "✅", REFUTED: "❌", UNPROVEN: "🚫", INCONCLUSIVE: "⏸"}

# poc_bundler che secret bằng placeholder có tên biến môi trường; đọc lại giá trị từ env.
_REDACTED_RE = re.compile(r"^‹redacted:\$([A-Z0-9_]+)›$")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Lõi chính sách không dùng I/O.
# ---------------------------------------------------------------------------


@dataclass
class Rederivation:
    """Kết quả quan sát được khi cố tái hiện độc lập một finding."""
    attempted: bool                  # Có thực sự gửi lại request được không?
                                     # 
    reachable: bool = False
    marker_available: bool = False   # Có tín hiệu phù hợp để chứng minh lỗi không?
    marker_in_baseline: bool = False # Marker có nằm trong phản hồi GỐC đã ghi không?
    marker_present: bool = False     # Marker có nằm trong header/body của phản hồi MỚI không?
    status: int | None = None
    fresh_sha256: str | None = None  # Hash của phản hồi thực sự vừa lấy lại.
    detail: str = ""


@dataclass
class Verdict:
    verdict: str
    reportable: bool
    reason: str


def decide(has_bundle: bool, rd: Rederivation) -> Verdict:
    """Đổi trạng thái bằng chứng và kết quả tái hiện thành quyết định reportable. Mọi nhánh đều trả verdict; toàn bộ chính sách được gom vào hàm có thể đọc/kiểm thử độc lập."""
    if not has_bundle:
        return Verdict(UNPROVEN, False, "no evidence bundle — nothing to verify")
    if not rd.attempted:
        return Verdict(INCONCLUSIVE, False, rd.detail or "re-derivation not attempted")
    if not rd.reachable:
        return Verdict(INCONCLUSIVE, False, rd.detail or "endpoint unreachable")
    if not rd.marker_available:
        # Đã gửi lại request nhưng không có tín hiệu đủ để chứng minh lỗi.
        # Theo chính sách phải UNPROVEN, không tự cho qua.
        return Verdict(UNPROVEN, False,
                       "no confirmation marker — cannot independently prove; add --marker")
    if not rd.marker_in_baseline:
        # Marker không có trong phản hồi GỐC, nên xuất hiện ở lần mới
        # không chứng minh chính finding này; có thể là banner server hoặc
        # đầu vào phản chiếu trên trang lỗi. Không tạo PROVEN chỉ từ
        # marker chưa được bằng chứng gốc đối chiếu.
        return Verdict(UNPROVEN, False,
                       "marker not found in the original recorded response — "
                       "can't treat its presence now as proof of this finding")
    if rd.marker_present:
        return Verdict(PROVEN, True,
                       f"marker present in both the original and the fresh response ({rd.status})")
    return Verdict(REFUTED, False, f"marker absent on re-derivation ({rd.status})")


def resolve_headers(headers: list[tuple[str, str]],
                    env: dict[str, str]) -> tuple[list[tuple[str, str]], list[str]]:
    """Đọc secret đã che từ biến môi trường; báo thiếu để kết luận INCONCLUSIVE. Không âm thầm gửi request thiếu auth rồi hiểu nhầm lỗi đã được sửa."""
    resolved, missing = [], []
    for name, value in headers:
        m = _REDACTED_RE.match(value)
        if m:
            var = m.group(1)
            if env.get(var):
                resolved.append((name, env[var]))
            else:
                missing.append(var)
        else:
            resolved.append((name, value))
    return resolved, missing


# ---------------------------------------------------------------------------
# Đọc/ghi bundle và xử lý marker.
# ---------------------------------------------------------------------------


def load_marker(bundle_dir: str, manifest: dict, override: str | None = None) -> str | None:
    """Ưu tiên marker: tham số override, trường manifest, rồi marker.txt sidecar. Có thể dùng lại file sidecar mà replay đã tạo."""
    if override:
        return override
    if manifest.get("marker"):
        return manifest["marker"]
    sidecar = os.path.join(bundle_dir, "marker.txt")
    if os.path.isfile(sidecar):
        with open(sidecar, encoding="utf-8", errors="replace") as fh:
            return fh.read().strip() or None
    return None


def load_bundle(bundle_dir: str) -> dict:
    """Đọc thư mục định dạng poc-bundle/1; ném OSError/ValueError nếu không hợp lệ."""
    with open(os.path.join(bundle_dir, "bundle.json"), encoding="utf-8") as fh:
        manifest = json.load(fh)
    if manifest.get("schema") != "poc-bundle/1":
        raise ValueError("not a poc-bundle/1 manifest")
    with open(os.path.join(bundle_dir, "request.http"), encoding="utf-8",
              errors="replace") as fh:
        ex = poc.parse_raw_request(fh.read())
    meta = manifest.get("exchange", {})
    if meta.get("url"):      # Lấy URL manifest làm chuẩn để giữ đúng scheme.
        ex.url = meta["url"]
    if meta.get("method"):
        ex.method = meta["method"]
    # Dùng cả header/body phản hồi gốc để kiểm marker thực sự thuộc
    # finding này trước khi dùng sự xuất hiện ở lần mới làm bằng chứng.
    original_response = ""
    try:
        with open(os.path.join(bundle_dir, "response.http"), encoding="utf-8",
                  errors="replace") as fh:
            original_response = fh.read()
    except OSError:
        pass
    return {"manifest": manifest, "exchange": ex, "original_response": original_response}


# ---------------------------------------------------------------------------
# Lớp lấy lại qua mạng mỏng, tái dùng capture có guard chống SSRF.
# ---------------------------------------------------------------------------


def rederive(bundle_dir: str, marker: str | None, confirm_unsafe: bool,
             env: dict[str, str], timeout: float = 15) -> Rederivation:
    try:
        bundle = load_bundle(bundle_dir)
    except (OSError, ValueError) as e:
        return Rederivation(attempted=False, detail=f"unreadable bundle: {e}")
    ex = bundle["exchange"]

    if ex.method.upper() in poc.UNSAFE_METHODS and not confirm_unsafe:
        # Không âm thầm gửi lại request đổi trạng thái chỉ để xác minh.
        return Rederivation(attempted=False,
                            detail=f"{ex.method} not re-fired without --confirm-unsafe")

    # Kiểm SSRF ở host ĐẦU TIÊN vì URL bundle là đầu vào không đáng tin.
    if initial_host_blocked(ex.url):
        return Rederivation(attempted=False,
                            detail=f"initial host blocked by SSRF guard: "
                                   f"{urlparse(ex.url).hostname}")

    headers, missing = resolve_headers(ex.request_headers, env)
    if missing:
        return Rederivation(attempted=False,
                            detail="missing secret env var(s): " + ", ".join(sorted(set(missing))))

    # Marker phải có trong header/body GỐC trước; khi đó
    # sự hiện diện ở lần mới mới là bằng chứng đối chiếu của finding này.
    marker_in_baseline = bool(marker) and marker in (bundle.get("original_response") or "")

    try:
        fresh = poc.capture(ex.url, ex.method, headers, ex.request_body or None, timeout)
    except urllib.error.URLError as e:
        return Rederivation(attempted=True, reachable=False,
                            marker_available=bool(marker), marker_in_baseline=marker_in_baseline,
                            detail=str(getattr(e, "reason", e)))
    except Exception as e:  # Một bundle hỏng không được làm lỗi cả lượt sweep.
        return Rederivation(attempted=True, reachable=False,
                            marker_available=bool(marker), marker_in_baseline=marker_in_baseline,
                            detail=f"{type(e).__name__}: {e}")

    # Tìm marker trong cả header lẫn body MỚI để các nhóm dựa header
    # như redirect/CORS/Set-Cookie không bị bác bỏ nhầm.
    fresh_text = _searchable(fresh.response_headers, fresh.response_body)
    return Rederivation(
        attempted=True, reachable=True,
        marker_available=bool(marker),
        marker_in_baseline=marker_in_baseline,
        marker_present=bool(marker) and marker in fresh_text,
        status=fresh.response_status,
        fresh_sha256=poc.sha256_hex(fresh.response_body_bytes) if fresh.response_body_bytes else None,
        detail="",
    )


def verify(bundle_dir: str, marker_override: str | None = None,
           confirm_unsafe: bool = False, env: dict[str, str] | None = None,
           timeout: float = 15) -> dict:
    """Xác minh một bundle; trả dict kết quả và ghi verification.json."""
    env = env if env is not None else dict(os.environ)
    has_bundle = os.path.isfile(os.path.join(bundle_dir, "bundle.json"))
    manifest = {}
    if has_bundle:
        try:
            with open(os.path.join(bundle_dir, "bundle.json"), encoding="utf-8") as fh:
                manifest = json.load(fh)
        except (OSError, ValueError):
            has_bundle = False

    marker = load_marker(bundle_dir, manifest, marker_override) if has_bundle else None
    rd = rederive(bundle_dir, marker, confirm_unsafe, env, timeout) if has_bundle \
        else Rederivation(attempted=False, detail="no bundle")
    v = decide(has_bundle, rd)

    record = {
        "schema": "verification/1",
        "verified_at": now_iso(),
        "verdict": v.verdict,
        "reportable": v.reportable,
        "reason": v.reason,
        "method": "marker-rederivation",
        "marker_used": bool(marker),
        "marker_in_baseline": rd.marker_in_baseline,
        "response_status": rd.status,
        "finding": manifest.get("finding", {}) if has_bundle else {},
        # evidence_sha256 là hash GỐC để gắn bản ghi với bundle cho report gate;
        # rederived_sha256 là hash của nội dung thực sự vừa lấy lại.
        "evidence_sha256": manifest.get("exchange", {}).get("response_sha256"),
        "rederived_sha256": rd.fresh_sha256,
        "rederived_status": rd.status,
        "bundle": bundle_dir,
    }
    if has_bundle:
        try:
            with open(os.path.join(bundle_dir, "verification.json"), "w",
                      encoding="utf-8", newline="\n") as fh:
                json.dump(record, fh, indent=2)
        except OSError:
            pass
    return record


def find_bundles(root: str) -> list[str]:
    import glob
    out = []
    for m in glob.glob(os.path.join(root, "**", "bundle.json"), recursive=True):
        try:
            with open(m, encoding="utf-8") as fh:
                if json.load(fh).get("schema") == "poc-bundle/1":
                    out.append(os.path.dirname(m))
        except (OSError, ValueError):
            continue
    return sorted(out)


# ---------------------------------------------------------------------------
# Giao diện CLI.
# ---------------------------------------------------------------------------


def _print(record: dict) -> None:
    icon = _ICON.get(record["verdict"], "")
    ship = "REPORTABLE" if record["reportable"] else "suppressed"
    print(f"{icon} {record['verdict']}  ({ship})")
    f = record.get("finding") or {}
    if f.get("finding_id") or f.get("target"):
        print(f"    finding: {f.get('finding_id', '—')}  target: {f.get('target', '—')}")
    print(f"    {record['reason']}")


def main(argv=None) -> int:
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

    ap = argparse.ArgumentParser(description="Verifier gate — prove a finding or suppress it.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pc = sub.add_parser("check", help="verify one PoC bundle")
    pc.add_argument("bundle_dir")
    pc.add_argument("--marker", help="signal string that proves the bug (persisted for reuse)")
    pc.add_argument("--confirm-unsafe", action="store_true",
                    help="allow re-firing PUT/DELETE/PATCH during verification")
    pc.add_argument("--require-proof", action="store_true",
                    help="exit 1 unless the verdict is reportable (for gating)")
    pc.add_argument("--timeout", type=float, default=15)
    pc.add_argument("--json", dest="as_json", action="store_true")

    ps = sub.add_parser("sweep", help="verify every PoC bundle under a root")
    ps.add_argument("root", nargs="?", default=os.path.join(poc._REPO, "findings"))
    ps.add_argument("--confirm-unsafe", action="store_true")
    ps.add_argument("--require-proof", action="store_true",
                    help="exit 1 if ANY bundle is not reportable")
    ps.add_argument("--timeout", type=float, default=15)
    ps.add_argument("--json", dest="as_json", action="store_true")

    args = ap.parse_args(argv)

    if args.cmd == "check":
        if args.marker:
            try:
                with open(os.path.join(args.bundle_dir, "marker.txt"), "w",
                          encoding="utf-8", newline="\n") as fh:
                    fh.write(args.marker)
            except OSError:
                pass
        rec = verify(args.bundle_dir, args.marker, args.confirm_unsafe, timeout=args.timeout)
        print(json.dumps(rec, indent=2) if args.as_json else "", end="")
        if not args.as_json:
            _print(rec)
        return 1 if (args.require_proof and not rec["reportable"]) else 0

    if args.cmd == "sweep":
        bundles = find_bundles(args.root)
        if not bundles:
            print(f"[!] no PoC bundles under {args.root}. Create one with /poc.")
            return 0
        records = [verify(d, None, args.confirm_unsafe, timeout=args.timeout) for d in bundles]
        if args.as_json:
            print(json.dumps(records, indent=2))
        else:
            counts: dict[str, int] = {}
            for r in records:
                counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
            summary = "  ".join(f"{_ICON.get(k,'')} {k}:{counts[k]}"
                                for k in (PROVEN, REFUTED, UNPROVEN, INCONCLUSIVE) if k in counts)
            print(f"{len(records)} bundle(s).  {summary}\n")
            for r in records:
                _print(r)
        not_reportable = any(not r["reportable"] for r in records)
        return 1 if (args.require_proof and not_reportable) else 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
