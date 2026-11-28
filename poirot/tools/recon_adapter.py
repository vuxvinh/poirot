#!/usr/bin/env python3
"""recon_adapter.py: chuẩn hóa đầu ra recon về giao diện đọc thống nhất.

Giải quyết TODO-5: recon_engine.sh ghi dữ liệu trong thư mục lồng nhau, trong khi recon-agent.md từng mong file phẳng. Adapter đọc cả hai và trả ReconData.

Dạng theo target ưu tiên: recon/<target>/subdomains.txt, live-hosts.txt, urls.txt, nuclei.txt, technologies.txt. Dạng phẳng cũ: recon/<target>-subdomains.txt, <target>-live-hosts.txt, <target>-urls.txt. Lớp ReconAdapter bên dưới còn hỗ trợ cây nhiều thư mục con của recon_engine.sh.

Ví dụ:
    from tools.recon_adapter import load_recon
    data = load_recon('example.com', recon_dir='recon')
    print(data.subdomains)
    print(data.live_hosts)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ReconData:
    target: str
    subdomains: list[str] = field(default_factory=list)
    live_hosts: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    nuclei_findings: list[str] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)
    source_format: str = "unknown"  # Kiểu bố trí: nested, flat hoặc empty.

    @property
    def is_empty(self) -> bool:
        return not any([self.subdomains, self.live_hosts, self.urls])

    def summary(self) -> str:
        return (
            f"ReconData({self.target}): "
            f"{len(self.subdomains)} subdomains, "
            f"{len(self.live_hosts)} live hosts, "
            f"{len(self.urls)} URLs, "
            f"{len(self.nuclei_findings)} nuclei findings "
            f"[format={self.source_format}]"
        )


def _read_lines(path: Path) -> list[str]:
    """Đọc dòng không rỗng/không phải comment; thiếu file trả danh sách rỗng."""
    if not path.exists():
        return []
    with path.open() as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]


def _load_nested(target: str, recon_dir: Path) -> ReconData | None:
    """Thử đọc dạng recon/<target>/subdomains.txt và các file tương ứng."""
    target_dir = recon_dir / target
    if not target_dir.is_dir():
        return None

    data = ReconData(
        target=target,
        subdomains=_read_lines(target_dir / "subdomains.txt"),
        live_hosts=_read_lines(target_dir / "live-hosts.txt"),
        urls=_read_lines(target_dir / "urls.txt"),
        nuclei_findings=_read_lines(target_dir / "nuclei.txt"),
        technologies=_read_lines(target_dir / "technologies.txt"),
        source_format="nested",
    )
    return data if not data.is_empty else None


def _load_flat(target: str, recon_dir: Path) -> ReconData | None:
    """Thử dạng phẳng cũ recon/<target>-subdomains.txt và các file tương ứng."""
    safe = target.replace(".", "-")
    subdomains   = _read_lines(recon_dir / f"{safe}-subdomains.txt")
    live_hosts   = _read_lines(recon_dir / f"{safe}-live-hosts.txt")
    urls         = _read_lines(recon_dir / f"{safe}-urls.txt")
    nuclei       = _read_lines(recon_dir / f"{safe}-nuclei.txt")
    technologies = _read_lines(recon_dir / f"{safe}-technologies.txt")

    if not any([subdomains, live_hosts, urls]):
        return None

    return ReconData(
        target=target,
        subdomains=subdomains,
        live_hosts=live_hosts,
        urls=urls,
        nuclei_findings=nuclei,
        technologies=technologies,
        source_format="flat",
    )


def load_recon(target: str, recon_dir: str | Path = "recon") -> ReconData:
    """Đọc recon của target, tự nhận diện bố trí. Ưu tiên thư mục recon/<target>/, sau đó file phẳng recon/<target>-*.txt, cuối cùng ReconData rỗng. target là domain; recon_dir mặc định recon. Điền mọi dữ liệu có sẵn vào ReconData trả về."""
    recon_path = Path(recon_dir)

    data = _load_nested(target, recon_path)
    if data:
        return data

    data = _load_flat(target, recon_path)
    if data:
        return data

    return ReconData(target=target, source_format="empty")


def normalize_to_nested(data: ReconData, recon_dir: str | Path = "recon") -> Path:
    """Ghi ReconData thành bố trí thư mục theo target chuẩn, phục vụ chuyển dữ liệu dạng phẳng cũ. Trả đường dẫn thư mục target đã tạo."""
    recon_path = Path(recon_dir)
    target_dir = recon_path / data.target
    target_dir.mkdir(parents=True, exist_ok=True)

    def write(filename: str, lines: list[str]) -> None:
        if lines:
            (target_dir / filename).write_text("\n".join(lines) + "\n")

    write("subdomains.txt", data.subdomains)
    write("live-hosts.txt", data.live_hosts)
    write("urls.txt", data.urls)
    write("nuclei.txt", data.nuclei_findings)
    write("technologies.txt", data.technologies)

    return target_dir


# ── Giao diện dòng lệnh ──

if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        description="Inspect or migrate recon output to canonical nested format."
    )
    parser.add_argument("target", help="Target domain (e.g. example.com)")
    parser.add_argument("--recon-dir", default="recon", help="Recon directory (default: recon)")
    parser.add_argument(
        "--migrate",
        action="store_true",
        help="Migrate flat-format recon to nested canonical format",
    )
    args = parser.parse_args()

    data = load_recon(args.target, args.recon_dir)
    print(data.summary())

    if data.source_format == "empty":
        print("No recon data found.")
        sys.exit(1)

    if args.migrate and data.source_format == "flat":
        dest = normalize_to_nested(data, args.recon_dir)
        print(f"Migrated to nested format: {dest}")
    elif args.migrate and data.source_format == "nested":
        print("Already in canonical nested format — nothing to migrate.")


# ── Adapter cho cây nhiều thư mục con của recon_engine.sh ──
#
# recon_engine.sh ghi cây dữ liệu phong phú hơn theo từng target:
# Các file <target>/subdomains/all.txt, live/urls.txt và live/httpx_full.txt.
# Các file <target>/urls/all.txt, urls/with_params.txt và urls/js_files.txt.
# Các file <target>/urls/api_endpoints.txt và urls/sensitive_paths.txt.
# Các file <target>/js/potential_secrets.txt và params/interesting_params.txt.
# Tệp <target>/exposure/config_files.txt.
#
# ReconAdapter cung cấp hàm đọc có kiểu và bước normalize()
# để tạo file dẫn xuất mà brain.py cần: priority/, api_specs/,
# urls/graphql.txt, subdomains/resolved.txt. Khác load_recon() phía trên
# vốn đọc dạng chuẩn đơn giản, mỗi nhóm một file.


class ReconAdapter:
    """Đọc và chuẩn hóa đầu ra recon từ cây nhiều thư mục con."""

    GRAPHQL_HINTS = ("/graphql", "/gql", "/v1/graphql", "/api/graphql")

    def __init__(self, recon_dir: str | Path):
        self.recon_dir = Path(recon_dir)

    # ── Phần dùng nội bộ ──

    def _read_unique(self, *paths: Path) -> list[str]:
        """Đọc file đầu tiên tồn tại, bỏ dòng rỗng và mục trùng nhưng giữ thứ tự."""
        for p in paths:
            if p.exists():
                with p.open() as f:
                    lines = [ln.strip() for ln in f if ln.strip()]
                return list(dict.fromkeys(lines))
        return []

    @staticmethod
    def _first_token(line: str) -> str:
        """Lấy token đầu tiên phân cách bởi khoảng trắng, thường là URL trong đầu ra httpx."""
        return line.split()[0] if line.strip() else ""

    # ── Các hàm đọc ──

    def get_subdomains(self) -> list[str]:
        return self._read_unique(self.recon_dir / "subdomains" / "all.txt")

    def get_resolved_subdomains(self) -> list[str]:
        return self._read_unique(
            self.recon_dir / "subdomains" / "resolved.txt",
            self.recon_dir / "subdomains" / "all.txt",
        )

    def get_live_hosts(self) -> list[str]:
        # Ưu tiên danh sách URL sạch; nếu thiếu thì rút URL từ
        # đầu ra httpx đầy đủ như https://x [200] [json].
        clean = self._read_unique(self.recon_dir / "live" / "urls.txt")
        if clean:
            return clean
        for src in (self.recon_dir / "live" / "httpx_full.txt", self.recon_dir / "httpx_full.txt"):
            if src.exists():
                with src.open() as f:
                    urls = [self._first_token(ln) for ln in f if ln.strip()]
                return list(dict.fromkeys(u for u in urls if u))
        return []

    def get_urls(self) -> list[str]:
        return self._read_unique(self.recon_dir / "urls" / "all.txt")

    def get_parameterized_urls(self) -> list[str]:
        return self._read_unique(self.recon_dir / "urls" / "with_params.txt")

    def get_js_files(self) -> list[str]:
        return self._read_unique(self.recon_dir / "urls" / "js_files.txt")

    def get_api_endpoints(self) -> list[str]:
        return self._read_unique(self.recon_dir / "urls" / "api_endpoints.txt")

    def get_sensitive_paths(self) -> list[str]:
        return self._read_unique(self.recon_dir / "urls" / "sensitive_paths.txt")

    def get_js_secrets(self) -> list[str]:
        return self._read_unique(self.recon_dir / "js" / "potential_secrets.txt")

    def get_interesting_params(self) -> list[str]:
        return self._read_unique(self.recon_dir / "params" / "interesting_params.txt")

    def get_config_exposure(self) -> list[str]:
        return self._read_unique(self.recon_dir / "exposure" / "config_files.txt")

    def get_graphql_endpoints(self) -> list[str]:
        """Ưu tiên urls/graphql.txt nếu có, nếu không lọc từ danh sách URL tổng."""
        dedicated = self.recon_dir / "urls" / "graphql.txt"
        if dedicated.exists():
            return self._read_unique(dedicated)
        return [u for u in self.get_urls() if any(h in u.lower() for h in self.GRAPHQL_HINTS)]

    # ── Tóm tắt ──

    def summary(self) -> dict[str, int]:
        return {
            "subdomains": len(self.get_subdomains()),
            "live_hosts": len(self.get_live_hosts()),
            "urls": len(self.get_urls()),
            "parameterized_urls": len(self.get_parameterized_urls()),
            "js_files": len(self.get_js_files()),
            "api_endpoints": len(self.get_api_endpoints()),
        }

    # ── Chuẩn hóa ──

    def normalize(self) -> None:
        """Tạo file dẫn xuất mà brain.py/autopilot mong đợi. Gọi lại vẫn giữ kết quả nhất quán và không ghi đè file đã tồn tại."""
        self.recon_dir.mkdir(parents=True, exist_ok=True)
        (self.recon_dir / "priority").mkdir(exist_ok=True)
        (self.recon_dir / "api_specs").mkdir(exist_ok=True)
        (self.recon_dir / "urls").mkdir(exist_ok=True)
        (self.recon_dir / "subdomains").mkdir(exist_ok=True)

        # urls/graphql.txt: tạo từ danh sách URL nếu chưa có.
        gql_path = self.recon_dir / "urls" / "graphql.txt"
        if not gql_path.exists():
            gql = [u for u in self.get_urls() if any(h in u.lower() for h in self.GRAPHQL_HINTS)]
            gql_path.write_text("\n".join(gql) + ("\n" if gql else ""))

        # subdomains/resolved.txt: dùng all.txt làm dự phòng nếu chưa có.
        resolved_path = self.recon_dir / "subdomains" / "resolved.txt"
        if not resolved_path.exists():
            subs = self.get_subdomains()
            resolved_path.write_text("\n".join(subs) + ("\n" if subs else ""))

        # priority/prioritized_hosts.json: tạo khung dữ liệu tối thiểu.
        pj_path = self.recon_dir / "priority" / "prioritized_hosts.json"
        if not pj_path.exists():
            import json
            pj_path.write_text(json.dumps({
                "hosts": self.get_live_hosts(),
                "summary": self.summary(),
            }, indent=2) + "\n")

        # priority/attack_surface.md: tạo nội dung khung tối thiểu.
        md_path = self.recon_dir / "priority" / "attack_surface.md"
        if not md_path.exists():
            target_label = self.recon_dir.name or "target"
            s = self.summary()
            md_path.write_text(
                f"# Attack Surface — {target_label}\n\n"
                f"- Subdomains: {s['subdomains']}\n"
                f"- Live hosts: {s['live_hosts']}\n"
                f"- URLs: {s['urls']}\n"
                f"- Parameterized URLs: {s['parameterized_urls']}\n"
                f"- JS files: {s['js_files']}\n"
                f"- API endpoints: {s['api_endpoints']}\n"
            )
