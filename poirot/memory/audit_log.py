"""Nhật ký audit: ghi các request gửi ra trong phiên autopilot.

Dùng file JSONL chỉ nối thêm ở hunt-memory/audit.jsonl để xem lại phiên và đối chiếu tuân thủ scope.
"""

import fcntl
import json
import os
import sys
import time
from pathlib import Path

from memory.rotation import DEFAULT_KEEP, DEFAULT_MAX_BYTES, rotate_if_needed
from memory.schemas import validate_audit_entry, make_audit_entry, SchemaError


class AuditLog:
    """Nhật ký chỉ nối thêm để theo dõi request gửi ra."""

    def __init__(
        self,
        path: str | Path,
        max_bytes: int = DEFAULT_MAX_BYTES,
        keep_backups: int = DEFAULT_KEEP,
    ):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)  # Thư mục hunt-memory chỉ dành cho chủ sở hữu.
        except OSError:
            pass
        self.max_bytes = max_bytes
        self.keep_backups = keep_backups

    def log(self, entry: dict) -> None:
        """Kiểm tra schema rồi nối thêm một mục audit."""
        validated = validate_audit_entry(entry)
        line = json.dumps(validated, separators=(",", ":")) + "\n"
        encoded = line.encode("utf-8")

        rotate_if_needed(self.path, max_bytes=self.max_bytes, keep=self.keep_backups)

        # Quyền 0o600 vì URL request có thể mang token trong query;
        # chỉ cho chủ file đọc/ghi thay vì người dùng khác đọc được.
        fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                written = os.write(fd, encoded)
                if written != len(encoded):
                    raise OSError(f"Partial write: {written}/{len(encoded)} bytes")
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def log_request(
        self,
        url: str,
        method: str,
        scope_check: str,
        response_status: int | None = None,
        finding_id: str | None = None,
        session_id: str | None = None,
        error: str | None = None,
    ) -> None:
        """Tạo và ghi một mục audit. Nếu session_id là None, lấy POIROT_SESSION_ID do auth_session.py/_auth_helper.sh đặt để request xác thực được gắn cùng hash ổn định, không chứa secret thô."""
        if session_id is None:
            env_sid = os.environ.get("POIROT_SESSION_ID")
            if env_sid:
                session_id = env_sid
        entry = make_audit_entry(
            url=url,
            method=method,
            scope_check=scope_check,
            response_status=response_status,
            finding_id=finding_id,
            session_id=session_id,
            error=error,
        )
        self.log(entry)

    def read_all(self) -> list[dict]:
        """Đọc mọi bản ghi audit, bỏ dòng hỏng."""
        if not self.path.exists():
            return []

        entries = []
        with open(self.path, "r", encoding="utf-8") as f:
            for lineno, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    entries.append(entry)
                except json.JSONDecodeError as e:
                    print(
                        f"WARNING: {self.path} line {lineno} is corrupted "
                        f"(skipping): {e}",
                        file=sys.stderr,
                    )
        return entries

    def count_by_session(self, session_id: str) -> dict:
        """Đếm request theo scope_check trong một phiên."""
        entries = [e for e in self.read_all() if e.get("session_id") == session_id]
        return {
            "total": len(entries),
            "pass": sum(1 for e in entries if e.get("scope_check") == "pass"),
            "fail": sum(1 for e in entries if e.get("scope_check") == "fail"),
            "errors": sum(1 for e in entries if e.get("error")),
        }


class RateLimiter:
    """Giới hạn tốc độ theo từng host: nhớ thời điểm request trước và giữ khoảng cách tối thiểu."""

    def __init__(self, recon_rps: float = 10.0, test_rps: float = 1.0):
        """recon_rps: số request/giây tối đa cho recon.
        test_rps: số request/giây tối đa cho phép thử lỗ hổng.
        """
        self._last_request: dict[str, float] = {}
        self.recon_interval = 1.0 / recon_rps
        self.test_interval = 1.0 / test_rps

    def wait(self, host: str, is_recon: bool = False) -> float:
        """Chờ tới lúc được gửi request tiếp theo theo rate limit; trả số giây đã chờ."""
        interval = self.recon_interval if is_recon else self.test_interval
        now = time.monotonic()
        last = self._last_request.get(host, 0.0)
        elapsed = now - last
        wait_time = max(0.0, interval - elapsed)

        if wait_time > 0:
            time.sleep(wait_time)

        self._last_request[host] = time.monotonic()
        return wait_time


class CircuitBreaker:
    """Circuit breaker cho autopilot: tạm chặn host khi số lỗi liên tiếp đạt ngưỡng, tránh tiếp tục dồn request vào host đang lỗi/chặn."""

    def __init__(self, threshold: int = 5, cooldown: float = 60.0):
        """threshold: số lỗi liên tiếp trước khi ngắt.
        cooldown: số giây chờ trước khi cho thử lại.
        """
        self.threshold = threshold
        self.cooldown = cooldown
        self._failures: dict[str, int] = {}
        self._tripped_at: dict[str, float] = {}

    def record_success(self, host: str) -> None:
        """Đặt lại bộ đếm lỗi của host."""
        self._failures[host] = 0
        self._tripped_at.pop(host, None)

    def record_failure(self, host: str) -> bool:
        """Ghi một lần thất bại; trả True nếu vừa đạt ngưỡng ngắt."""
        self._failures[host] = self._failures.get(host, 0) + 1
        if self._failures[host] >= self.threshold:
            self._tripped_at[host] = time.monotonic()
            return True
        return False

    def is_tripped(self, host: str) -> bool:
        """Kiểm tra host có đang bị circuit breaker chặn không."""
        if host not in self._tripped_at:
            return False
        elapsed = time.monotonic() - self._tripped_at[host]
        if elapsed >= self.cooldown:
            # Hết cooldown, cho một lần thử lại.
            self._failures[host] = self.threshold - 1
            del self._tripped_at[host]
            return False
        return True

    def get_status(self, host: str) -> dict:
        """Lấy trạng thái hiện tại của host."""
        return {
            "host": host,
            "failures": self._failures.get(host, 0),
            "tripped": self.is_tripped(host),
            "threshold": self.threshold,
        }


class SafeMethodPolicy:
    """Thực thi chính sách HTTP method cho autopilot. Mặc định GET/HEAD/OPTIONS được xem là an toàn; POST/PUT/DELETE/PATCH và method khác cần người dùng chấp thuận rõ."""

    DEFAULT_SAFE = {"GET", "HEAD", "OPTIONS"}

    def __init__(
        self,
        safe_methods: set[str] | None = None,
        enabled: bool = True,
    ):
        self._safe = {m.upper() for m in (safe_methods if safe_methods is not None else self.DEFAULT_SAFE)}
        self._enabled = enabled

    def is_safe(self, method: str) -> bool:
        """Trả True nếu method được chính sách cho gửi không cần duyệt."""
        if not self._enabled:
            return True
        return method.upper() in self._safe

    def check(self, method: str, url: str) -> dict:
        """Trả quyết định có cấu trúc cho method và URL."""
        method_upper = method.upper()
        if self.is_safe(method_upper):
            return {"decision": "allow", "method": method_upper, "url": url}
        return {
            "decision": "require_approval",
            "method": method_upper,
            "url": url,
            "reason": f"Unsafe method {method_upper} requires human approval",
        }


class AutopilotGuard:
    """Guard trước request dùng chung cho autopilot.
    
    Gộp ScopeChecker, CircuitBreaker, RateLimiter và SafeMethodPolicy trong check_request(), trả allow/block/require_approval. Thứ tự: scope trước, ngoài scope chặn cứng; tiếp tới circuit breaker; rồi method cần duyệt; cuối cùng mới allow. Có thành phần rate limiter không có nghĩa mọi bên gọi đã tự chờ, cần xem đường sử dụng.
    
    Thiếu scope_checker với fail_closed=True mặc định thì chặn mọi request; coi đây là thiếu cấu hình, không phải quyền kiểm tra mọi nơi.
    """

    def __init__(
        self,
        circuit_threshold: int = 5,
        circuit_cooldown: float = 60.0,
        recon_rps: float = 10.0,
        test_rps: float = 1.0,
        safe_methods_only: bool = True,
        safe_methods: set[str] | None = None,
        scope_checker=None,
        fail_closed: bool = True,
    ):
        self._breaker = CircuitBreaker(
            threshold=circuit_threshold,
            cooldown=circuit_cooldown,
        )
        self._limiter = RateLimiter(recon_rps=recon_rps, test_rps=test_rps)
        self._method_policy = SafeMethodPolicy(
            safe_methods=safe_methods,
            enabled=safe_methods_only,
        )
        # Khi có ScopeChecker, từng request phải đối chiếu allowlist chương trình
        # và ngoài phạm vi bị chặn cứng trước các cổng khác.
        # Đây là lớp thực thi mà chỉ gọi /scope thủ công không thể bảo đảm.
        #
        # fail_closed=True mặc định: không có scope_checker thì chặn tất cả
        # thay vì âm thầm cho qua. Autopilot chưa cấu hình phạm vi
        # được coi là lỗi cấu hình, và hành vi an toàn
        # là không gửi request chưa được phép.
        self._scope_checker = scope_checker
        self._fail_closed = fail_closed

    @staticmethod
    def _extract_host(url: str) -> str:
        """Tách host kèm port từ URL. Ưu tiên parser chuẩn của scope để circuit breaker dùng cùng khóa host, tránh hai cách hiểu. Fallback thủ công chỉ dành cho trường hợp không import được parser, không được cứu URL mà parser chuẩn đã bác bỏ."""
        try:
            from tools.scope_checker import extract_host_port
        except Exception:
            # Chỉ fallback nếu không import được parser chuẩn.
            if "://" in url:
                url = url.split("://", 1)[1]
            host = url.split("/", 1)[0]
            if "@" in host:
                host = host.rsplit("@", 1)[1]
            return host
        # Kết quả parser chuẩn là quyết định cuối; rỗng nghĩa URL
        # sai hoặc mơ hồ, ví dụ thủ thuật backslash, không được
        # parse lại bằng cách lỏng hơn để biến thành host dùng được.
        return extract_host_port(url)

    def check_request(self, method: str, url: str) -> dict:
        """Kiểm tra request có được tiếp tục không; dict trả về có decision là allow, block hoặc require_approval."""
        host = self._extract_host(url)

        # 0. Scope được xét đầu tiên và chặn cứng.
        # Không gửi request ngoài scope dù method được coi an toàn
        # hoặc host chưa bị ngắt. explain() cho biết
        # rule khớp và lý do để truy được căn cứ chặn.
        if self._scope_checker is not None:
            verdict = self._scope_checker.explain(url)
            if not verdict["in_scope"]:
                return {
                    "decision": "block",
                    "method": method.upper(),
                    "url": url,
                    "host": verdict.get("host") or host,
                    "scope_rule": verdict.get("matched_rule"),
                    "reason": f"Out of scope: {verdict['reason']}",
                }
        elif self._fail_closed:
            return {
                "decision": "block",
                "method": method.upper(),
                "url": url,
                "host": host,
                "reason": (
                    "No scope configured and fail_closed is set — refusing to send "
                    "requests. Configure a ScopeChecker with the program's in-scope "
                    "domains before running autopilot."
                ),
            }

        # 1. Kiểm tra circuit breaker.
        if self._breaker.is_tripped(host):
            return {
                "decision": "block",
                "method": method.upper(),
                "url": url,
                "host": host,
                "reason": f"Circuit breaker tripped for {host}",
            }

        # 2. Kiểm tra chính sách method.
        method_check = self._method_policy.check(method, url)
        if method_check["decision"] != "allow":
            return method_check

        # 3. Cho phép.
        return {
            "decision": "allow",
            "method": method.upper(),
            "url": url,
            "host": host,
        }

    def record_failure(self, host: str) -> bool:
        """Ghi lỗi cho circuit breaker, trả True nếu vừa kích hoạt ngắt."""
        return self._breaker.record_failure(host)

    def record_success(self, host: str) -> None:
        """Ghi thành công và đặt lại bộ đếm lỗi của host."""
        self._breaker.record_success(host)

    def get_host_status(self, host: str) -> dict:
        """Lấy trạng thái circuit breaker của host."""
        cb_status = self._breaker.get_status(host)
        return {
            "host": host,
            "failures": cb_status["failures"],
            "circuit_tripped": cb_status["tripped"],
            "circuit_threshold": cb_status["threshold"],
        }
