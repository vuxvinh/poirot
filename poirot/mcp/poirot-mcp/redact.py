"""Che thông tin bí mật trước khi đưa dữ liệu vào kết quả MCP.

Mọi thao tác che dữ liệu đều dùng lại memory.redaction, tức bộ quy tắc chung của dự án. Không tạo thêm một bộ quy tắc riêng trong MCP vì hai bộ có thể khác nhau, khiến một đường trả kết quả lọt dữ liệu nhạy cảm.
"""

from __future__ import annotations

from memory.redaction import redact_obj, redact_text

__all__ = ["redact_obj", "redact_text"]
