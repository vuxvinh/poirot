#!/usr/bin/env python3
"""HackerOne MCP Server cho dữ liệu public, không yêu cầu đăng nhập.

Ba tool: search_disclosed_reports tìm report đã công bố qua Hacktivity; get_program_stats lấy thông tin thưởng/thống kê; get_program_policy đọc chính sách như safe harbor, SLA và nhóm loại trừ. Các trường API thực có thể đổi theo phiên bản. Endpoint cần xác thực như gửi report hoặc scope riêng không được triển khai trong wrapper này.

Thử độc lập:
  python3 mcp/hackerone-mcp/server.py search ssrf --limit 5
  python3 mcp/hackerone-mcp/server.py stats example-corp
  python3 mcp/hackerone-mcp/server.py policy example-corp
Tích hợp MCP: khai báo mcpServers trong .claude/settings.json theo config.json.
"""

import json
import ssl
import sys
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime, timezone


# ── Ngữ cảnh kết nối SSL ──
_SSL_CTX = ssl.create_default_context()
try:
    import certifi
    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except ImportError:
    # Thiếu certifi thì dùng kho CA hệ thống qua
    # ssl.create_default_context(), vẫn xác minh chứng chỉ.
    # Không tắt xác minh; xem SECURITY-REVIEW-2026-08-22.md,
    # finding #9. Fallback cũ từng tắt kiểm tra hoàn toàn,
    # khiến request dễ bị MITM trên bản cài chưa có certifi
    # vì dependency này không được khai báo.
    _SSL_CTX = ssl.create_default_context()

H1_GRAPHQL = "https://hackerone.com/graphql"
DEFAULT_TIMEOUT = 15


def _escape_graphql_string(s: str) -> str:
    """Escape giá trị khi đưa vào chuỗi GraphQL nháy kép."""
    return (s
            .replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t"))


class HackerOneAPIError(Exception):
    """Ngoại lệ API: giới hạn tốc độ, timeout hoặc phản hồi không hợp lệ."""
    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


def _graphql_request(query: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Gửi request GraphQL tới public API HackerOne."""
    payload = json.dumps({"query": query}).encode("utf-8")
    req = urllib.request.Request(
        H1_GRAPHQL,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "poirot/2.1",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            data = json.loads(body)
            if "errors" in data:
                raise HackerOneAPIError(
                    f"GraphQL errors: {data['errors']}",
                    status_code=200,
                )
            return data
    except urllib.error.HTTPError as e:
        raise HackerOneAPIError(
            f"HTTP {e.code}: {e.reason}",
            status_code=e.code,
        )
    except urllib.error.URLError as e:
        raise HackerOneAPIError(f"Network error: {e.reason}")
    except json.JSONDecodeError as e:
        raise HackerOneAPIError(f"Invalid JSON response: {e}")


# ── Công cụ search_disclosed_reports ──

def search_disclosed_reports(
    keyword: str = "",
    program: str = "",
    limit: int = 10,
) -> list[dict]:
    """Tìm report đã công bố trên Hacktivity. keyword là từ khóa lỗi/công nghệ; program là handle HackerOne, ví dụ shopify; limit tối đa 1–25 theo hàm. Trả danh sách tóm tắt report."""
    limit = max(1, min(25, limit))

    where_clauses = ['disclosed_at: { _is_null: false }']
    if keyword:
        safe_keyword = _escape_graphql_string(keyword)
        where_clauses.append(
            f'report: {{ title: {{ _icontains: "{safe_keyword}" }} }}'
        )
    if program:
        safe_program = _escape_graphql_string(program)
        where_clauses.append(
            f'team: {{ handle: {{ _eq: "{safe_program}" }} }}'
        )

    where = ", ".join(where_clauses)

    query = f"""{{
      hacktivity_items(
        first: {limit},
        order_by: {{ field: popular, direction: DESC }},
        where: {{ {where} }}
      ) {{
        nodes {{
          ... on HacktivityDocument {{
            report {{
              title
              severity_rating
              disclosed_at
              url
              substate
            }}
            team {{
              handle
              name
            }}
          }}
        }}
      }}
    }}"""

    data = _graphql_request(query)
    nodes = (data.get("data") or {}).get("hacktivity_items", {}).get("nodes", [])

    results = []
    for node in nodes:
        report = node.get("report")
        if not report:
            continue
        team = node.get("team") or {}
        results.append({
            "title": report.get("title", ""),
            "severity": (report.get("severity_rating") or "unknown").upper(),
            "disclosed_at": (report.get("disclosed_at") or "")[:10],
            "url": report.get("url", ""),
            "state": report.get("substate", ""),
            "program": team.get("handle", ""),
            "program_name": team.get("name", ""),
        })

    return results


# ── Công cụ get_program_stats ──

def get_program_stats(program: str) -> dict:
    """Lấy thống kê public cho program handle như shopify; trả dict thông tin thưởng và các trường thống kê hiện API cung cấp."""
    safe_program = _escape_graphql_string(program)
    query = f"""{{
      team(handle: "{safe_program}") {{
        name
        handle
        url
        offers_bounties
        currency
        base_bounty
        resolved_report_count
        average_bounty_lower_amount
        average_bounty_upper_amount
        launched_at
        state
      }}
    }}"""

    data = _graphql_request(query)
    team = (data.get("data") or {}).get("team")
    if not team:
        return {"error": f"Program '{program}' not found", "program": program}

    return {
        "program": team.get("handle", ""),
        "name": team.get("name", ""),
        "url": team.get("url", ""),
        "offers_bounties": team.get("offers_bounties", False),
        "currency": (team.get("currency") or "usd").upper(),
        "base_bounty": team.get("base_bounty"),
        "resolved_reports": team.get("resolved_report_count"),
        # Theo bối cảnh bản sửa, H1 đã bỏ average_time_to_bounty_awarded
        # và average_time_to_first_program_response. Trường thay thế gần nhất
        # là khoảng tiền USD chứ không phải thời gian theo ngày,
        # nên phải hiểu là tiền thưởng, không phải avg_days_to_bounty.
        "avg_bounty_lower": team.get("average_bounty_lower_amount"),
        "avg_bounty_upper": team.get("average_bounty_upper_amount"),
        "launched_at": (team.get("launched_at") or "")[:10],
        "state": team.get("state", ""),
    }


# ── Công cụ get_program_policy ──

def get_program_policy(program: str) -> dict:
    """Lấy chính sách public cho program handle; trả dict thông tin safe harbor, SLA và nhóm lỗi loại trừ khi API có dữ liệu."""
    safe_program = _escape_graphql_string(program)
    query = f"""{{
      team(handle: "{safe_program}") {{
        name
        handle
        policy
        offers_bounties
        structured_scopes(first: 50, archived: false) {{
          nodes {{
            asset_type
            asset_identifier
            eligible_for_bounty
            eligible_for_submission
            instruction
          }}
        }}
      }}
    }}"""

    data = _graphql_request(query)
    team = (data.get("data") or {}).get("team")
    if not team:
        return {"error": f"Program '{program}' not found", "program": program}

    scopes = []
    scope_nodes = (team.get("structured_scopes") or {}).get("nodes", [])
    for s in scope_nodes:
        scopes.append({
            "type": s.get("asset_type", ""),
            "identifier": s.get("asset_identifier", ""),
            "bounty_eligible": s.get("eligible_for_bounty", False),
            "submission_eligible": s.get("eligible_for_submission", True),
            "instruction": s.get("instruction", ""),
        })

    return {
        "program": team.get("handle", ""),
        "name": team.get("name", ""),
        "offers_bounties": team.get("offers_bounties", False),
        "policy_text": team.get("policy", ""),
        "scopes": scopes,
    }


# ── Giao diện CLI ──

def main():
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python3 server.py search <keyword> [--program <handle>] [--limit N]")
        print("  python3 server.py stats <program>")
        print("  python3 server.py policy <program>")
        sys.exit(1)

    cmd = sys.argv[1]

    try:
        if cmd == "search":
            keyword = sys.argv[2] if len(sys.argv) > 2 else ""
            program = ""
            limit = 10
            i = 3
            while i < len(sys.argv):
                if sys.argv[i] == "--program" and i + 1 < len(sys.argv):
                    program = sys.argv[i + 1]
                    i += 2
                elif sys.argv[i] == "--limit" and i + 1 < len(sys.argv):
                    limit = int(sys.argv[i + 1])
                    i += 2
                else:
                    i += 1
            results = search_disclosed_reports(keyword=keyword, program=program, limit=limit)
            print(json.dumps(results, indent=2))

        elif cmd == "stats":
            program = sys.argv[2] if len(sys.argv) > 2 else ""
            if not program:
                print("Error: program handle required")
                sys.exit(1)
            result = get_program_stats(program)
            print(json.dumps(result, indent=2))

        elif cmd == "policy":
            program = sys.argv[2] if len(sys.argv) > 2 else ""
            if not program:
                print("Error: program handle required")
                sys.exit(1)
            result = get_program_policy(program)
            print(json.dumps(result, indent=2))

        else:
            print(f"Unknown command: {cmd}")
            sys.exit(1)

    except HackerOneAPIError as e:
        print(json.dumps({"error": str(e), "status_code": e.status_code}))
        sys.exit(1)


if __name__ == "__main__":
    main()
