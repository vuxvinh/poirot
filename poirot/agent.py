#!/usr/bin/env python3
"""agent.py: agent kiểm thử theo vòng ReAct kiểu LangGraph.

Có hai backend: LangGraph thật với langchain-ollama, hoặc vòng ReAct tích hợp dùng tool calling Ollama. Cả hai dùng cùng công cụ và bộ nhớ; backend LangGraph quản lý luồng graph/checkpoint/ngắt theo khả năng triển khai.

Vòng xử lý: quan sát trạng thái → LLM chọn bước → gọi tool → quan sát kết quả → lặp. LLM dựa vào lịch sử đã đưa vào context; working_memory được nén mỗi năm bước theo cấu hình nguồn. Lịch sử finding lưu trong JSON để tiếp tục sau khi dừng hoặc lỗi.

Các lớp: working_memory là ghi chú đang dùng; findings_log là danh sách có cấu trúc; observation_buf giữ các đầu ra tool gần nhất, mặc định năm; session_file lưu trạng thái ra đĩa.

Cách dùng:
  python3 agent.py --target example.com
  python3 agent.py --target example.com --cookie 'JSESSIONID=abc' --time 4
  python3 agent.py --target example.com --scope-lock --no-brain
  python3 agent.py --target example.com --langgraph
  python3 agent.py --target example.com --resume SESSION_ID
Có thể vào qua hunt.py --target x --agent, thêm --langgraph để chọn backend đó.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path
from typing import Any

from tools.prompt_safety import delimit_untrusted

# ── Import LangGraph tùy chọn ──
try:
    from langgraph.graph import StateGraph, END
    from langgraph.graph.message import add_messages
    from langgraph.prebuilt import ToolNode, tools_condition
    from langchain_core.messages import HumanMessage, SystemMessage, AIMessage, ToolMessage
    from langchain_core.tools import tool as lc_tool
    try:
        from langchain_ollama import ChatOllama
        _LANGGRAPH_OK = True
    except ImportError:
        from langchain_community.chat_models import ChatOllama
        _LANGGRAPH_OK = True
except ImportError:
    _LANGGRAPH_OK = False
    StateGraph = END = None
    add_messages = None

# ── Tool calling Ollama dùng cho backend dự phòng ──
try:
    import ollama as _ollama_lib
    _OLLAMA_OK = True
except ImportError:
    _ollama_lib = None
    _OLLAMA_OK = False

# ── Import hunt.py khi cần, tránh gọi main() lúc nạp ──
_hunt = None
def _h():
    """Nạp module hunt một lần, chỉ khi cần."""
    global _hunt
    if _hunt is None:
        import importlib.util, sys as _sys
        _here = os.path.dirname(os.path.abspath(__file__))
        spec = importlib.util.spec_from_file_location("hunt", os.path.join(_here, "tools", "hunt.py"))
        _hunt = importlib.util.module_from_spec(spec)
        _sys.modules.setdefault("hunt", _hunt)
        spec.loader.exec_module(_hunt)
    return _hunt

# ── Nạp module brain.py ──
try:
    _here = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, _here)
    from brain import Brain, BRAIN_SYSTEM, MODEL_PRIORITY, OLLAMA_HOST, _pick_model
    _BRAIN_OK = True
except Exception as _brain_err:
    _BRAIN_OK = False
    BRAIN_SYSTEM = ""
    MODEL_PRIORITY = ["qwen3:8b"]
    OLLAMA_HOST = "http://localhost:11434"

# ── Thực thi scope khi agent điều phối tool tự động ──
# _here đã được thêm vào sys.path, để tools.* và memory.*
# được import như package thông thường.
from tools.scope_checker import ScopeChecker, ScopeError, _split_patterns  # noqa: E402
from memory.audit_log import AutopilotGuard  # noqa: E402
from memory.redaction import redact_obj as _redact_obj  # noqa: E402
from memory.evidence import EvidenceStore, new_finding_id  # noqa: E402

# ── Màu terminal ──
GREEN   = "\033[0;32m"
CYAN    = "\033[0;36m"
YELLOW  = "\033[1;33m"
RED     = "\033[0;31m"
MAGENTA = "\033[0;35m"
BOLD    = "\033[1m"
DIM     = "\033[2m"
NC      = "\033[0m"

MAX_OBS_CHARS    = 3000    # Giới hạn đầu ra tool lưu trong buffer quan sát.
MAX_CTX_CHARS    = 18000   # Số ký tự tối đa gửi cho LLM mỗi bước.
MAX_FINDINGS_LOG = 200     # Giới hạn số finding được giữ.
MEMORY_REFRESH_N = 5       # Nén working_memory sau mỗi N bước.


# ──────────────────────────────────────────────────────────────────────────────
# Định nghĩa tool theo JSON Schema tương thích tool calling Ollama.
# ──────────────────────────────────────────────────────────────────────────────

TOOLS: list[dict] = [
    {
        "type": "function",
        "function": {
            "name": "run_recon",
            "description": (
                "Run full subdomain enumeration + live host discovery on the target domain. "
                "This MUST be the first step if recon data does not exist. "
                "Returns: number of live hosts found, key tech stacks detected."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "scope_lock": {
                        "type": "boolean",
                        "description": "If true, skip subdomain enum and only probe the exact target given.",
                        "default": False,
                    },
                    "max_urls": {
                        "type": "integer",
                        "description": "Max URLs to collect (default 100, use 200+ for thorough recon).",
                        "default": 100,
                    },
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_vuln_scan",
            "description": (
                "Run the core vulnerability scanner (nuclei templates + custom checks). "
                "Tests for CVEs, misconfigs, exposed panels, default creds, takeover candidates. "
                "Returns: finding count by severity."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "quick": {
                        "type": "boolean",
                        "description": "If true, run fast subset of templates only.",
                        "default": False,
                    },
                    "full": {
                        "type": "boolean",
                        "description": "If true, run all templates including slow ones.",
                        "default": False,
                    },
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_js_analysis",
            "description": (
                "Download and analyse all JavaScript files found during recon. "
                "Extracts: API keys, secrets, hardcoded tokens, internal endpoints, "
                "GraphQL schemas, and auth-bypass hints. Use when JS files were discovered."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_secret_hunt",
            "description": (
                "Scan for leaked secrets: TruffleHog on JS/git repos, GitHound on GitHub, "
                "hardcoded AWS/GCP/Azure keys, API tokens, private keys. "
                "Always worth running — secrets bypass all other controls."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_param_discovery",
            "description": (
                "Brute-force GET URL parameters using arjun + paramspider on all live hosts. "
                "Use when parameterized URLs are sparse or the site returns data conditionally. "
                "Returns: new parameterized URLs added to the attack surface."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_post_param_discovery",
            "description": (
                "Discover POST form endpoints and their parameter names using lightpanda "
                "(JS-rendered HTML) + arjun POST brute-force. "
                "Mandatory for JSP/Java/Spring apps, ASP.NET WebForms, any app with login forms. "
                "Then runs sqlmap on discovered POST endpoints automatically. "
                "Pass cookies if the forms are behind authentication."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "cookies": {
                        "type": "string",
                        "description": "Session cookie string e.g. 'JSESSIONID=abc; token=xyz'",
                        "default": "",
                    },
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_api_fuzz",
            "description": (
                "Fuzz API endpoints for IDOR, auth bypass, privilege escalation, "
                "and unauthenticated access. Tests REST + GraphQL + gRPC. "
                "Use when API endpoints or numeric IDs were found in recon."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_cors_check",
            "description": (
                "Test all live hosts for CORS misconfigurations: null origin, "
                "wildcard with credentials, trusted subdomain bypass. "
                "High-priority when authenticated API endpoints are present."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_cms_exploit",
            "description": (
                "Run CMS-specific exploit checks: Drupalgeddon (CVE-2014-3704, CVE-2018-7600), "
                "WordPress plugin vulns + user enum, Joomla RCE, Magento SQLi. "
                "Use immediately when a CMS is detected — especially Drupal < 8 or WordPress."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_rce_scan",
            "description": (
                "Scan for Remote Code Execution vectors: Log4Shell (JNDI), Tomcat PUT upload, "
                "JBoss admin consoles, SSTI (Jinja2/Twig/Freemarker), shellshock, "
                "interactsh OOB callbacks. Use when Java/Tomcat/JBoss/Struts is detected."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_sqlmap_targeted",
            "description": (
                "Run sqlmap against parameterized GET URLs found in recon. "
                "Tests error-based, boolean-blind, time-blind, UNION injection. "
                "Use when parameterized URLs exist OR nuclei flagged SQL-related findings."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_sqlmap_on_file",
            "description": (
                "Run sqlmap against a specific raw HTTP request file (Burp-style). "
                "Use when you know a specific endpoint with POST params that needs SQLi testing. "
                "Provide the full path to the saved request file."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "request_file": {
                        "type": "string",
                        "description": "Absolute path to raw HTTP request file.",
                    },
                    "level": {
                        "type": "integer",
                        "description": "sqlmap level 1-5 (default 5).",
                        "default": 5,
                    },
                    "risk": {
                        "type": "integer",
                        "description": "sqlmap risk 1-3 (default 3).",
                        "default": 3,
                    },
                },
                "required": ["request_file"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_jwt_audit",
            "description": (
                "Audit JWT tokens found in recon artifacts: algorithm confusion (alg=none, "
                "RS256→HS256), weak HMAC secret cracking, forged claims. "
                "Use when JWT tokens appear in URLs, cookies, or response headers."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_recon_summary",
            "description": (
                "Read and summarize current recon data: live hosts, tech stack, "
                "discovered paths, parameterized URLs, CMS detections. "
                "Use to refresh your understanding before deciding next action."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_findings_summary",
            "description": (
                "Read and summarize all vulnerability findings discovered so far. "
                "Returns severity breakdown, top findings, and suggested exploit chains. "
                "Use before deciding to run additional tools or write the final report."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "update_working_memory",
            "description": (
                "Update your working notes about this target. Call this after making "
                "a significant discovery or after each tool run to keep your notes current. "
                "These notes persist across all steps and are always visible to you."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "notes": {
                        "type": "string",
                        "description": "Your updated notes about the target, findings, and next priorities.",
                    }
                },
                "required": ["notes"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish",
            "description": (
                "Signal that the hunt is complete. Call this when: all high-priority tools "
                "have run, time budget is close to exhausted, or no further tools would "
                "add new findings. Provide a brief verdict."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "verdict": {
                        "type": "string",
                        "description": "Brief summary: what was found, what's worth reporting.",
                    }
                },
                "required": ["verdict"],
            },
        },
    },
]

TOOL_NAMES = {t["function"]["name"] for t in TOOLS}


# ──────────────────────────────────────────────────────────────────────────────
# Bộ nhớ.
# ──────────────────────────────────────────────────────────────────────────────

class HuntMemory:
    """Ba lớp bộ nhớ: working_memory là ghi chú cập nhật qua tool update_working_memory; findings_log là mục khám phá có tool/severity/text/ts; observation_buf chứa N đầu ra gần nhất để dựng context. Mọi lớp được lưu trong file JSON phiên."""

    def __init__(self, session_file: str):
        self.session_file    = session_file
        self.working_memory  = ""
        self.findings_log:   list[dict] = []
        # candidate_leads là tín hiệu scanner CHƯA xác minh, chưa phải finding
        # cho tới khi verifier theo quy tắc xác nhận, theo cách tách
        # discovery/validation. Chỉ verifier nâng lead thành finding.
        self.candidate_leads: list[dict] = []
        self.observation_buf: list[dict] = []   # Mỗi mục có tool, ts và text.
        self.completed_steps: list[str]  = []
        self.step_count      = 0
        self._load()

    def _load(self) -> None:
        if os.path.isfile(self.session_file):
            try:
                data = json.loads(Path(self.session_file).read_text())
                self.working_memory   = data.get("working_memory", "")
                self.findings_log     = data.get("findings_log", [])
                self.candidate_leads  = data.get("candidate_leads", [])
                self.observation_buf  = data.get("observation_buf", [])[-10:]
                self.completed_steps  = data.get("completed_steps", [])
                self.step_count       = data.get("step_count", 0)
            except Exception:
                pass

    def save(self) -> None:
        Path(self.session_file).parent.mkdir(parents=True, exist_ok=True)
        data = {
            "working_memory":  self.working_memory,
            "findings_log":    self.findings_log[-MAX_FINDINGS_LOG:],
            "candidate_leads": self.candidate_leads[-MAX_FINDINGS_LOG:],
            "observation_buf": self.observation_buf[-10:],
            "completed_steps": self.completed_steps,
            "step_count":      self.step_count,
            "saved_at":        datetime.now().isoformat(),
        }
        # Che dữ liệu trước khi ghi file phiên. Trạng thái trong RAM giữ
        # nguyên để agent đang chạy vẫn dùng được quan sát cần thiết.
        Path(self.session_file).write_text(json.dumps(_redact_obj(data), indent=2))

    def add_observation(self, tool: str, text: str) -> None:
        """Ghi một đầu ra tool vào cửa sổ quan sát trượt."""
        entry = {
            "tool": tool,
            "ts":   datetime.now().isoformat(),
            "text": text[:MAX_OBS_CHARS],
        }
        self.observation_buf.append(entry)
        if len(self.observation_buf) > 15:
            self.observation_buf = self.observation_buf[-10:]

    def add_finding(self, tool: str, severity: str, text: str, *,
                    parent_evidence_id: str | None = None,
                    evidence_store: EvidenceStore | None = None,
                    session_id: str | None = None) -> str:
        """Ghi finding với ID ổn định; nếu có evidence store thì nối với bằng chứng hành động đã thu. Trả ID finding."""
        finding_id = new_finding_id()
        self.findings_log.append({
            "finding_id": finding_id,
            "parent_evidence_id": parent_evidence_id,
            "tool":     tool,
            "severity": severity,
            "text":     text[:500],
            "ts":       datetime.now().isoformat(),
        })
        if evidence_store is not None:
            evidence_store.capture(
                kind="finding",
                tool=tool,
                status=severity,
                observation=text[:500],
                finding_id=finding_id,
                parent_id=parent_evidence_id,
                session_id=session_id,
            )
            if parent_evidence_id:
                evidence_store.link_finding(
                    parent_evidence_id, finding_id, session_id=session_id,
                )
        return finding_id

    def add_candidate(self, tool: str, severity_hint: str, text: str, *,
                      skill: str = "", parent_evidence_id: str | None = None,
                      evidence_store: EvidenceStore | None = None,
                      session_id: str | None = None) -> str:
        """Ghi scanner hit CHƯA XÁC MINH thành candidate lead. Khớp từ khóa chỉ là đầu mối; evidence được gắn kind=candidate để giữ nguồn gốc mà không giả là lỗi thật. Sau đó verifier mới có thể nâng qua add_finding."""
        cand_id = new_finding_id()
        self.candidate_leads.append({
            "candidate_id": cand_id,
            "parent_evidence_id": parent_evidence_id,
            "tool":          tool,
            "severity_hint": severity_hint,
            "skill":         skill,
            "text":          text[:500],
            "status":        "candidate",
            "ts":            datetime.now().isoformat(),
        })
        if evidence_store is not None:
            try:
                evidence_store.capture(
                    kind="candidate",
                    tool=tool,
                    status=severity_hint,
                    observation=text[:500],
                    parent_id=parent_evidence_id,
                    session_id=session_id,
                )
            except Exception:  # noqa: BLE001 - evidence must never break discovery
                pass
        return cand_id

    def findings_summary(self) -> str:
        """Tóm tắt finding ngắn để đưa vào context LLM."""
        if not self.findings_log:
            return "No findings yet."
        by_sev: dict[str, list[str]] = {}
        for f in self.findings_log[-50:]:
            by_sev.setdefault(f["severity"].upper(), []).append(f"{f['tool']}: {f['text'][:120]}")
        lines = []
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            if sev in by_sev:
                lines.append(f"[{sev}] ({len(by_sev[sev])} items)")
                lines.extend(f"  • {x}" for x in by_sev[sev][:5])
        return "\n".join(lines) or "No classified findings."

    def recent_observations(self, n: int = 3) -> str:
        """Định dạng N đầu ra tool gần nhất cho context LLM."""
        recents = self.observation_buf[-n:]
        if not recents:
            return "No tool outputs yet."
        parts = []
        for obs in recents:
            wrapped = delimit_untrusted(f"prior observation: {obs['tool']}", obs['text'])
            parts.append(f"[{obs['tool']}]\n{wrapped}")
        return "\n\n".join(parts)


# ──────────────────────────────────────────────────────────────────────────────
# Dispatcher ánh xạ tên tool sang hàm hunt.py.
# ──────────────────────────────────────────────────────────────────────────────

class ToolDispatcher:
    """Thực thi lời gọi tool và trả quan sát dạng văn bản."""

    # Các tool gửi lưu lượng tới domain, trực tiếp hoặc qua
    # scanner tiến trình con, phải qua guard phạm vi
    # trước khi chạy. Tool nội bộ chỉ cập nhật file phiên
    # không dùng mạng thì không thuộc nhóm này.
    NETWORK_TOOLS = {
        "run_recon", "run_vuln_scan", "run_js_analysis", "run_secret_hunt",
        "run_param_discovery", "run_post_param_discovery", "run_api_fuzz",
        "run_cors_check", "run_cms_exploit", "run_rce_scan",
        "run_sqlmap_targeted", "run_sqlmap_on_file", "run_jwt_audit",
    }

    # Ánh xạ đúng HTTP method của từng tool để chính sách
    # method cần duyệt của AutopilotGuard thật sự được kích hoạt,
    # thay vì mọi lời gọi bị gán GET. Tool chỉ đọc/recon dùng GET;
    # tool gửi dữ liệu, đổi trạng thái hoặc khai thác chủ động
    # được gắn verb tương ứng. Xem finding #7, SECURITY-REVIEW-2026-08-22.md.
    TOOL_METHODS = {
        "run_recon": "GET",
        "run_vuln_scan": "GET",
        "run_js_analysis": "GET",
        "run_secret_hunt": "GET",
        "run_param_discovery": "GET",
        "run_cors_check": "GET",
        "run_post_param_discovery": "POST",
        "run_api_fuzz": "POST",
        "run_cms_exploit": "POST",
        "run_rce_scan": "POST",
        "run_sqlmap_targeted": "POST",
        "run_sqlmap_on_file": "POST",
        "run_jwt_audit": "GET",
    }

    def __init__(self, domain: str, memory: HuntMemory,
                 scope_lock: bool = False, max_urls: int = 100,
                 default_cookies: str = "", scope_checker: ScopeChecker | None = None,
                 circuit_threshold: int = 5,
                 time_budget_hours: float = 2.0,
                 start_time: float | None = None,
                 evidence_store: EvidenceStore | None = None,
                 session_id: str | None = None):
        self.domain          = domain
        self.memory           = memory
        self._evidence       = evidence_store
        self.session_id      = session_id
        self.last_evidence_id: str | None = None
        self.scope_lock       = scope_lock
        self.max_urls         = max_urls
        self.default_cookies  = default_cookies
        # fail_closed=True mặc định: nếu bên gọi không đưa
        # scope_checker thì mọi tool mạng bị chặn,
        # không âm thầm cho qua. Xem main()/run_agent_hunt()
        # để biết checker được tạo từ --domain/--exclude-domain ở đâu.
        self._guard = AutopilotGuard(scope_checker=scope_checker,
                                      circuit_threshold=circuit_threshold)
        # Chia sẻ ngân sách và mốc thời gian tương ứng với
        # ReActAgent.__init__ để dispatch() không khởi chạy thêm
        # tool mạng khi gần hết giờ, không thay cơ chế theo dõi
        # sẵn có của ReActAgent. Mặc định coi còn đủ giờ để
        # bên gọi cũ không truyền các giá trị này, gồm test
        # đã có, vẫn giữ hành vi trước.
        self._time_budget_hours = time_budget_hours
        self._start_time        = start_time if start_time is not None else time.time()

    def _scope_snapshot(self, url: str, gate: dict | None) -> dict:
        """Chụp bản sao cấu hình scope hiện tại, để chỉnh cấu hình về sau không viết lại bối cảnh đã ghi."""
        snap: dict = {}
        if gate:
            snap["decision"] = gate.get("decision")
            snap["reason"] = gate.get("reason")
            if gate.get("scope_rule") is not None:
                snap["scope_rule"] = gate.get("scope_rule")
        checker = self._guard._scope_checker
        if checker is not None:
            explained = checker.explain(url)
            snap["in_scope"] = explained.get("in_scope")
            snap["matched_rule"] = explained.get("matched_rule")
            snap["host"] = explained.get("host")
            snap["kind"] = explained.get("kind")
            snap["explain_reason"] = explained.get("reason")
            snap["rules"] = list(getattr(checker, "domains", []) or [])
            snap["excluded"] = list(getattr(checker, "excluded_domains", []) or [])
        elif "decision" not in snap:
            snap["decision"] = "block"
            snap["reason"] = "no scope configured"
        return snap

    def _record(self, *, kind: str, tool: str, status: str,
                url: str | None = None, method: str | None = None,
                scope: dict | None = None, observation: str | None = None,
                timing: dict | None = None, extra: dict | None = None) -> str | None:
        """Thu bằng chứng quan sát được; không làm gì nếu đường gọi không gắn store, như unit test hoặc tool cục bộ."""
        if self._evidence is None:
            self.last_evidence_id = None
            return None
        rec = self._evidence.capture(
            kind=kind,
            tool=tool,
            target=self.domain,
            url=url,
            method=method,
            scope=scope,
            timing=timing,
            status=status,
            observation=observation,
            agent="desktop-mvp",
            session_id=self.session_id,
            step=self.memory.step_count,
            extra=extra,
        )
        self.last_evidence_id = rec["evidence_id"]
        return rec["evidence_id"]

    def dispatch(self, name: str, args: dict) -> str:
        """Chạy tool theo tên và trả quan sát văn bản."""
        h = _h()
        domain = self.domain
        t0 = time.time()
        self.last_evidence_id = None

        # Cổng thời gian: trước đây time_budget_hours chỉ được kiểm
        # giữa hai bước ReActAgent, nên scanner khởi chạy sát hạn
        # có thể vượt ngân sách thêm tới timeout của chính nó,
        # lên tới 3.600 giây cho run_recon
        # hoặc 1.800 giây cho run_vuln_scan, theo tools/hunt.py.
        # Phần này không ngắt tiến trình đã chạy
        # vì cần thay đổi sâu hơn ở scanner; thay vào đó
        # giảm phần việc kéo dài bằng cách không bắt đầu tool mạng mới
        # khi chỉ còn dưới 10% ngân sách.
        # Xem phát hiện #16 (LOW-MEDIUM), SECURITY-REVIEW-2026-08-22.md.
        if name in self.NETWORK_TOOLS:
            remaining_fraction = self._time_remaining_fraction()
            if remaining_fraction < 0.10:
                msg = (f"BLOCKED: time budget nearly exhausted "
                       f"({remaining_fraction*100:.0f}% remaining) — "
                       f"refusing to start a new long-running tool this late in the budget.")
                self._record(kind="action", tool=name, status="time_budget_blocked",
                             observation=msg)
                return msg

        # Với tool thật sự gửi mạng, scope được xét ngay sau
        # cổng thời gian. method phải phản ánh đúng
        # cách dùng HTTP của tool
        # theo TOOL_METHODS, để AutopilotGuard
        # yêu cầu duyệt tool làm đổi trạng thái
        # thay vì coi tất cả là GET an toàn.
        # Đích của run_sqlmap_on_file lấy từ file request,
        # không phải self.domain. Domain gốc trong scope chưa chứng minh
        # host bên trong file được phép. Đọc Host:
        # và chặn scope trước cổng duyệt method chung
        # để request ngoài scope không chỉ rơi vào require_approval
        # vốn là yêu cầu duyệt, không phải từ chối quyền truy cập;
        # với request hợp lệ, thông báo phải hiện đúng target thực.
        # Xem phát hiện #2, SECURITY-REVIEW-2026-08-22.md.
        sqlmap_file_host = None
        if name == "run_sqlmap_on_file":
            req_file = args.get("request_file", "")
            if not req_file or not os.path.isfile(req_file):
                msg = f"ERROR: request_file not found: {req_file}"
                self._record(kind="action", tool=name, status="error", observation=msg,
                             extra={"request_file": req_file})
                return msg
            sqlmap_file_host = self._parse_request_file_host(req_file)
            if self._guard._scope_checker is not None:
                if sqlmap_file_host is None:
                    msg = ("BLOCKED by scope guard: could not determine target "
                           f"host from request_file ({req_file}) — refusing "
                           "rather than assuming in-scope")
                    self._record(kind="scope_decision", tool=name, status="blocked",
                                 observation=msg, extra={"request_file": req_file})
                    return msg
                file_url = f"https://{sqlmap_file_host}"
                if not self._guard._scope_checker.is_in_scope(file_url):
                    msg = (f"BLOCKED by scope guard: Out of scope: "
                           f"{sqlmap_file_host} is not on the program "
                           f"allowlist (target host parsed from request_file "
                           f"{req_file})")
                    self._record(
                        kind="scope_decision", tool=name, status="blocked",
                        url=file_url, method="POST",
                        scope=self._scope_snapshot(file_url, {"decision": "block", "reason": msg}),
                        observation=msg, extra={"request_file": req_file},
                    )
                    return msg

        if name in self.NETWORK_TOOLS:
            method = self.TOOL_METHODS.get(name, "GET")
            gate_url = f"https://{sqlmap_file_host}" if sqlmap_file_host else f"https://{domain}"
            gate = self._guard.check_request(method, gate_url)
            if gate["decision"] == "block":
                msg = f"BLOCKED by scope guard: {gate['reason']}"
                self._record(
                    kind="scope_decision", tool=name, status="blocked",
                    url=gate_url, method=method,
                    scope=self._scope_snapshot(gate_url, gate),
                    observation=msg,
                )
                return msg
            if gate["decision"] == "require_approval":
                if sqlmap_file_host is not None:
                    target_desc = f"targets {sqlmap_file_host} via request_file"
                else:
                    target_desc = f"issues a state-changing request ({method})"
                msg = (f"REQUIRES APPROVAL: {name} {target_desc} — a human "
                       f"must review and run this manually before it "
                       f"proceeds. Not executed.")
                self._record(
                    kind="scope_decision", tool=name, status="require_approval",
                    url=gate_url, method=method,
                    scope=self._scope_snapshot(gate_url, gate),
                    observation=msg,
                )
                return msg
            # Kiểm scope phía trên mới kiểm domain --target;
            # recon có thể tìm URL/subdomain ngoài phạm vi.
            # Lọc file recon tại chỗ trước khi scanner đọc.
            self._filter_recon_urls_to_scope(domain)

        try:
            if name == "run_recon":
                ok = h.run_recon(
                    domain,
                    scope_lock=args.get("scope_lock", self.scope_lock),
                    max_urls=int(args.get("max_urls", self.max_urls)),
                )
                obs = self._summarize_recon(domain, ok)

            elif name == "run_vuln_scan":
                ok = h.run_vuln_scan(
                    domain,
                    quick=bool(args.get("quick", False)),
                    full=bool(args.get("full", False)),
                )
                obs = self._summarize_findings(domain, "scan", ok)

            elif name == "run_js_analysis":
                ok = h.run_js_analysis(domain)
                obs = self._summarize_findings(domain, "js", ok)

            elif name == "run_secret_hunt":
                ok = h.run_secret_hunt(domain)
                obs = self._summarize_findings(domain, "secrets", ok)

            elif name == "run_param_discovery":
                ok = h.run_param_discovery(domain)
                obs = self._summarize_params(domain, ok)

            elif name == "run_post_param_discovery":
                cookies = args.get("cookies", self.default_cookies)
                ok = h.run_post_param_discovery(domain, cookies=cookies)
                obs = self._summarize_post_params(domain, ok)

            elif name == "run_api_fuzz":
                ok = h.run_api_fuzz(domain)
                obs = self._summarize_findings(domain, "api", ok)

            elif name == "run_cors_check":
                ok = h.run_cors_check(domain)
                obs = self._summarize_findings(domain, "cors", ok)

            elif name == "run_cms_exploit":
                ok = h.run_cms_exploit(domain)
                obs = self._summarize_findings(domain, "cms", ok)

            elif name == "run_rce_scan":
                ok = h.run_rce_scan(domain)
                obs = self._summarize_findings(domain, "rce", ok)

            elif name == "run_sqlmap_targeted":
                ok = h.run_sqlmap_targeted(domain)
                obs = self._summarize_findings(domain, "sqlmap", ok)

            elif name == "run_sqlmap_on_file":
                req_file = args.get("request_file", "")
                if not req_file or not os.path.isfile(req_file):
                    msg = f"ERROR: request_file not found: {req_file}"
                    self._record(kind="action", tool=name, status="error", observation=msg,
                                 extra={"request_file": req_file})
                    return msg
                ok = h.run_sqlmap_request_file(
                    req_file, domain=domain,
                    level=int(args.get("level", 5)),
                    risk=int(args.get("risk", 3)),
                )
                obs = f"sqlmap (request-file) completed. Injectable: {ok}"

            elif name == "run_jwt_audit":
                ok = h.run_jwt_audit(domain)
                obs = self._summarize_findings(domain, "jwt", ok)

            elif name == "read_recon_summary":
                obs = self._read_recon_files(domain)

            elif name == "read_findings_summary":
                obs = self._read_findings_files(domain)

            elif name == "update_working_memory":
                notes = args.get("notes", "")
                self.memory.working_memory = notes
                self.memory.save()
                return f"Working memory updated ({len(notes)} chars)."

            elif name == "finish":
                return f"FINISH: {args.get('verdict', 'Hunt complete.')}"

            else:
                return f"Unknown tool: {name}"

        except Exception as exc:
            if name in self.NETWORK_TOOLS:
                self._guard.record_failure(domain)
            tb = traceback.format_exc()
            msg = f"Tool {name} raised exception: {exc}\n{tb[:500]}"
            if name in self.NETWORK_TOOLS:
                self._record(
                    kind="action", tool=name, status="error",
                    url=gate_url, method=method,
                    scope=self._scope_snapshot(gate_url, gate) if gate_url else None,
                    observation=msg,
                    timing={"elapsed_s": round(time.time() - t0, 1)},
                )
            return msg

        if name in self.NETWORK_TOOLS:
            self._guard.record_success(domain)

        elapsed = round(time.time() - t0, 1)
        obs_full = f"{obs}\n\n[{name} completed in {elapsed}s]"

        if name in self.NETWORK_TOOLS:
            self._record(
                kind="action", tool=name, status="ok",
                url=gate_url, method=method,
                scope=self._scope_snapshot(gate_url, gate) if gate_url else None,
                observation=obs_full[:3000],
                timing={"elapsed_s": elapsed},
            )

        # Cập nhật bộ nhớ.
        self.memory.add_observation(name, obs_full)
        self.memory.completed_steps.append(name)
        self.memory.step_count += 1

        # Phân loại tín hiệu mức cao trong đầu ra để xử lý qua luồng finding/candidate.
        self._classify_obs(name, obs_full)
        self.memory.save()

        return obs_full

    def _time_remaining_fraction(self) -> float:
        """Tỷ lệ ngân sách còn lại từ 0 đến 1, dựa trên time_budget_hours và mốc dispatcher. Dùng cùng phép tính elapsed/remaining như ReActAgent nhưng độc lập để ToolDispatcher vẫn được gọi riêng trong test/công cụ khác."""
        total_secs = self._time_budget_hours * 3600
        if total_secs <= 0:
            return 0.0
        elapsed = time.time() - self._start_time
        remaining = total_secs - elapsed
        return max(0.0, remaining / total_secs)

    @staticmethod
    def _parse_request_file_host(request_file: str) -> str | None:
        """Đọc host từ file HTTP thô kiểu sqlmap/Burp bằng dòng Host:. Đây không phải parser HTTP đầy đủ. Trả host kèm port nếu có, hoặc None nếu file không đọc được/thiếu Host. Bên gọi phải coi None là từ chối, không mặc định trong scope. Xem finding #2, SECURITY-REVIEW-2026-08-22.md."""
        try:
            with open(request_file, "r", errors="replace") as f:
                for line in f:
                    m = re.match(r"^\s*Host:\s*(.+?)\s*$", line, re.IGNORECASE)
                    if m:
                        return m.group(1).strip()
        except OSError:
            return None
        return None

    def _filter_recon_urls_to_scope(self, domain: str) -> None:
        """Lọc TẠI CHỖ mọi file URL recon mà scanner sử dụng trước khi quét. dispatch() mới kiểm self.domain, trong khi scanner đọc cả host/URL từ recon. Không chỉ urls/all.txt: còn urls/with_params.txt, urls/js_files.txt, urls/api_endpoints.txt và live/urls.txt được tạo trước, không tự được tái tạo từ all.txt đã lọc. Thiếu file thì bỏ qua để hoạt động trước khi recon hoàn tất. Theo bối cảnh nguồn, các file priority/critical_hosts.txt, high_hosts.txt, prioritized_hosts.txt có thể được scanner đọc nhưng chưa có mã tạo, nên chưa thêm lọc mã chết cho chúng. Xem finding #2 và phần bổ sung, SECURITY-REVIEW-2026-08-22.md."""
        if self._guard._scope_checker is None:
            return  # Trường hợp này fail_closed đã chặn toàn bộ dispatch từ trước.
        h = _h()
        try:
            recon_dir = h._resolve_recon_dir(domain)
        except Exception:
            return
        relative_paths = (
            os.path.join("urls", "all.txt"),
            os.path.join("urls", "with_params.txt"),
            os.path.join("urls", "js_files.txt"),
            os.path.join("urls", "api_endpoints.txt"),
            os.path.join("live", "urls.txt"),
        )
        for rel_path in relative_paths:
            urls_file = os.path.join(recon_dir, rel_path)
            if not os.path.isfile(urls_file):
                continue
            self._guard._scope_checker.filter_file(urls_file)

    # ── Định dạng quan sát ──

    def _summarize_recon(self, domain: str, ok: bool) -> str:
        h = _h()
        recon_dir = h._resolve_recon_dir(domain)
        lines = [f"run_recon: {'OK' if ok else 'PARTIAL'}"]

        # Đếm host đang hoạt động.
        for fn in ("live/httpx_full.txt", "httpx_full.txt"):
            fp = os.path.join(recon_dir, fn)
            if os.path.isfile(fp):
                count = sum(1 for _ in open(fp) if _.strip())
                lines.append(f"Live hosts: {count}")
                break

        # Đếm subdomain đã phân giải.
        for fn in ("resolved.txt", "all.txt"):
            fp = os.path.join(recon_dir, fn)
            if os.path.isfile(fp):
                count = sum(1 for _ in open(fp) if _.strip())
                lines.append(f"Subdomains: {count}")
                break

        # Công nghệ nhận diện.
        for fn in ("tech_priority.txt", "tech.txt"):
            fp = os.path.join(recon_dir, fn)
            if os.path.isfile(fp):
                techs = [l.strip() for l in open(fp) if l.strip()][:10]
                lines.append(f"Tech detected: {', '.join(techs)}")
                break

        # URL có tham số.
        for fn in ("urls/with_params.txt", "params/with_params.txt"):
            fp = os.path.join(recon_dir, fn)
            if os.path.isfile(fp):
                count = sum(1 for _ in open(fp) if _.strip())
                lines.append(f"Parameterized URLs: {count}")
                break

        return "\n".join(lines)

    def _summarize_findings(self, domain: str, label: str, ok: bool) -> str:
        h = _h()
        findings_dir = h._resolve_findings_dir(domain, create=False)
        lines = [f"{label}: {'OK' if ok else 'ran (check manually)'}"]

        # Tìm file .txt có nội dung trong thư mục finding.
        if findings_dir and os.path.isdir(findings_dir):
            for root, _, files in os.walk(findings_dir):
                for fn in files:
                    if not fn.endswith(".txt"):
                        continue
                    fp = os.path.join(root, fn)
                    try:
                        content = Path(fp).read_text(errors="replace")
                        if any(kw in content.lower() for kw in
                               ("critical", "high", "vulnerable", "injectable",
                                "rce", "sqli", "open redirect", "exposed", "default cred")):
                            head = content[:400].replace("\n", " ")
                            lines.append(f"  [{fn}] {delimit_untrusted(f'findings:{fn}', head)}")
                    except Exception:
                        pass

        if len(lines) == 1:
            lines.append("  No HIGH/CRITICAL findings in artifacts (check logs above for details).")
        return "\n".join(lines[:20])

    def _summarize_params(self, domain: str, ok: bool) -> str:
        h = _h()
        recon_dir  = h._resolve_recon_dir(domain)
        params_dir = os.path.join(recon_dir, "params")
        lines = [f"run_param_discovery: {'OK' if ok else 'partial'}"]
        for fn in ("paramspider.txt", "arjun.json"):
            fp = os.path.join(params_dir, fn)
            if os.path.isfile(fp):
                count = sum(1 for _ in open(fp) if _.strip())
                lines.append(f"  {fn}: {count} lines")
        return "\n".join(lines)

    def _summarize_post_params(self, domain: str, ok: bool) -> str:
        h = _h()
        recon_dir  = h._resolve_recon_dir(domain)
        params_dir = os.path.join(recon_dir, "params")
        lines = [f"run_post_param_discovery: {'found POST params' if ok else 'no POST params found'}"]
        fp = os.path.join(params_dir, "post_params.json")
        if os.path.isfile(fp):
            try:
                data = json.loads(Path(fp).read_text())
                for url, info in list(data.items())[:8]:
                    params = ", ".join(info.get("params", [])[:6])
                    lines.append(f"  POST {delimit_untrusted('post param endpoint', f'{url}  →  [{params}]')}")
            except Exception:
                pass
        return "\n".join(lines)

    def _read_recon_files(self, domain: str) -> str:
        h = _h()
        recon_dir = h._resolve_recon_dir(domain)
        parts = []

        for label, fn in [
            ("Live hosts (sample)",    "httpx_full.txt"),
            ("Tech priority",          "tech_priority.txt"),
            ("Parameterized URLs",     "urls/with_params.txt"),
            ("All URLs (sample)",      "urls/all.txt"),
        ]:
            fp = os.path.join(recon_dir, fn)
            if os.path.isfile(fp):
                lines = [l.strip() for l in open(fp) if l.strip()]
                count = len(lines)
                sample = lines[:20]
                wrapped = delimit_untrusted(f"recon:{fn}", "\n".join(sample))
                parts.append(f"=== {label} ({count} total) ===\n{wrapped}")

        return "\n\n".join(parts) if parts else "No recon data found. Run run_recon first."

    def _read_findings_files(self, domain: str) -> str:
        h = _h()
        findings_dir = h._resolve_findings_dir(domain, create=False)
        if not findings_dir or not os.path.isdir(findings_dir):
            return "No findings directory. Run vulnerability scans first."

        parts = []
        for root, _, files in os.walk(findings_dir):
            for fn in sorted(files):
                if not fn.endswith((".txt", ".json")):
                    continue
                fp = os.path.join(root, fn)
                try:
                    content = Path(fp).read_text(errors="replace")
                    if content.strip():
                        rel = os.path.relpath(fp, findings_dir)
                        parts.append(f"=== {rel} ===\n{delimit_untrusted(f'findings:{rel}', content[:800])}")
                except Exception:
                    pass

        if not parts:
            return "Findings directory exists but is empty."
        combined = "\n\n".join(parts)
        # Cắt ngắn để không làm tràn context.
        if len(combined) > MAX_CTX_CHARS:
            combined = combined[:MAX_CTX_CHARS] + "\n...[truncated]"
        return combined

    # Từ khóa ánh xạ sang gợi ý mức độ và skill verifier candidate.
    # Từ khóa scanner luôn chỉ tạo CANDIDATE, không tự xác nhận
    # lỗi của chính nó; verifier phải nâng candidate thành finding.
    _CANDIDATE_SKILL = [
        ("rce_confirmed", "CRITICAL", "hunt-rce"),
        ("injectable", "HIGH", "hunt-sqli"),
        ("sql injection", "HIGH", "hunt-sqli"),
        ("rce", "HIGH", "hunt-rce"),
        ("default cred", "HIGH", "hunt-auth-bypass"),
        ("open redirect", "MEDIUM", "hunt-open-redirect"),
        ("cors", "MEDIUM", "hunt-cors"),
        ("exposed", "MEDIUM", "hunt-source-leak"),
        ("ssrf", "HIGH", "hunt-ssrf"),
        ("idor", "HIGH", "hunt-idor"),
        ("xss", "MEDIUM", "hunt-xss"),
    ]

    def _classify_obs(self, tool: str, obs: str) -> None:
        """Chuyển các dòng khớp từ khóa severity thành CANDIDATE lead. Trước đây substring được nâng thẳng CRITICAL/HIGH, dễ báo nhầm. Nay lưu lead chưa xác minh và đẩy lên sổ, chỉ có verifier phù hợp mới xác nhận finding."""
        obs_l = obs.lower()
        matched = next(((sev, skill) for kw, sev, skill in self._CANDIDATE_SKILL
                        if kw in obs_l), None)
        if not matched:
            if any(kw in obs_l for kw in ("medium", "high", "critical")):
                matched = ("LOW", "hunt-misc")  # Tín hiệu yếu chỉ tạo candidate ưu tiên thấp.
            else:
                return  # Chưa đủ để tạo candidate.

        sev_hint, skill = matched
        summary = ""
        for ln in obs.splitlines():
            if any(kw in ln.lower() for kw in
                   ("critical", "high", "injectable", "rce", "exposed", "found",
                    "medium", "sql", "ssrf", "idor", "xss", "cors", "redirect")):
                summary = ln.strip()[:300]
                break
        if not summary:
            return

        self.memory.add_candidate(
            tool, sev_hint, summary, skill=skill,
            parent_evidence_id=self.last_evidence_id,
            evidence_store=self._evidence,
            session_id=self.session_id,
        )
        # Đẩy lên lead board để không bỏ quên và verifier/swarm có thể nhận;
        # làm best-effort, không để lỗi ghi bảng làm hỏng agent.
        try:
            import importlib
            lb = importlib.import_module("tools.lead_board")
            prio = {"CRITICAL": "high", "HIGH": "high",
                    "MEDIUM": "med", "LOW": "low"}.get(sev_hint, "low")
            lb.add(self.domain, skill, summary[:200],
                   f"{tool} candidate", prio)
        except Exception:  # noqa: BLE001
            pass


# ──────────────────────────────────────────────────────────────────────────────
# Agent ReAct cốt lõi dùng tool calling Ollama.
# ──────────────────────────────────────────────────────────────────────────────

# ──────────────────────────────────────────────────────────────────────────────
# Bộ phát hiện vòng lặp: băm chữ ký lời gọi trong cửa sổ 12 bước.
# ──────────────────────────────────────────────────────────────────────────────

class LoopDetector:
    """Nhận diện agent lặp cùng lời gọi. Giữ 12 chữ ký gần nhất, cảnh báo ở ba lần và yêu cầu đổi hướng ở năm lần. Chữ ký gồm tên tool và 300 ký tự đầu đối số đã serialize."""
    WINDOW = 12
    WARN_AT  = 3
    BREAK_AT = 5

    def __init__(self):
        self._history: list[str] = []
        self._counts:  dict[str, int] = {}

    def record(self, tool: str, args: dict) -> tuple[bool, bool]:
        """Ghi lời gọi, trả warn và must_break. warn khi đạt WARN_AT lần; must_break khi đạt BREAK_AT."""
        sig = tool + ":" + json.dumps(args, sort_keys=True)[:300]
        self._history.append(sig)
        if len(self._history) > self.WINDOW:
            evicted = self._history.pop(0)
            self._counts[evicted] = max(0, self._counts.get(evicted, 0) - 1)
        self._counts[sig] = self._counts.get(sig, 0) + 1
        n = self._counts[sig]
        return n >= self.WARN_AT, n >= self.BREAK_AT

    def reset(self) -> None:
        self._history.clear()
        self._counts.clear()


# ──────────────────────────────────────────────────────────────────────────────
# Tracer JSONL chỉ nối thêm, flush ngay để theo dõi bằng tail -f.
# ──────────────────────────────────────────────────────────────────────────────

class AgentTracer:
    """Nhật ký sự kiện JSONL: mỗi dòng một object, flush ngay. Có thể dùng tail -f session.jsonl để xem agent đang làm gì."""

    # Tên khóa đối số có giá trị không được ghi ra file/stdout
    # ở dạng rõ như cookie/token/password, so không phân biệt hoa thường.
    _REDACT_KEYS = {"cookies", "cookie", "authorization", "token", "password"}

    def __init__(self, log_path: str):
        self.log_path = log_path
        Path(log_path).parent.mkdir(parents=True, exist_ok=True)
        self._f = open(log_path, "a", buffering=1)  # Đệm theo dòng.

    def _write(self, event: dict) -> None:
        event.setdefault("ts", datetime.now().isoformat())
        # Che TRƯỚC khi ghi trace xuống đĩa vì đây là nơi lưu bền.
        # Dùng redactor tập trung theo khóa và nội dung,
        # để cả preview kết quả, text finding và hướng dẫn bump đều được xử lý.
        self._f.write(json.dumps(_redact_obj(event)) + "\n")
        self._f.flush()

    @classmethod
    def redact_args(cls, args: dict) -> dict:
        """Trả bản sao args đã che giá trị nhạy cảm qua redactor tập trung. _REDACT_KEYS chỉ giữ làm tham chiếu tương thích cũ, không tạo bộ quy tắc riêng."""
        return _redact_obj(dict(args))

    def tool_call(self, tool: str, args: dict, step: int = 0) -> None:
        safe_args = self.redact_args(args)
        self._write({"event": "tool_call", "step": step, "tool": tool, "args": safe_args})

    def tool_result(self, tool: str, result: str, elapsed: float, step: int,
                    evidence_id: str | None = None) -> None:
        event = {"event": "tool_result", "step": step, "tool": tool,
                 "elapsed_s": elapsed, "result_preview": result[:400]}
        if evidence_id:
            event["evidence_id"] = evidence_id
        self._write(event)

    def loop_warn(self, tool: str, count: int, step: int) -> None:
        self._write({"event": "loop_warn", "step": step, "tool": tool, "count": count})

    def loop_break(self, tool: str, step: int) -> None:
        self._write({"event": "loop_break", "step": step, "tool": tool})

    def bump(self, message: str, step: int) -> None:
        self._write({"event": "bump", "step": step, "message": message})

    def finding(self, severity: str, tool: str, text: str) -> None:
        self._write({"event": "finding", "severity": severity, "tool": tool, "text": text[:300]})

    def finish(self, verdict: str, step: int, elapsed_mins: float) -> None:
        self._write({"event": "finish", "step": step,
                     "elapsed_mins": elapsed_mins, "verdict": verdict})

    def close(self) -> None:
        self._f.close()


# ──────────────────────────────────────────────────────────────────────────────
# Chạy đua nhiều model bằng asyncio FIRST_COMPLETED.
# ──────────────────────────────────────────────────────────────────────────────

def race_analysis(prompt: str, models: list[str], client,
                  system: str = "", timeout: int = 120) -> str:
    """Gửi cùng câu phân tích tới nhiều model Ollama, lấy câu trả lời không rỗng hoàn tất đầu tiên. Dùng cho triage/gợi ý bước tiếp/phân loại, không thay bằng chứng xác minh. Chỉ có một model thì chạy tuần tự."""
    import threading

    result_holder: dict[str, str] = {}
    done_event = threading.Event()

    def _call(model: str) -> None:
        try:
            resp = client.chat(
                model=model,
                messages=[
                    {"role": "system", "content": system or AGENT_SYSTEM},
                    {"role": "user",   "content": prompt},
                ],
                options={"num_predict": 800, "temperature": 0.1, "num_ctx": 8192},
            )
            text = (resp.get("message", {}).get("content") or "").strip()
            if text and not done_event.is_set():
                result_holder["winner"] = model
                result_holder["text"]   = text
                done_event.set()
        except Exception:
            pass

    threads = [threading.Thread(target=_call, args=(m,), daemon=True) for m in models]
    for t in threads:
        t.start()
    done_event.wait(timeout=timeout)

    if "text" in result_holder:
        winner = result_holder["winner"]
        print(f"{DIM}[Race] Winner: {winner}{NC}", flush=True)
        return result_holder["text"]

    # Dự phòng chạy tuần tự.
    for m in models:
        try:
            resp = client.chat(
                model=m,
                messages=[
                    {"role": "system", "content": system or AGENT_SYSTEM},
                    {"role": "user",   "content": prompt},
                ],
                options={"num_predict": 800, "temperature": 0.1, "num_ctx": 8192},
            )
            text = (resp.get("message", {}).get("content") or "").strip()
            if text:
                return text
        except Exception:
            continue
    return ""


AGENT_SYSTEM = """\
Bạn là chuyên gia tự động tìm lỗ hổng bảo mật có trình độ cao, làm việc trong chương trình bug bounty hoặc đợt đánh giá lỗ hổng và kiểm thử xâm nhập (VAPT) đã được cho phép.
Bạn có các công cụ thực hiện quét bảo mật trên hệ thống thực tế. Hãy chọn và sử dụng chúng có chiến lược, phù hợp với thông tin đã thu thập.

CÁC QUY TẮC CHÍNH:
1. Nếu chưa có dữ liệu trinh sát, luôn bắt đầu bằng run_recon để thu thập thông tin mục tiêu.
2. Sau khi trinh sát, gọi read_recon_summary để hiểu các thành phần và chức năng có thể kiểm thử trước khi chọn công cụ tiếp theo.
3. Ưu tiên theo mức độ ảnh hưởng: khai thác lỗi CMS > thực thi mã từ xa (RCE) > chèn lệnh SQL (SQLi) > truy cập đối tượng trái phép qua ID (IDOR) > lộ thông tin bí mật (secrets) > phát hiện chỉ cung cấp thông tin (info).
4. Nếu phát hiện Drupal hoặc WordPress → gọi run_cms_exploit ngay.
5. Nếu phát hiện Java/Tomcat/JBoss/Spring → gọi run_rce_scan và run_post_param_discovery.
6. Nếu tìm thấy URL có tham số → gọi run_sqlmap_targeted.
7. Nếu token JWT xuất hiện trong bất kỳ dữ liệu trinh sát nào → gọi run_jwt_audit.
8. Sau mỗi phát hiện đáng chú ý, dùng update_working_memory để cập nhật ghi chép làm việc.
9. Gọi finish khi đã chạy xong các công cụ ưu tiên cao, khi thời gian còn ít hoặc khi không còn thành phần hay chức năng mới để kiểm thử.
10. KHÔNG chạy lại công cụ đã hoàn tất trong phiên hiện tại, trừ khi có lý do rõ ràng cho việc chạy lại.

Phân tích từng bước. Dựa trên những gì đã biết, chọn hành động tiếp theo có khả năng tạo ra ảnh hưởng lớn nhất."""


class ReActAgent:
    """Vòng ReAct tích hợp dùng Ollama native tool calling. Không cần LangGraph, nhưng cần package ollama và môi trường model phù hợp."""

    MIN_STEPS_BEFORE_FINISH = 6  # Yêu cầu chạy ít nhất N tool trước khi được finish theo chính sách persistence.

    def __init__(self, domain: str, memory: HuntMemory,
                 dispatcher: ToolDispatcher,
                 max_steps: int = 20,
                 time_budget_hours: float = 2.0,
                 model: str | None = None,
                 tracer: AgentTracer | None = None):
        self.domain     = domain
        self.memory     = memory
        self.dispatcher = dispatcher
        self.max_steps  = max_steps
        self.time_start = time.time()
        self.time_budget_secs = time_budget_hours * 3600
        self.done       = False
        self.verdict    = ""

        # Các kỹ thuật lấy cảm hứng ctf-agent.
        self.loop_detector = LoopDetector()
        self.tracer        = tracer  # Được gắn từ bên ngoài sau khi biết session_file.
        self.bump_file     = ""      # run_agent_hunt đặt đường file bump để người vận hành bổ sung hướng dẫn.

        # Các model đua cho phân tích/triage theo danh sách cấu hình, ví dụ baron-llm và qwen3 trong nguồn.
        self._race_models: list[str] = []

        if not _OLLAMA_OK:
            raise RuntimeError("Ollama Python package not installed: pip install ollama")

        self.client = _ollama_lib.Client(host=OLLAMA_HOST)
        requested_model = model or os.environ.get("BRAIN_MODEL") or None
        self.model  = requested_model or self._pick_tool_capable_model()
        if not self.model:
            raise RuntimeError("No Ollama model available. Pull one: ollama pull qwen2.5:32b")

        if requested_model:
            available = [m.model for m in self.client.list().models]
            if requested_model not in available:
                raise RuntimeError(
                    f"Requested Ollama model '{requested_model}' is not installed. "
                    f"Run: ollama pull {requested_model}"
                )

        # Tôn trọng lựa chọn model tường minh; chỉ tự chạy đua trong chế độ tự động.
        try:
            available = [m.model for m in self.client.list().models]
            if requested_model:
                self._race_models = [self.model]
            elif "baron-llm:latest" in available and "baron-llm:latest" != self.model:
                self._race_models = [self.model, "baron-llm:latest"]
            else:
                self._race_models = [self.model]
        except Exception:
            self._race_models = [self.model]

        print(f"{GREEN}[Agent] ReAct loop online — model: {BOLD}{self.model}{NC}", flush=True)
        race_note = f"  race_models={self._race_models}" if len(self._race_models) > 1 else ""
        print(f"{DIM}[Agent] max_steps={max_steps}  budget={time_budget_hours}h  "
              f"tool_calling=native{race_note}{NC}", flush=True)

    def _pick_tool_capable_model(self) -> str | None:
        """Ưu tiên model có hỗ trợ tool calling Ollama theo danh sách công cụ."""
        tool_capable_first = [
            "qwen3-coder-64k:latest",
            "qwen3-coder:30b",
            "qwen2.5:32b",
            "qwen2.5-coder:32b",
            "qwen3:30b-a3b",
            "qwen3:14b",
            "qwen3:8b",
            "mistral:7b-instruct-v0.3-q8_0",
        ]
        try:
            available = [m.model for m in self.client.list().models]
        except Exception:
            return None

        for pref in tool_capable_first:
            if pref in available:
                return pref
        # Dự phòng chọn model khả dụng đầu tiên.
        return available[0] if available else None

    def _build_context(self) -> str:
        """Dựng khối trạng thái hiện tại đặt trước mỗi thông điệp LLM."""
        elapsed_mins = round((time.time() - self.time_start) / 60, 1)
        budget_mins  = round(self.time_budget_secs / 60, 1)
        remaining    = round((self.time_budget_secs - (time.time() - self.time_start)) / 60, 1)

        completed = list(dict.fromkeys(self.memory.completed_steps))
        ctx_parts = [
            f"## Autonomous Hunt — {self.domain}",
            f"Step {self.memory.step_count + 1}/{self.max_steps}  "
            f"| Elapsed {elapsed_mins}m / {budget_mins}m budget  "
            f"| {remaining}m remaining",
            "",
            f"## Completed steps ({len(completed)})",
            ", ".join(completed) if completed else "(none yet)",
            "",
            "## Working memory (your notes)",
            self.memory.working_memory or "(empty — use update_working_memory to take notes)",
            "",
            "## Findings so far",
            self.memory.findings_summary(),
            "",
            "## Recent tool outputs (last 3)",
            self.memory.recent_observations(3),
        ]
        return "\n".join(ctx_parts)

    def _check_bump(self) -> str | None:
        """Kiểm tra người vận hành có thêm hướng dẫn qua file bump không."""
        if not self.bump_file or not os.path.isfile(self.bump_file):
            return None
        try:
            msg = Path(self.bump_file).read_text().strip()
            if msg:
                Path(self.bump_file).write_text("")  # Đọc xong thì tiêu thụ nội dung bump.
                return msg
        except Exception:
            pass
        return None

    def step(self) -> str | None:
        """Thực hiện một bước ReAct; trả chuỗi quan sát hoặc None nếu kết thúc."""
        if self.done:
            return None

        time_left = self.time_budget_secs - (time.time() - self.time_start)
        if time_left < 60:
            print(f"{YELLOW}[Agent] Time budget exhausted — stopping.{NC}", flush=True)
            self.done = True
            return None

        # ── Kiểm file bump: hướng dẫn của người vận hành trong lúc chạy ──
        bump_msg = self._check_bump()
        if bump_msg:
            print(f"{YELLOW}[Agent] BUMP received: {bump_msg}{NC}", flush=True)
            if self.tracer:
                self.tracer.bump(bump_msg, self.memory.step_count)
            self.loop_detector.reset()  # Bắt đầu lại bộ đếm/định hướng sau hướng dẫn mới theo nhánh này.
            self.memory.working_memory += f"\n\n[OPERATOR GUIDANCE] {bump_msg}"
            self.memory.save()

        context  = self._build_context()
        user_msg = f"{context}\n\nWhat is the best next action? Call the appropriate tool."

        print(f"\n{CYAN}{'─'*60}{NC}", flush=True)
        print(f"{BOLD}[Agent] Step {self.memory.step_count + 1} — calling LLM...{NC}", flush=True)

        try:
            response = self.client.chat(
                model=self.model,
                messages=[
                    {"role": "system",    "content": AGENT_SYSTEM},
                    {"role": "user",      "content": user_msg},
                ],
                tools=TOOLS,
                options={
                    "num_ctx":     16384,
                    "num_predict": 1024,
                    "temperature": 0.1,
                },
            )
        except Exception as e:
            print(f"{RED}[Agent] LLM call failed: {e}{NC}", flush=True)
            return f"LLM error: {e}"

        msg = response.get("message", {})

        # ── Đường native tool calling ──
        tool_calls = msg.get("tool_calls", [])
        if tool_calls:
            results = []
            for tc in tool_calls:
                fn   = tc.get("function", {})
                name = fn.get("name", "")
                args = fn.get("arguments", {})
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except Exception:
                        args = {}

                # ── Chặn kết thúc quá sớm theo chính sách persistence ──
                if name == "finish" and self.memory.step_count < self.MIN_STEPS_BEFORE_FINISH:
                    remaining_needed = self.MIN_STEPS_BEFORE_FINISH - self.memory.step_count
                    print(f"{YELLOW}[Agent] Finish blocked — only {self.memory.step_count} steps done, "
                          f"need {remaining_needed} more. Continuing...{NC}", flush=True)
                    results.append(
                        f"[SYSTEM] Too early to finish. You have only run "
                        f"{self.memory.step_count} tools. Run at least "
                        f"{remaining_needed} more high-impact tools before concluding."
                    )
                    continue

                # ── Nhận diện vòng lặp ──
                warn, must_break = self.loop_detector.record(name, args)
                if must_break:
                    print(f"{RED}[Agent] Loop detected on '{name}' — forcing direction change{NC}",
                          flush=True)
                    if self.tracer:
                        self.tracer.loop_break(name, self.memory.step_count)
                    self.loop_detector.reset()
                    results.append(
                        f"[SYSTEM] Loop detected: '{name}' called 5+ times with identical args. "
                        f"You MUST switch strategy. Try a completely different tool or angle. "
                        f"What have you NOT tried yet?"
                    )
                    continue
                if warn:
                    print(f"{YELLOW}[Agent] Loop warning: '{name}' repeated — consider switching{NC}",
                          flush=True)
                    if self.tracer:
                        self.tracer.loop_warn(name, LoopDetector.WARN_AT, self.memory.step_count)

                safe_args = AgentTracer.redact_args(args)
                print(f"{MAGENTA}[Agent] Tool: {BOLD}{name}{NC}{MAGENTA}  args={json.dumps(safe_args)}{NC}",
                      flush=True)
                if self.tracer:
                    self.tracer.tool_call(name, args, self.memory.step_count)

                t0  = time.time()
                obs = self.dispatcher.dispatch(name, args)
                elapsed = round(time.time() - t0, 1)

                if self.tracer:
                    self.tracer.tool_result(
                        name, obs, elapsed, self.memory.step_count,
                        evidence_id=self.dispatcher.last_evidence_id,
                    )

                results.append(obs)

                if name == "finish":
                    self.done    = True
                    self.verdict = args.get("verdict", "")
                    if self.tracer:
                        self.tracer.finish(self.verdict, self.memory.step_count,
                                           round((time.time() - self.time_start) / 60, 1))

            return "\n\n---\n\n".join(results)

        # ── Dự phòng parse văn bản khi model không dùng tool calling ──
        content = msg.get("content", "")
        if content:
            print(f"{DIM}[Agent] LLM text response (no tool call):\n{content[:300]}{NC}",
                  flush=True)
            # Thử parse Action: tool_name và Action Input: object JSON.
            parsed = self._parse_react_text(content)
            if parsed:
                name, args = parsed
                print(f"{MAGENTA}[Agent] Parsed from text: {name}{NC}", flush=True)
                if self.tracer:
                    self.tracer.tool_call(name, args, self.memory.step_count)
                t0  = time.time()
                obs = self.dispatcher.dispatch(name, args)
                # Đường fallback văn bản cũng phải ghi trace kết quả để quyết định
                # BLOCK theo scope có thể kiểm toán trong agent_trace.jsonl
                # giống tool calling, không chỉ nằm trong quan sát phiên.
                if self.tracer:
                    self.tracer.tool_result(
                        name, obs, round(time.time() - t0, 1),
                        self.memory.step_count,
                        evidence_id=self.dispatcher.last_evidence_id,
                    )
                if name == "finish":
                    self.done    = True
                    self.verdict = args.get("verdict", "")
                return obs

        # LLM không đưa kết quả dùng được thì nhắc điều chỉnh.
        self.memory.step_count += 1
        return "(LLM produced no tool call — will retry next step)"

    def _parse_react_text(self, text: str) -> tuple[str, dict] | None:
        """Parse kiểu ReAct bằng văn bản cũ làm fallback cho model không tool calling."""
        import re
        # Khớp Action: tool_name rồi Action Input: object ở dòng tiếp.
        m = re.search(
            r"Action:\s*(\w+)\s*\nAction\s+Input:\s*(\{.*?\})",
            text, re.DOTALL
        )
        if m:
            name = m.group(1)
            try:
                args = json.loads(m.group(2))
            except Exception:
                args = {}
            if name in TOOL_NAMES:
                return name, args

        # Dạng đơn giản chỉ có Action: tool_name, không đối số.
        m2 = re.search(r"Action:\s*(\w+)", text)
        if m2:
            name = m2.group(1)
            if name in TOOL_NAMES:
                return name, {}

        return None

    def run(self) -> dict:
        """Chạy vòng ReAct tới finish hoặc max_steps."""
        from tools.banner import print_banner
        print_banner(
            "ReAct Hunt Agent",
            target=self.domain,
            steps=[
                ("Observe", "read working memory + last 5 tool observations"),
                ("Think",   "LLM picks the next best tool from finding history"),
                ("Act",     "run tool, parse output, persist findings to session"),
                ("Loop",    "repeat until max-steps or LLM signals done"),
            ],
        )

        for i in range(self.max_steps):
            if self.done:
                break

            obs = self.step()
            if obs:
                # In 500 ký tự đầu của quan sát.
                preview = _redact_obj(obs[:500]) + ("..." if len(obs) > 500 else "")
                print(f"{DIM}[Observation]\n{preview}{NC}\n", flush=True)

        if not self.done:
            print(f"{YELLOW}[Agent] Max steps ({self.max_steps}) reached.{NC}", flush=True)

        elapsed = round((time.time() - self.time_start) / 60, 1)
        print(f"\n{GREEN}[Agent] Hunt complete. ({elapsed} min){NC}")
        print(f"  Steps executed:  {self.memory.step_count}")
        print(f"  Completed tools: {', '.join(dict.fromkeys(self.memory.completed_steps))}")
        print(f"  Findings:        {len(self.memory.findings_log)}")
        if self.tracer:
            print(f"  Trace log:       {self.tracer.log_path}")
        if self.bump_file:
            print(f"  Bump file:       {self.bump_file}")
        if self.verdict:
            print(f"  Verdict:         {self.verdict}")

        return {
            "domain":           self.domain,
            "success":          True,
            "model":            self.model,
            "steps":            self.memory.step_count,
            "completed_steps":  list(dict.fromkeys(self.memory.completed_steps)),
            "reports":          len(self.memory.findings_log),
            "findings":         len(self.memory.findings_log),
            "findings_log":     self.memory.findings_log,
            "working_memory":   self.memory.working_memory,
            "verdict":          self.verdict,
            "session_file":     self.memory.session_file,
            # Ánh xạ completed_steps sang cờ phase mà print_dashboard kiểm tra.
            **{step: (step in self.memory.completed_steps)
               for step in ("recon", "scan", "js_analysis", "secret_hunt",
                            "param_discovery", "api_fuzz", "cors", "cms_exploit",
                            "rce_scan", "sqlmap", "jwt_audit")},
        }


# ──────────────────────────────────────────────────────────────────────────────
# Agent LangGraph tùy chọn, cần langgraph và langchain-ollama.
# ──────────────────────────────────────────────────────────────────────────────

def build_langgraph_agent(domain: str, dispatcher: ToolDispatcher,
                           memory: HuntMemory, model: str,
                           max_steps: int = 20):
    """Dựng agent ReAct LangGraph. State là MessagesState; node agent gọi LLM, tool đi qua ToolNode rồi quay lại agent; tools_condition chọn tool hoặc END."""
    if not _LANGGRAPH_OK:
        raise ImportError(
            "LangGraph not installed. Run:\n"
            "  pip install langgraph langchain-ollama\n"
            "Or use the built-in ReAct loop (default, no extra deps)."
        )

    from typing import TypedDict, Annotated
    from langgraph.graph import StateGraph, END
    from langgraph.graph.message import add_messages
    from langgraph.prebuilt import ToolNode, tools_condition
    from langchain_core.messages import HumanMessage, SystemMessage, AIMessage
    from langchain_core.tools import tool as lc_tool, StructuredTool
    import inspect

    # ── Bọc dispatcher thành LangChain tool ──
    lc_tools = []
    for tool_spec in TOOLS:
        fn_spec = tool_spec["function"]
        tool_name = fn_spec["name"]
        tool_desc = fn_spec["description"]
        props     = fn_spec["parameters"].get("properties", {})

        # Tạo closure giữ đúng tool_name.
        def _make_tool(tname):
            def _tool_fn(**kwargs):
                return dispatcher.dispatch(tname, kwargs)
            _tool_fn.__name__ = tname
            _tool_fn.__doc__  = tool_desc
            return lc_tool(_tool_fn)

        lc_tools.append(_make_tool(tool_name))

    # ── Gắn tool vào LLM ──
    llm = ChatOllama(
        model=model,
        base_url=OLLAMA_HOST,
        temperature=0.1,
        num_ctx=16384,
    )
    llm_with_tools = llm.bind_tools(lc_tools)

    # ── Trạng thái ──
    class HuntState(TypedDict):
        messages: Annotated[list, add_messages]

    # ── Các nút trong đồ thị ──
    def agent_node(state: HuntState) -> HuntState:
        context = f"Target: {domain}\n\n" + _build_context_for_langgraph(domain, memory)
        # Lần đầu thêm system prompt và context trước các message.
        msgs = state["messages"]
        if not any(isinstance(m, SystemMessage) for m in msgs):
            msgs = [SystemMessage(content=AGENT_SYSTEM),
                    HumanMessage(content=context)] + list(msgs)
        response = llm_with_tools.invoke(msgs)
        # Kiểm tín hiệu finish.
        if hasattr(response, "tool_calls"):
            for tc in (response.tool_calls or []):
                if tc.get("name") == "finish":
                    memory.working_memory += f"\n\nFINISHED: {tc.get('args', {}).get('verdict', '')}"
        return {"messages": [response]}

    tool_node = ToolNode(lc_tools)

    def should_continue(state: HuntState):
        last = state["messages"][-1]
        if not hasattr(last, "tool_calls") or not last.tool_calls:
            return END
        if any(tc.get("name") == "finish" for tc in last.tool_calls):
            return END
        if memory.step_count >= max_steps:
            return END
        return "tools"

    # ── Dựng graph ──
    graph = StateGraph(HuntState)
    graph.add_node("agent", agent_node)
    graph.add_node("tools", tool_node)
    graph.set_entry_point("agent")
    graph.add_conditional_edges("agent", should_continue, {"tools": "tools", END: END})
    graph.add_edge("tools", "agent")

    return graph.compile()


def _build_context_for_langgraph(domain: str, memory: HuntMemory) -> str:
    """Dùng cùng hàm dựng context cho node agent LangGraph."""
    completed = list(dict.fromkeys(memory.completed_steps))
    return (
        f"Completed steps: {', '.join(completed) or 'none'}\n"
        f"Working memory:\n{memory.working_memory or '(empty)'}\n\n"
        f"Findings so far:\n{memory.findings_summary()}\n\n"
        f"Recent observations:\n{memory.recent_observations(2)}"
    )


# ──────────────────────────────────────────────────────────────────────────────
# Điểm vào công khai khi hunt.py có --agent.
# ──────────────────────────────────────────────────────────────────────────────

def run_agent_hunt(
    domain: str,
    *,
    scope_lock: bool = False,
    max_urls: int = 100,
    max_steps: int = 20,
    time_budget_hours: float = 2.0,
    cookies: str = "",
    model: str | None = None,
    resume_session_id: str | None = None,
    use_langgraph: bool = False,
    scope_checker: ScopeChecker | None = None,
) -> dict:
    """Điểm vào chính cho phiên agent tự điều phối; hunt.py gọi khi có cờ --agent. Đây là chức năng của mã, không tự khởi chạy khi đọc bản dịch."""
    h = _h()
    model = model or os.environ.get("BRAIN_MODEL") or None

    # ── Chọn hoặc tiếp tục phiên ──
    session_id, recon_dir = h._activate_recon_session(
        domain,
        requested_session_id=resume_session_id or "latest",
        create=True,
    )
    session_dir  = recon_dir
    session_file = os.path.join(session_dir, "agent_session.json")

    print(f"{GREEN}[Agent] Session: {session_id} → {recon_dir}{NC}", flush=True)

    # ── Tạo memory và dispatcher ──
    # Chụp start_time ở đây rồi chia sẻ với ToolDispatcher để
    # cổng time budget dùng cùng mốc mà
    # ReActAgent.time_start sắp được đặt bên dưới;
    # hai bên đều đánh dấu thời điểm bắt đầu hunt gần như cùng lúc.
    hunt_start_time = time.time()
    memory     = HuntMemory(session_file)
    evidence   = EvidenceStore(session_dir)
    dispatcher = ToolDispatcher(
        domain, memory,
        scope_lock=scope_lock,
        max_urls=max_urls,
        default_cookies=cookies,
        scope_checker=scope_checker,
        time_budget_hours=time_budget_hours,
        start_time=hunt_start_time,
        evidence_store=evidence,
        session_id=session_id,
    )

    # Gắn cùng ScopeChecker vào module hunt suốt lượt chạy.
    # Nhờ vậy run_recon của hunt.py truyền SCOPE_ENFORCED=1
    # tới recon_engine.sh, không cho httpx tự theo redirect ra ngoài scope;
    # đồng thời gate target gốc và bộ lọc recon của hunt.py
    # bổ sung lớp bảo vệ với cùng checker, không có
    # triển khai thứ hai. Kết thúc thì khôi phục để scope không rò sang lượt khác.
    _prev_hunt_scope = getattr(h, "_SCOPE_CHECKER", None)
    if scope_checker is not None and hasattr(h, "set_scope_checker"):
        h.set_scope_checker(scope_checker)
    try:
        # ── Chạy phiên ──
        if use_langgraph and _LANGGRAPH_OK:
            print(f"{GREEN}[Agent] Using real LangGraph backend.{NC}", flush=True)
            picked_model = model or (_pick_model() if _BRAIN_OK else None) or "qwen2.5:32b"
            try:
                graph   = build_langgraph_agent(domain, dispatcher, memory, picked_model, max_steps)
                initial = {"messages": [HumanMessage(content=f"Hunt {domain}. Begin.")]}
                result_state = graph.invoke(initial, config={"recursion_limit": max_steps * 2})
                return {
                    "domain":          domain,
                    "success":         True,
                    "model":           picked_model,
                    "backend":         "langgraph",
                    "steps":           memory.step_count,
                    "completed_steps": list(dict.fromkeys(memory.completed_steps)),
                    "reports":         len(memory.findings_log),
                    "findings":        len(memory.findings_log),
                    "session_file":    session_file,
                    "working_memory":  memory.working_memory,
                    **{step: (step in memory.completed_steps)
                       for step in ("recon", "scan", "js_analysis", "secret_hunt",
                                    "param_discovery", "api_fuzz", "cors", "cms_exploit",
                                    "rce_scan", "sqlmap", "jwt_audit")},
                }
            except Exception as e:
                print(f"{YELLOW}[Agent] LangGraph error: {e} — falling back to built-in{NC}",
                      flush=True)

        # Dùng vòng ReAct tích hợp.
        log_path  = os.path.join(session_dir, "agent_trace.jsonl")
        bump_path = os.path.join(session_dir, "agent_bump.txt")
        tracer    = AgentTracer(log_path)

        print(f"{GREEN}[Agent] Trace: tail -f {log_path}{NC}", flush=True)
        print(f"{GREEN}[Agent] Bump:  echo 'guidance here' > {bump_path}{NC}", flush=True)

        agent = ReActAgent(
            domain      = domain,
            memory      = memory,
            dispatcher  = dispatcher,
            max_steps   = max_steps,
            time_budget_hours = time_budget_hours,
            model       = model,
            tracer      = tracer,
        )
        agent.bump_file = bump_path

        result = agent.run()
        tracer.close()
        result["backend"]    = "builtin-react"
        result["trace_path"] = log_path
        result["bump_path"]  = bump_path
        return result
    finally:
        if scope_checker is not None and hasattr(h, "set_scope_checker"):
            h.set_scope_checker(_prev_hunt_scope)


# ──────────────────────────────────────────────────────────────────────────────
# Giao diện dòng lệnh.
# ──────────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="ReAct hunting agent — autonomous bug bounty with Ollama tool calling",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 agent.py --target example.com
  python3 agent.py --target example.com --time 4 --max-steps 30
  python3 agent.py --target example.com --cookie "JSESSIONID=abc123"
  python3 agent.py --target example.com --scope-lock --max-urls 50
  python3 agent.py --target example.com --langgraph
  python3 agent.py --target example.com --resume SESSION_ID
  python3 agent.py --list-models

Scope (required before any tool that sends traffic will run):
  python3 agent.py --target example.com -d example.com -d '*.example.com'
  python3 agent.py --target example.com -d '*.example.com' -x blog.example.com
"""
    )
    parser.add_argument("--target",      required=False, help="Domain to hunt")
    parser.add_argument("--time",        type=float, default=2.0, help="Time budget in hours (default 2)")
    parser.add_argument("--max-steps",   type=int,   default=20,  help="Max ReAct iterations (default 20)")
    parser.add_argument("--cookie",      type=str,   default="",  help="Session cookie for POST discovery")
    parser.add_argument("--scope-lock",  action="store_true",     help="Stick to exact target only")
    parser.add_argument("--max-urls",    type=int,   default=100, help="Max URLs in recon (default 100)")
    parser.add_argument("--domain", "-d", action="append", default=[],
                        help="Program's in-scope domain pattern, e.g. target.com or "
                             "'*.target.com'. Repeat or comma-separate. REQUIRED for any "
                             "tool that sends traffic — with none given, autopilot refuses "
                             "to run rather than hunt with no scope configured.")
    parser.add_argument("--exclude-domain", "-x", action="append", default=[],
                        help="Domain pattern excluded by the program despite matching "
                             "--domain, e.g. blog.target.com. Repeat or comma-separate.")
    parser.add_argument("--model",       type=str,   default=None, help="Ollama model override")
    parser.add_argument("--langgraph",   action="store_true",     help="Use real LangGraph backend")
    parser.add_argument("--resume",      type=str,   default=None, help="Resume session ID")
    parser.add_argument("--list-models", action="store_true",     help="List available Ollama models")
    parser.add_argument("--bump",        type=str,   default=None,
                        help="Inject operator guidance mid-run: --bump SESSION_DIR 'message'",
                        nargs=2, metavar=("SESSION_DIR", "MESSAGE"))
    args = parser.parse_args()

    if args.list_models:
        if not _OLLAMA_OK:
            print("Ollama not installed: pip install ollama")
            return
        client = _ollama_lib.Client(host=OLLAMA_HOST)
        try:
            models = [m.model for m in client.list().models]
            print(f"\nAvailable Ollama models ({len(models)}):")
            for m in models:
                marker = " ← recommended" if any(m.startswith(p.split(":")[0]) for p in
                         ["qwen3-coder", "qwen2.5", "qwen3"]) else ""
                print(f"  {m}{marker}")
        except Exception as e:
            print(f"Cannot reach Ollama: {e}")
        print(f"\nLangGraph available: {_LANGGRAPH_OK}")
        print(f"Ollama available:    {_OLLAMA_OK}")
        return

    if args.bump:
        session_dir, message = args.bump
        bump_file = os.path.join(session_dir, "agent_bump.txt")
        Path(bump_file).write_text(message.strip())
        print(f"[Bump] Wrote guidance to {bump_file}")
        print(f"[Bump] Agent will pick it up on next step.")
        return

    if not args.target:
        parser.print_help()
        sys.exit(1)

    domains = _split_patterns(args.domain)
    if domains:
        try:
            scope_checker = ScopeChecker(
                domains=domains,
                excluded_domains=_split_patterns(args.exclude_domain),
            )
        except ScopeError as exc:
            print(f"{RED}[Agent] Invalid scope configuration: {exc}{NC}")
            print(f"{YELLOW}[Agent] Fix the --domain/--exclude-domain patterns and retry.{NC}")
            sys.exit(2)
    else:
        scope_checker = None

    if scope_checker is None:
        print(f"{YELLOW}[Agent] No --domain given — every tool that sends traffic "
              f"will be blocked (fail-closed).{NC}")
        print(f"{YELLOW}[Agent] Pass scope explicitly, e.g.: "
              f"-d {args.target} -d '*.{args.target}'{NC}")

    result = run_agent_hunt(
        args.target,
        scope_lock=args.scope_lock,
        max_urls=args.max_urls,
        max_steps=args.max_steps,
        time_budget_hours=args.time,
        cookies=args.cookie,
        model=args.model,
        resume_session_id=args.resume,
        use_langgraph=args.langgraph,
        scope_checker=scope_checker,
    )

    print(f"\n{BOLD}{'═'*60}{NC}")
    print(f"{BOLD}Hunt Result: {result['domain']}{NC}")
    print(f"  Backend:   {result.get('backend', 'unknown')}")
    print(f"  Model:     {result.get('model', 'unknown')}")
    print(f"  Steps:     {result.get('steps', 0)}")
    print(f"  Findings:  {result.get('findings', 0)}")
    print(f"  Session:   {result.get('session_file', '')}")
    if result.get("trace_path"):
        print(f"  Trace:     {result['trace_path']}")
    if result.get("bump_path"):
        print(f"  Bump:      echo 'guidance' > {result['bump_path']}")
    if result.get("verdict"):
        print(f"\nVerdict:\n{result['verdict']}")
    print(f"{BOLD}{'═'*60}{NC}\n")


if __name__ == "__main__":
    main()
