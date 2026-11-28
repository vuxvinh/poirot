#!/usr/bin/env python3
"""engine.py: CLI poirot độc lập, không bắt buộc có Claude Code hoặc thuê bao ứng dụng AI.

Provider được hỗ trợ theo bản nguồn: ollama chạy local; groq dùng GROQ_API_KEY; deepseek dùng DEEPSEEK_API_KEY; claude dùng ANTHROPIC_API_KEY; openai dùng OPENAI_API_KEY; grok dùng XAI_API_KEY; openrouter, orcarouter, fluxion và requesty dùng các biến API key cùng tên. LiteLLM định tuyến bằng provider/model với key riêng từng nhà cung cấp hoặc LITELLM_API_KEY/LITELLM_API_BASE cho proxy. Nhận xét miễn phí/rẻ và số model trong nguồn thuộc thời điểm viết, không phải giá/quota được kiểm chứng lại.

Nguồn cấu hình: console.groq.com, platform.deepseek.com, openrouter.ai/keys, www.orcarouter.ai, fluxionai.world, docs.fluxionai.world/user-guide/help-center, docs.litellm.ai, app.requesty.ai/api-keys, docs.requesty.ai. Ollama theo ví dụ nguồn được cài từ ollama.ai và tải model bằng ollama pull qwen2.5:14b.

Lệnh:
  ./engine.py setup : trình cấu hình ban đầu.
  ./engine.py recon <target> : recon rồi phân tích bề mặt bằng AI.
  ./engine.py hunt <target> : pipeline đầy đủ.
  ./engine.py validate '<finding>' : bảy câu hỏi xác minh.
  ./engine.py report [--findings-dir DIR] : tạo bản nháp báo cáo.
  ./engine.py chain [--findings-dir DIR] : phân tích chuỗi A→B→C.
  ./engine.py triage '<finding>' : sàng lọc nhanh.
  ./engine.py chat : hỏi đáp tương tác.
  ./engine.py models : liệt kê model.
  ./engine.py status : trạng thái hunt.
  ./engine.py providers : provider và tình trạng cấu hình key.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

# ── Đường dẫn ──
HERE     = Path(__file__).resolve().parent  # Resolve symlink trước để /usr/local/bin/poirot tìm về thư mục package/repo.
AGENTS   = HERE / "agents"
TOOLS    = HERE / "tools"
# Đầu ra ghi được đặt dưới thư mục dữ liệu người dùng thay vì buộc thư mục cài
# để chạy được cả từ Git clone lẫn bản pip chỉ đọc.
# POIROT_HOME có thể ghi đè; mặc định thư mục clone nếu ghi được
# để giữ layout cũ, nếu không dùng ~/.poirot.
def _data_home():
    import os
    env = os.environ.get("POIROT_HOME")
    if env:
        return Path(env).expanduser()
    if os.access(HERE, os.W_OK):
        return HERE
    return Path.home() / ".poirot"

DATA_HOME = _data_home()
RECON    = DATA_HOME / "recon"
FINDINGS = DATA_HOME / "findings"
REPORTS  = DATA_HOME / "reports"
CONFIG   = Path.home() / ".poirot" / "config.json"

# ── Màu terminal ──
GREEN  = "\033[0;32m"
CYAN   = "\033[0;36m"
YELLOW = "\033[1;33m"
RED    = "\033[0;31m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
NC     = "\033[0m"


def ok(msg):   print(f"{GREEN}{BOLD}[+]{NC} {msg}")
def info(msg): print(f"{CYAN}{BOLD}[*]{NC} {msg}")
def warn(msg): print(f"{YELLOW}{BOLD}[!]{NC} {msg}")
def err(msg):  print(f"{RED}{BOLD}[-]{NC} {msg}")


def header(title: str):
    width = max(len(title) + 4, 60)
    print(f"\n{BOLD}{'═' * width}{NC}")
    print(f"{BOLD}  {title}{NC}")
    print(f"{BOLD}{'═' * width}{NC}\n")


def load_config() -> dict:
    if CONFIG.exists():
        try:
            return json.loads(CONFIG.read_text())
        except json.JSONDecodeError as e:
            warn(f"Corrupted config file {CONFIG}, using defaults: {e}")
        except OSError as e:
            warn(f"Could not read config file {CONFIG}: {e}")
    return {}


def save_config(cfg: dict):
    # Cấu hình có thể chứa API key. write_text tạo theo umask rồi
    # mới chmod có thể để lộ file ngắn hạn với quyền như 0o644.
    # Tạo ngay bằng 0o600, thu hẹp thư mục,
    # rồi chmod lại nếu file đã tồn tại.
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(CONFIG.parent, 0o700)
    except OSError:
        pass
    fd = os.open(str(CONFIG), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(cfg, indent=2))
    os.chmod(CONFIG, 0o600)


COMMAND_ALIASES = {
    "setup": {"setup", "init"},
    "providers": {"providers", "p"},
    "models": {"models", "m"},
    "status": {"status", "s"},
    "chat": {"chat", "ask"},
    "recon": {"recon", "r"},
    "hunt": {"hunt", "h"},
    "validate": {"validate", "v"},
    "triage": {"triage", "t"},
    "report": {"report", "rep"},
    "chain": {"chain", "c"},
}


def _print_quick_help():
    print(textwrap.dedent("""
    poirot — trợ lý kiểm thử bảo mật bằng AI

    poirot help                  Xem trợ giúp đầy đủ
    poirot setup                 Cấu hình provider AI
    poirot recon target.com      Thu thập bề mặt mục tiêu
    poirot hunt target.com       Chạy quy trình kiểm thử
    poirot validate "finding"    Sàng lọc phát hiện
    poirot report                Soạn bản nháp báo cáo
    poirot status                Xem trạng thái

    Chạy từ mã nguồn: thay poirot bằng python -m poirot.
    """).strip())


def _normalize_cli_argv(argv: list[str]) -> list[str]:
    if not argv:
        return argv
    if argv[0] in {"help", "-help"}:
        return ["--help", *argv[1:]]
    return ["--help" if item == "-help" else item for item in argv]


def load_agent_prompt(agent_name: str) -> str:
    """Đọc agents/<name>.md, bỏ YAML frontmatter và dùng phần thân làm system prompt."""
    md = AGENTS / f"{agent_name}.md"
    if not md.exists():
        return ""
    text = md.read_text()
    if text.startswith("---"):
        end = text.find("---", 3)
        if end != -1:
            text = text[end + 3:].lstrip()
    return text.strip()


def _import_brain():
    """Import Brain và LLMClient từ brain.py."""
    sys.path.insert(0, str(HERE))
    try:
        from brain import Brain, LLMClient  # noqa: PLC0415
        return Brain, LLMClient
    except ImportError as e:
        err(f"Could not import brain.py: {e}")
        sys.exit(1)


def _configured_model(cfg: dict, provider: str | None) -> str | None:
    """Tìm model override từ môi trường hoặc cấu hình đã lưu theo provider."""
    if os.environ.get("BRAIN_MODEL"):
        return os.environ["BRAIN_MODEL"]
    models = cfg.get("models", {})
    if isinstance(models, dict) and provider:
        return models.get(provider) or None
    return None


def _get_client(provider: str | None = None):
    """Tạo LLMClient, dùng cấu hình lưu khi không có override môi trường."""
    _, LLMClient = _import_brain()
    cfg = load_config()
    provider = provider or os.environ.get("BRAIN_PROVIDER") or cfg.get("provider")
    if provider:
        os.environ["BRAIN_PROVIDER"] = provider
    model = _configured_model(cfg, provider)
    if model:
        os.environ["BRAIN_MODEL"] = model
    return LLMClient(provider, model=model)


def _get_brain(provider: str | None = None):
    """Tạo instance Brain."""
    Brain, _ = _import_brain()
    cfg = load_config()
    provider = provider or os.environ.get("BRAIN_PROVIDER") or cfg.get("provider")
    if provider:
        os.environ["BRAIN_PROVIDER"] = provider
    model = _configured_model(cfg, provider)
    if model:
        os.environ["BRAIN_MODEL"] = model
    return Brain(model=model, provider=provider)


def _run_shell(cmd: list[str], cwd: str | None = None, timeout: int = 3600,
               env: dict | None = None) -> tuple[bool, str]:
    """Chạy lệnh với đầu ra trực tiếp, trả thành công và combined_output. Nhận danh sách argv, không dùng chuỗi shell; xem finding #5, SECURITY-REVIEW-2026-08-22.md về chèn target qua f-string với shell=True. Nếu có env thì gộp đè lên môi trường hiện tại."""
    proc_env = {**os.environ, **env} if env else None
    try:
        proc = subprocess.Popen(
            cmd, shell=False, cwd=cwd or str(HERE), env=proc_env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        lines = []
        for line in proc.stdout:
            print(line, end="", flush=True)
            lines.append(line)
        proc.wait(timeout=timeout)
        return proc.returncode == 0, "".join(lines)
    except subprocess.TimeoutExpired:
        proc.kill()
        return False, "timed out"
    except Exception as e:
        return False, str(e)


# ── Các command ──

def cmd_setup(args):
    """Trình cấu hình tương tác."""
    header("poirot Setup")

    providers = {
        "1":  ("ollama",     "Ollama     (local, FREE)       — needs ollama running locally"),
        "2":  ("groq",       "Groq       (cloud, FREE tier)  — needs GROQ_API_KEY"),
        "3":  ("deepseek",   "DeepSeek   (cloud, very cheap)— needs DEEPSEEK_API_KEY"),
        "4":  ("claude",     "Claude     (paid)              — needs ANTHROPIC_API_KEY"),
        "5":  ("openai",     "OpenAI     (paid)              — needs OPENAI_API_KEY"),
        "6":  ("grok",       "Grok/xAI   (paid)              — needs XAI_API_KEY"),
        "7":  ("openrouter", "OpenRouter (multi-model)       — needs OPENROUTER_API_KEY"),
        "8":  ("orcarouter", "OrcaRouter (multi-model)       — needs ORCAROUTER_API_KEY"),
        "9":  ("fluxion",    "Fluxion    (multi-model)       — needs FLUXION_API_KEY"),
        "10": ("litellm",    "LiteLLM    (100+ providers)    — uses per-provider keys or LITELLM_API_KEY"),
        "11": ("requesty",   "Requesty   (multi-model)       - needs REQUESTY_API_KEY"),
    }

    requested_provider = (
        getattr(args, "setup_provider", None)
        or getattr(args, "provider", None)
    )
    if requested_provider:
        provider = requested_provider.lower()
        info(f"Selected provider: {provider}")
    else:
        print("Choose your AI backend:\n")
        for k, (_, desc) in providers.items():
            print(f"  {k}) {desc}")
        print()

        choice = input("Enter number [1]: ").strip() or "1"
        provider = providers.get(choice, ("ollama", ""))[0]

    requested_model = (
        getattr(args, "setup_model", None)
        or getattr(args, "model", None)
    )

    cfg = load_config()
    cfg["provider"] = provider

    env_map = {
        "groq":       "GROQ_API_KEY",
        "deepseek":   "DEEPSEEK_API_KEY",
        "claude":     "ANTHROPIC_API_KEY",
        "openai":     "OPENAI_API_KEY",
        "grok":       "XAI_API_KEY",
        "openrouter": "OPENROUTER_API_KEY",
        "orcarouter": "ORCAROUTER_API_KEY",
        "fluxion":    "FLUXION_API_KEY",
        "requesty":   "REQUESTY_API_KEY",
    }

    if provider in env_map:
        env_var = env_map[provider]
        existing = os.environ.get(env_var, "")
        print(f"\nEnter {env_var} (blank = keep existing): ", end="")
        api_key = input().strip()
        if api_key:
            cfg[env_var] = api_key
            os.environ[env_var] = api_key
        elif existing:
            info(f"Using existing {env_var} from environment")
        else:
            warn(f"No {env_var} set — provider may not work")

    # Thử kết nối.
    info("Testing connection...")
    _, LLMClient = _import_brain()
    if provider in env_map and cfg.get(env_map[provider]):
        os.environ[env_map[provider]] = cfg[env_map[provider]]

    client = LLMClient(provider)
    if client.available:
        ok(f"Connected: {client.description}")
        selected_model = None
        if provider == "ollama":
            models = client.list_models()
            if models:
                if requested_model:
                    if requested_model not in models:
                        err(f"Ollama model '{requested_model}' is not installed")
                        print("  Available models:")
                        for model_name in models:
                            print(f"    {model_name}")
                        print(f"  Install it with: ollama pull {requested_model}")
                        return
                    selected_model = requested_model
                else:
                    saved_models = cfg.get("models", {})
                    current = saved_models.get("ollama") if isinstance(saved_models, dict) else None
                    default_index = models.index(current) + 1 if current in models else 1
                    print("\nChoose the Ollama model poirot should use:\n")
                    for index, model_name in enumerate(models, start=1):
                        marker = " (current)" if model_name == current else ""
                        print(f"  {index}) {model_name}{marker}")
                    choice = input(f"\nEnter number [{default_index}]: ").strip()
                    try:
                        selected_model = models[int(choice or default_index) - 1]
                    except (ValueError, IndexError):
                        warn("Invalid model choice — using the default selection")
                        selected_model = models[default_index - 1]
                if not isinstance(cfg.get("models"), dict):
                    cfg["models"] = {}
                cfg.setdefault("models", {})["ollama"] = selected_model
                os.environ["BRAIN_MODEL"] = selected_model
                ok(f"Selected model: {selected_model}")
            else:
                warn("No local Ollama models found — pull one, then run setup again")
        elif requested_model:
            if not isinstance(cfg.get("models"), dict):
                cfg["models"] = {}
            cfg.setdefault("models", {})[provider] = requested_model
            os.environ["BRAIN_MODEL"] = requested_model
            selected_model = requested_model
            ok(f"Selected model: {selected_model}")

        save_config(cfg)
        ok(f"Config saved to {CONFIG}")
        reply = client.chat(selected_model, "You are a helpful assistant.",
                            "Reply with exactly: READY", max_tokens=10)
        ok(f"Model responded: {reply.strip()}" if reply else "Connected (no reply — pull a model if using Ollama)")
    else:
        if not requested_model:
            save_config(cfg)
            ok(f"Config saved to {CONFIG}")
        else:
            warn("Configuration was not changed because the requested model could not be verified")
        err(f"Provider '{provider}' not available")
        if provider == "ollama":
            print(f"\n  {YELLOW}Install Ollama:{NC}")
            print("    curl -fsSL https://ollama.ai/install.sh | sh")
            print("    ollama pull qwen2.5:14b")
        elif provider in env_map:
            print(f"\n  {YELLOW}Set API key:{NC}  export {env_map[provider]}=your_key_here")


def cmd_providers(args):
    """Hiển thị provider và trạng thái API key đã đặt."""
    _, LLMClient = _import_brain()
    cfg = load_config()
    saved = cfg.get("provider", "")

    env_map = {
        "ollama":     None,
        "groq":       "GROQ_API_KEY",
        "deepseek":   "DEEPSEEK_API_KEY",
        "claude":     "ANTHROPIC_API_KEY",
        "openai":     "OPENAI_API_KEY",
        "grok":       "XAI_API_KEY",
        "openrouter": "OPENROUTER_API_KEY",
        "orcarouter": "ORCAROUTER_API_KEY",
        "fluxion":    "FLUXION_API_KEY",
        "requesty":   "REQUESTY_API_KEY",
    }
    tier = {
        "ollama": "FREE (local)", "groq": "FREE tier",
        "deepseek": "cheap",      "claude": "paid",
        "openai": "paid",         "grok": "paid",
        "openrouter": "subscription",
        "orcarouter": "subscription",
        "fluxion": "subscription",
        "requesty": "pay-as-you-go",
    }

    print(f"\n  {'PROVIDER':<12} {'TIER':<16} {'STATUS':<20} {'NOTE'}")
    print(f"  {'─'*12} {'─'*16} {'─'*20} {'─'*30}")

    for prov, env_var in env_map.items():
        if env_var:
            key_set = bool(os.environ.get(env_var) or cfg.get(env_var))
            status  = f"{GREEN}key set{NC}" if key_set else f"{RED}no key{NC}"
            note    = env_var if not key_set else ""
        else:
            try:
                import urllib.request
                urllib.request.urlopen("http://localhost:11434", timeout=1)
                status = f"{GREEN}running{NC}"
                note   = ""
            except Exception:
                status = f"{YELLOW}not running{NC}"
                note   = "ollama serve"

        marker = f" {BOLD}<- active{NC}" if prov == saved else ""
        print(f"  {BOLD}{prov:<12}{NC} {tier[prov]:<16} {status:<30} {DIM}{note}{NC}{marker}")

    print(f"\n  Config: {CONFIG}")
    print(f"  Change: ./engine.py setup\n")


def cmd_models(args):
    """Liệt kê model khả dụng của provider đang dùng."""
    cfg = load_config()
    provider = getattr(args, "provider", None) or cfg.get("provider")
    client = _get_client(provider)
    if not client.available:
        err(f"Provider '{client.provider}' not available. Run: ./engine.py setup")
        return
    models = client.list_models()
    info(f"Provider: {client.description}")
    selected = _configured_model(cfg, client.provider)
    if models:
        for m in models:
            marker = f" {BOLD}<- selected{NC}" if m == selected else ""
            print(f"  {GREEN}•{NC} {m}{marker}")
    else:
        warn("No models found")
        if client.provider == "ollama":
            print("  Pull a model: ollama pull qwen2.5:14b")


def cmd_recon(args):
    """Chạy recon rồi phân tích bề mặt bằng AI."""
    from tools.target_normalize import safe_target_dirname

    target = args.target
    # Scanner cần host thuần; tên thư mục phải khớp đầu ra
    # recon_engine.sh. Hai bên suy cùng host không scheme/port
    # và cố định RECON_OUT_DIR để không lệch theo bố trí cài đặt.
    # Từ chối target không dùng được như một thành phần path an toàn;
    # không fallback đầu vào thô khiến ../../etc/x hoặc /etc/x
    # ghi ra ngoài thư mục recon được phép.
    host = safe_target_dirname(target)
    if not host:
        err(f"Refusing unsafe target {target!r} — expected a hostname, IP or CIDR")
        return
    recon_dir = RECON / host
    header(f"Recon: {host}")

    script = TOOLS / "recon_engine.sh"
    if script.exists():
        info("Running recon pipeline...")
        success, _ = _run_shell(["bash", str(script), target],
                                env={"RECON_OUT_DIR": str(recon_dir)})
        if not success:
            warn("Recon had issues — continuing with AI analysis")
    else:
        warn("recon_engine.sh not found — skipping to AI analysis")

    info("Running AI surface analysis...")
    brain = _get_brain()
    result = brain.analyze_recon(str(recon_dir) if recon_dir.exists() else target)
    if result:
        print(f"\n{result}")
    else:
        warn("AI analysis returned no output — check provider with: ./engine.py providers")


def cmd_hunt(args):
    """Pipeline đầy đủ: recon, scanner và phân tích AI."""
    from tools.target_normalize import safe_target_dirname

    target = args.target
    host = safe_target_dirname(target)
    if not host:
        err(f"Refusing unsafe target {target!r} — expected a hostname, IP or CIDR")
        return
    header(f"Hunt: {host}")

    recon_dir = RECON / host

    # Chạy recon.
    script = TOOLS / "recon_engine.sh"
    if script.exists():
        info("Phase 1: Recon...")
        _run_shell(["bash", str(script), target],
                   env={"RECON_OUT_DIR": str(recon_dir)})

    # Chạy scanner lỗ hổng.
    vuln_script = TOOLS / "vuln_scanner.sh"
    if vuln_script.exists() and recon_dir.exists():
        info("Phase 2: Vuln scan...")
        _run_shell(["bash", str(vuln_script), str(recon_dir)])

    # Phân tích AI.
    info("Phase 3: AI analysis...")
    brain = _get_brain()
    findings_dir = FINDINGS / host
    if findings_dir.exists():
        brain.interpret_scan(str(findings_dir))
    elif recon_dir.exists():
        brain.analyze_recon(str(recon_dir))
    else:
        warn(f"No data for {host} — run recon first")


def cmd_validate(args):
    """Chạy bảy câu hỏi thẩm định mô tả finding."""
    finding = getattr(args, "finding", "") or ""
    if not finding:
        finding = _read_stdin_or_prompt("Paste your finding description (Ctrl+D when done):\n")

    header("7-Question Gate")
    info(f"Finding: {finding[:120]}{'...' if len(finding) > 120 else ''}")

    brain = _get_brain()
    decision, explanation = brain.triage_finding(finding)

    print(f"\n{BOLD}{'─'*60}{NC}")
    if decision.startswith("PASS"):
        color = GREEN
    elif "DOWNGRADE" in decision or "CHAIN" in decision:
        color = YELLOW
    else:
        color = RED
    print(f"{color}{BOLD}DECISION: {decision}{NC}")
    if explanation:
        print(f"\n{explanation}")
    print(f"{BOLD}{'─'*60}{NC}\n")


def cmd_triage(args):
    """Tên gọi khác của validate."""
    cmd_validate(args)


def cmd_report(args):
    """Tạo bản nháp báo cáo đủ bố cục để người dùng rà soát trước khi gửi."""
    findings_dir = getattr(args, "findings_dir", "") or ""
    if not findings_dir:
        targets = sorted(FINDINGS.glob("*/")) if FINDINGS.exists() else []
        if targets:
            findings_dir = str(targets[-1])
            info(f"Using findings dir: {findings_dir}")
        else:
            err("No findings dir found. Use: ./engine.py report --findings-dir findings/<target>")
            sys.exit(1)

    header("Report Writer")
    brain = _get_brain()

    recon_dir = ""
    target_name = Path(findings_dir).name
    candidate = RECON / target_name
    if candidate.exists():
        recon_dir = str(candidate)

    result = brain.write_report(findings_dir, recon_dir)
    if result:
        print(f"\n{result}")
        ok("Report written.")
    else:
        warn("No report output — ensure findings directory has data")


def cmd_chain(args):
    """Phân tích khả năng nối chuỗi A→B→C."""
    findings_dir = getattr(args, "findings_dir", "") or ""
    finding = getattr(args, "finding", "") or ""

    if not findings_dir:
        targets = sorted(FINDINGS.glob("*/")) if FINDINGS.exists() else []
        if targets:
            findings_dir = str(targets[-1])

    header("Chain Builder")

    if findings_dir and Path(findings_dir).exists():
        brain = _get_brain()
        result = brain.build_chains(findings_dir)
        if result:
            print(f"\n{result}")
            return

    # Dự phòng dùng prompt agent với mô tả finding.
    if not finding:
        finding = _read_stdin_or_prompt("Describe the bug to chain from:\n")

    system = load_agent_prompt("chain-builder")
    client = _get_client()
    if not client.available:
        err("No AI provider available. Run: ./engine.py setup")
        sys.exit(1)
    sys.path.insert(0, str(HERE))
    from brain import BRAIN_SYSTEM  # noqa: PLC0415
    result = client.chat(None, system or BRAIN_SYSTEM,
                         f"Build an exploit chain starting from this bug:\n\n{finding}")
    if result:
        print(f"\n{result}")


def cmd_chat(args):
    """Giao diện hỏi đáp tương tác."""
    header("poirot Chat")
    client = _get_client()
    if not client.available:
        err("No AI provider available. Run: ./engine.py setup")
        sys.exit(1)

    sys.path.insert(0, str(HERE))
    from brain import BRAIN_SYSTEM  # noqa: PLC0415

    ok(f"Connected: {client.description}")
    print(f"{DIM}Type 'exit' or Ctrl+C to quit{NC}\n")

    history: list[dict] = []
    while True:
        try:
            user_input = input(f"{CYAN}{BOLD}you>{NC} ").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            break

        if user_input.lower() in ("exit", "quit", "q"):
            break
        if not user_input:
            continue

        ctx_parts = []
        for turn in history[-4:]:
            ctx_parts.append(f"[you] {turn['user']}")
            ctx_parts.append(f"[assistant] {turn['assistant']}")
        prompt = ("\n".join(ctx_parts) + "\n\n" if ctx_parts else "") + f"[you] {user_input}"

        reply = client.chat(None, BRAIN_SYSTEM, prompt, max_tokens=2000)
        if reply:
            print(f"\n{reply}\n")
            history.append({"user": user_input, "assistant": reply})
        else:
            warn("No response — check provider with: ./engine.py providers")


def cmd_status(args):
    """Hiển thị trạng thái pipeline."""
    header("Hunt Status")

    recon_targets = sorted(RECON.glob("*/")) if RECON.exists() else []
    print(f"  {BOLD}Recon completed:{NC} {len(recon_targets)} target(s)")
    for t in recon_targets[:5]:
        subs = t / "subdomains" / "all.txt"
        live = t / "live" / "urls.txt"
        n_subs = sum(1 for _ in subs.open()) if subs.exists() else 0
        n_live = sum(1 for _ in live.open()) if live.exists() else 0
        print(f"    {GREEN}•{NC} {t.name}: {n_subs} subdomains, {n_live} live hosts")

    finding_targets = sorted(FINDINGS.glob("*/")) if FINDINGS.exists() else []
    print(f"\n  {BOLD}Findings:{NC} {len(finding_targets)} target(s)")
    for t in finding_targets[:5]:
        summary = t / "summary.txt"
        if summary.exists():
            m = re.search(r"TOTAL FINDINGS:\s*(\d+)", summary.read_text())
            count = m.group(1) if m else "?"
            print(f"    {GREEN}•{NC} {t.name}: {count} findings")

    report_targets = sorted(REPORTS.glob("*/")) if REPORTS.exists() else []
    print(f"\n  {BOLD}Reports:{NC} {len(report_targets)} target(s)")
    for t in report_targets[:5]:
        print(f"    {GREEN}•{NC} {t.name}: {len(list(t.glob('*.md')))} report(s)")

    print(f"\n  {BOLD}Provider:{NC} ", end="")
    client = _get_client()
    if client.available:
        model = _configured_model(load_config(), client.provider)
        model_note = f" | model: {model}" if model else " | model: automatic"
        print(f"{GREEN}{client.description}{model_note}{NC}")
    else:
        print(f"{RED}not configured{NC} — run: ./engine.py setup")
    print()


def cmd_mcp(args):
    """MCP serve/doctor/tools được chuyển tới mcp/poirot-mcp/cli.py."""
    mcp_dir = Path(__file__).resolve().parent / "mcp" / "poirot-mcp"
    if str(mcp_dir) not in sys.path:
        sys.path.insert(0, str(mcp_dir))
    from cli import main as mcp_main  # type: ignore
    sub = getattr(args, "mcp_command", "serve") or "serve"
    raise SystemExit(mcp_main([sub]))


# ── Tiện ích ──

def _read_stdin_or_prompt(prompt_text: str) -> str:
    if not sys.stdin.isatty():
        return sys.stdin.read().strip()
    print(prompt_text, end="", flush=True)
    lines = []
    try:
        while True:
            lines.append(input())
    except EOFError:
        pass
    return "\n".join(lines).strip()


def _print_banner():
    print(f"\n{GREEN}{BOLD}  poirot{NC}")
    print("  Trợ lý kiểm thử bảo mật bằng AI — bản tiếng Việt\n")


# ── Điểm vào CLI ──

def main():
    argv = _normalize_cli_argv(sys.argv[1:])
    parser = argparse.ArgumentParser(
        prog="poirot",
        description="poirot — trợ lý kiểm thử bảo mật bằng AI, chạy từ mã nguồn của bạn",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
        Chạy trực tiếp từ mã nguồn:
          python -m poirot setup
          python -m poirot chat

        Cài từ thư mục dự án:
          python -m pip install -e .
          poirot setup

        Tài liệu: README.md và docs/SETUP.md trong bản poirot của bạn.
        """),
    )
    parser.add_argument("--provider", "-p",
                        help="Force provider: ollama / groq / deepseek / claude / openai / grok / openrouter / orcarouter / fluxion / litellm / requesty")
    parser.add_argument("--model", "-m", help="Force model for this invocation (for example qwen3:14b)")
    parser.add_argument("--no-banner", action="store_true", help="Suppress banner")

    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p_setup = sub.add_parser("setup", aliases=["init"], help="Configure and persist provider/model")
    p_setup.add_argument(
        "--provider", dest="setup_provider",
        choices=["ollama", "groq", "deepseek", "claude", "openai", "grok",
                 "openrouter", "orcarouter", "fluxion", "litellm", "requesty"],
        help="Provider to persist (skips the provider prompt)",
    )
    p_setup.add_argument(
        "--model", dest="setup_model",
        help="Model to persist; an Ollama model must already be installed",
    )
    sub.add_parser("providers", aliases=["p"], help="Show all providers + API key status")
    sub.add_parser("models",    aliases=["m"], help="List available models for active provider")
    sub.add_parser("status",    aliases=["s"], help="Show hunt pipeline status")
    sub.add_parser("chat",      aliases=["ask"], help="Interactive AI shell")

    p_recon = sub.add_parser("recon", aliases=["r"], help="Recon + AI surface analysis")
    p_recon.add_argument("target", help="Target domain or IP")

    p_hunt = sub.add_parser("hunt", aliases=["h"], help="Full hunt pipeline")
    p_hunt.add_argument("target", help="Target domain or IP")
    p_hunt.add_argument("--quick", action="store_true", help="Quick mode (fewer checks)")

    p_val = sub.add_parser("validate", aliases=["v"], help="7-Question Gate on a finding")
    p_val.add_argument("finding", nargs="?", default="", help="Finding description (or pipe via stdin)")

    p_triage = sub.add_parser("triage", aliases=["t"], help="Fast triage (alias for validate)")
    p_triage.add_argument("finding", nargs="?", default="", help="Finding description")

    p_rep = sub.add_parser("report", aliases=["rep"], help="Write submission-ready bug report")
    p_rep.add_argument("--findings-dir", default="", help="Path to findings/<target> directory")

    p_chain = sub.add_parser("chain", aliases=["c"], help="Build A->B->C exploit chain")
    p_chain.add_argument("--findings-dir", default="", help="Path to findings/<target> directory")
    p_chain.add_argument("finding", nargs="?", default="", help="Bug A description (or pipe via stdin)")

    p_mcp = sub.add_parser("mcp", help="MCP server / doctor / tool catalog")
    p_mcp.add_argument(
        "mcp_command",
        nargs="?",
        default="serve",
        choices=["serve", "doctor", "tools"],
        help="serve (stdio MCP), doctor, or tools",
    )

    args = parser.parse_args(argv)

    # Áp provider override.
    if getattr(args, "provider", None):
        os.environ["BRAIN_PROVIDER"] = args.provider
    if getattr(args, "model", None):
        os.environ["BRAIN_MODEL"] = args.model

    # Đọc API key đã lưu vào môi trường trước mọi lời gọi LLM.
    cfg = load_config()
    for env_var in ("GROQ_API_KEY", "DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY",
                    "OPENAI_API_KEY", "XAI_API_KEY", "OPENROUTER_API_KEY",
                    "ORCAROUTER_API_KEY", "FLUXION_API_KEY", "REQUESTY_API_KEY"):
        if not os.environ.get(env_var) and cfg.get(env_var):
            os.environ[env_var] = cfg[env_var]

    quiet_cmds = {"status", "providers", "models", "mcp", None}
    if not getattr(args, "no_banner", False) and args.command not in quiet_cmds:
        _print_banner()

    dispatch = {
        "setup":     cmd_setup,
        "providers": cmd_providers,
        "models":    cmd_models,
        "recon":     cmd_recon,
        "hunt":      cmd_hunt,
        "validate":  cmd_validate,
        "triage":    cmd_triage,
        "report":    cmd_report,
        "chain":     cmd_chain,
        "chat":      cmd_chat,
        "status":    cmd_status,
        "mcp":       cmd_mcp,
    }

    if not args.command:
        parser.print_help()
        print()
        _print_quick_help()
        return

    fn = dispatch.get(args.command)
    if fn:
        fn(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
