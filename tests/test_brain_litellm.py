"""Kiểm tra provider LiteLLM trong brain.LLMClient.

LiteLLM là backend gateway tùy chọn; cùng kiểu lời gọi có thể định tuyến tới nhiều provider qua tiền tố provider/model, dùng biến credential của provider hoặc proxy LiteLLM qua LITELLM_API_KEY/LITELLM_API_BASE. Các test thay module litellm bằng bản giả để chạy mà không cần cài dependency thật.
"""

import importlib
import os
import sys
import types

import pytest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)

_ENV = (
    "BRAIN_PROVIDER", "BRAIN_MODEL", "ANTHROPIC_API_KEY", "OPENAI_API_KEY",
    "XAI_API_KEY", "GROQ_API_KEY", "DEEPSEEK_API_KEY", "GEMINI_API_KEY",
    "MOONSHOT_API_KEY", "MISTRAL_API_KEY", "TOGETHER_API_KEY",
    "CEREBRAS_API_KEY", "PERPLEXITY_API_KEY", "OPENROUTER_API_KEY",
    "ORCAROUTER_API_KEY", "LITELLM_API_KEY", "LITELLM_API_BASE",
    "LITELLM_BASE_URL", "REQUESTY_API_KEY",
)


def _install_litellm_stub(completion=None, valid_models=None):
    """Đăng ký module litellm giả và trả mock của hàm completion."""
    fake = types.ModuleType("litellm")
    calls: list[dict] = []

    def _completion(**kwargs):
        calls.append(kwargs)
        if completion is not None:
            return completion(**kwargs)
        msg = types.SimpleNamespace(content="LITELLM_OK")
        return types.SimpleNamespace(choices=[types.SimpleNamespace(message=msg)])

    fake.completion = _completion
    fake.get_valid_models = lambda *a, **k: list(valid_models or [])
    fake._calls = calls
    sys.modules["litellm"] = fake
    return fake


@pytest.fixture
def brain_module(monkeypatch):
    for env in _ENV:
        monkeypatch.delenv(env, raising=False)
    import brain
    importlib.reload(brain)
    return brain


def test_litellm_registered_in_maps(brain_module):
    LLMClient = brain_module.LLMClient
    assert LLMClient.DEFAULT_MODELS["litellm"] == "gpt-4o"
    assert LLMClient.PROVIDER_KEY_ENV["litellm"] == "LITELLM_API_KEY"
    # Phải đứng cuối danh sách biến key để auto-detect không giành ưu tiên
    # của provider đã được cấu hình trực tiếp.
    assert list(LLMClient.PROVIDER_KEY_ENV)[-1] == "litellm"


def test_litellm_available_without_key(brain_module):
    """Chọn LiteLLM tường minh vẫn hoạt động khi không có LITELLM_API_KEY, nhờ dùng key riêng của provider."""
    _install_litellm_stub()
    client = brain_module.LLMClient(provider="litellm")
    assert client.available is True
    assert client._litellm_api_key == ""
    assert client._litellm_api_base == ""


def test_litellm_unavailable_when_not_installed(brain_module, monkeypatch):
    monkeypatch.setitem(sys.modules, "litellm", None)  # Chủ động tạo tình huống ImportError.
    client = brain_module.LLMClient(provider="litellm")
    assert client.available is False


def test_chat_dispatches_with_drop_params_and_omits_blank_creds(brain_module):
    fake = _install_litellm_stub()
    client = brain_module.LLMClient(provider="litellm")
    out = client.chat("anthropic/claude-sonnet-4-6", "sys", "hi", max_tokens=64, temperature=0.2)
    assert out == "LITELLM_OK"
    call = fake._calls[-1]
    assert call["model"] == "anthropic/claude-sonnet-4-6"
    assert call["drop_params"] is True
    assert call["max_tokens"] == 64 and call["temperature"] == 0.2
    assert call["messages"][0]["role"] == "system"
    # Không truyền credential khi chưa đặt, để litellm tự dùng biến môi trường của provider.
    assert "api_key" not in call and "api_base" not in call


def test_chat_forwards_proxy_creds_when_set(brain_module, monkeypatch):
    monkeypatch.setenv("LITELLM_API_KEY", "sk-proxy")
    monkeypatch.setenv("LITELLM_API_BASE", "http://localhost:4000/v1")
    fake = _install_litellm_stub()
    client = brain_module.LLMClient(provider="litellm")
    client.chat(None, "sys", "hi")
    call = fake._calls[-1]
    assert call["model"] == "gpt-4o"  # Dùng DEFAULT_MODELS làm giá trị dự phòng.
    assert call["api_key"] == "sk-proxy"
    assert call["api_base"] == "http://localhost:4000/v1"


def test_auto_detect_only_picks_litellm_with_key(brain_module, monkeypatch):
    _install_litellm_stub()
    # Không có key nào: quay về ollama, không tự chọn litellm.
    assert "litellm" not in brain_module.LLMClient.PROVIDER_PRIORITY
    monkeypatch.setenv("LITELLM_API_KEY", "sk-proxy")
    client = brain_module.LLMClient()
    assert client.provider == "litellm"
    assert client.available is True


def test_list_models_sdk_mode_uses_discovery(brain_module):
    _install_litellm_stub(valid_models=["gpt-4o", "anthropic/claude-sonnet-4-6"])
    client = brain_module.LLMClient(provider="litellm")
    assert client.list_models() == ["gpt-4o", "anthropic/claude-sonnet-4-6"]


def test_list_models_proxy_mode_queries_endpoint(brain_module, monkeypatch):
    monkeypatch.setenv("LITELLM_API_BASE", "http://localhost:4000/v1")
    _install_litellm_stub()

    captured = {}

    class _Resp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"data": [{"id": "gpt-4.1-mini"}, {"id": "gemini-2.5-flash"}]}

    def _get(url, headers=None, timeout=None):
        captured["url"] = url
        return _Resp()

    import requests
    monkeypatch.setattr(requests, "get", _get)
    client = brain_module.LLMClient(provider="litellm")
    models = client.list_models()
    assert models == ["gpt-4.1-mini", "gemini-2.5-flash"]
    assert captured["url"] == "http://localhost:4000/v1/models"
