"""Kiểm tra hồi quy cho việc ánh xạ model của provider Groq.

Theo bối cảnh bản sửa trong nguồn, Groq trả HTTP 404 ở /chat/completions khi model ID đã ngừng phục vụ, dù đường dẫn API đúng. Các ID cũ như llama-3.3-70b-versatile, mixtral-8x7b-32768 và gemma2-9b-it trong danh sách khi đó gây ra lỗi này. Test giữ các mặc định mà bản sửa chọn, tránh vô tình đưa ID cũ trở lại. Đây là mô tả lịch sử của test, không phải xác nhận danh mục model hiện hành.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path


def load_brain_module():
    brain_path = Path(__file__).resolve().parents[1] / "poirot" / "brain.py"
    spec = importlib.util.spec_from_file_location("brain_module", brain_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


# Các model mà nguồn ghi đã ngừng phục vụ: không được dùng làm mặc định hoặc đưa vào lựa chọn.
DECOMMISSIONED = {
    "mixtral-8x7b-32768",
    "gemma2-9b-it",
    "llama3-70b-8192",
    "llama3-8b-8192",
}


def test_groq_default_model_is_current():
    brain = load_brain_module()
    assert brain.LLMClient.DEFAULT_MODELS["groq"] == "openai/gpt-oss-20b"


def test_groq_default_is_not_decommissioned():
    brain = load_brain_module()
    assert brain.LLMClient.DEFAULT_MODELS["groq"] not in DECOMMISSIONED


def test_groq_legacy_ids_remap_to_current():
    brain = load_brain_module()
    aliases = brain.LLMClient.GROQ_LEGACY_ALIASES
    # Mọi ID cũ đã biết đều được ánh xạ lại...
    assert DECOMMISSIONED.issubset(set(aliases))
    # ...và đích ánh xạ phải là model gpt-oss mà bản sửa chọn, không phải một ID cũ khác.
    for new_model in aliases.values():
        assert new_model.startswith("openai/gpt-oss-")
        assert new_model not in DECOMMISSIONED


def test_groq_advertised_list_has_no_dead_defaults():
    brain = load_brain_module()
    client = brain.LLMClient.__new__(brain.LLMClient)
    client.provider = "groq"
    client._ollama = None
    models = client.list_models()
    assert "openai/gpt-oss-20b" in models
    # Hai ID đã ngừng phục vụ trong ca này không được xuất hiện như lựa chọn.
    assert "mixtral-8x7b-32768" not in models
    assert "gemma2-9b-it" not in models


def test_groq_base_url_unchanged(monkeypatch):
    """Lỗi 404 ở ca này do model ngừng phục vụ, không phải URL; giữ base URL chuẩn."""
    import sys
    import types

    brain = load_brain_module()

    # Thay requests bằng bản giả để _init_provider không cần dependency thật.
    fake = types.ModuleType("requests")
    fake.Session = lambda: types.SimpleNamespace(headers={
        # Session.headers thật hỗ trợ update() như dict; dict thông thường
        # đã đủ cho những thao tác mà _init_provider sử dụng.
    })
    monkeypatch.setitem(sys.modules, "requests", fake)
    monkeypatch.setenv("GROQ_API_KEY", "test-key")

    client = brain.LLMClient("groq")
    assert client._api_base == "https://api.groq.com/openai/v1"
