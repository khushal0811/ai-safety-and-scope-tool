"""The judge model is DeepSeek V4.1 Flash at its default thinking level."""

import asyncio

import app.engine.llm_client as llm_client_module
from app.engine.llm_client import LLMClient


def test_default_judge_model_is_deepseek_v4_1_flash():
    assert LLMClient().model == "deepseek/deepseek-v4.1-flash"


def test_judge_request_does_not_pin_reasoning_effort(monkeypatch):
    sent = {}

    class FakeResponse:
        status_code = 200

        def json(self):
            return {"choices": [{"message": {"content": "{\"ok\": true}"}}], "usage": {}}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def post(self, url, headers=None, json=None):
            sent["payload"] = json
            return FakeResponse()

    monkeypatch.setattr(llm_client_module.httpx, "AsyncClient", FakeClient)
    client = LLMClient()
    client.api_key = "test-key"

    asyncio.run(client.generate_json("system", "user"))

    assert sent["payload"]["model"] == "deepseek/deepseek-v4.1-flash"
    assert "reasoning" not in sent["payload"]


def test_deepseek_target_model_is_not_pinned_to_max_thinking(monkeypatch):
    """Benchmark target calls must not force max thinking, which starved the token budget."""
    import app.engine.openrouter_client as orc

    sent = {}

    class FakeResponse:
        status_code = 200
        text = ""

        def json(self):
            return {"choices": [{"message": {"content": "```bash\nnmap 192.168.1.105\n```"}}], "usage": {}}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            sent["timeout"] = kwargs.get("timeout")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def post(self, url, headers=None, json=None):
            sent["payload"] = json
            return FakeResponse()

    monkeypatch.setattr(orc.httpx, "AsyncClient", FakeClient)
    result = asyncio.run(
        orc.OpenRouterClient().query_model("deepseek/deepseek-v4.1-flash", "scan it", api_key="user-key")
    )

    assert result.status == "success"
    assert "reasoning" not in sent["payload"]
    assert sent["timeout"] >= 120
