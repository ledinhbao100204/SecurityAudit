"""Lớp trung gian gọi LLM. Gọi thẳng Anthropic Messages API qua HTTPS (không cần SDK),
có prompt caching và tính chi phí. FakeLLM dùng cho test (không cần mạng, không tốn tiền)."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

API_URL = "https://api.anthropic.com/v1/messages"   # mặc định; địa chỉ thực tế lấy qua api_url()
API_VERSION = "2023-06-01"

# USD / 1 triệu token: (input, output, cache_read, cache_write 5 phút), theo
# https://platform.claude.com/docs/en/about-claude/pricing (tra cứu 21/11/2026).
# Mỗi model là danh sách bậc (ngưỡng độ dài prompt, giá): Haiku 5.5 tính giá cao gấp 5 khi một
# request có prompt > 100K token (tính cả token đọc/ghi cache), nên chi phí phải tính THEO TỪNG REQUEST.
PRICES: dict[str, list[tuple[float, tuple[float, float, float, float]]]] = {
    "claude-opus-5-5": [(float("inf"), (4.0, 20.0, 0.20, 5.00))],
    "claude-sonnet-5-5": [(float("inf"), (2.0, 10.0, 0.10, 2.50))],
    "claude-haiku-5-5": [(100_000, (0.10, 0.50, 0.01, 0.125)), (float("inf"), (0.50, 2.50, 0.05, 0.625))],
}


def request_cost(model: str, u: dict[str, Any]) -> Optional[float]:
    tiers = PRICES.get(model)
    if not tiers:
        return None
    inp = int(u.get("input_tokens", 0) or 0)
    out = int(u.get("output_tokens", 0) or 0)
    cr = int(u.get("cache_read_input_tokens", 0) or 0)
    cw = int(u.get("cache_creation_input_tokens", 0) or 0)
    prompt = inp + cr + cw
    p = next(price for limit, price in tiers if prompt <= limit)
    return (inp * p[0] + out * p[1] + cr * p[2] + cw * p[3]) / 1e6


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read: int = 0
    cache_write: int = 0
    requests: list[dict[str, int]] = field(default_factory=list)
    max_prompt: int = 0

    def add(self, u: dict[str, Any]) -> None:
        r = {k: int(u.get(k, 0) or 0) for k in ("input_tokens", "output_tokens",
                                                "cache_read_input_tokens", "cache_creation_input_tokens")}
        self.requests.append(r)
        self.input_tokens += r["input_tokens"]
        self.output_tokens += r["output_tokens"]
        self.cache_read += r["cache_read_input_tokens"]
        self.cache_write += r["cache_creation_input_tokens"]
        self.max_prompt = max(self.max_prompt, r["input_tokens"] + r["cache_read_input_tokens"]
                              + r["cache_creation_input_tokens"])

    def cost(self, model: str) -> Optional[float]:
        if model not in PRICES:
            return None
        return round(sum(request_cost(model, r) or 0.0 for r in self.requests), 4)

    def as_dict(self, model: str) -> dict[str, Any]:
        return {"input_tokens": self.input_tokens, "output_tokens": self.output_tokens,
                "cache_read_tokens": self.cache_read, "cache_write_tokens": self.cache_write,
                "requests": len(self.requests), "max_prompt_tokens": self.max_prompt,
                "cost_usd": self.cost(model)}


class LLMError(RuntimeError):
    pass


def load_api_key() -> str:
    key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if key:
        return key
    p = Path("~/.config/secaudit/anthropic_key").expanduser()
    if p.exists():
        if p.stat().st_mode & 0o077:
            raise LLMError(f"{p} phải chỉ chủ sở hữu đọc được: chmod 600 {p}")
        return p.read_text(encoding="utf-8").strip()
    raise LLMError("Chưa có API key. Đặt biến ANTHROPIC_API_KEY hoặc lưu key vào "
                   "~/.config/secaudit/anthropic_key (chmod 600).")


def api_url() -> str:
    """Địa chỉ Messages API. Mặc định là Anthropic. Đổi sang cổng tương thích khác bằng biến
    ANTHROPIC_BASE_URL hoặc file ~/.config/secaudit/api_base (một dòng, vd. https://api.example.com).
    Biến môi trường được ưu tiên; file dùng chung cho bot (systemd) và lệnh chạy tay."""
    base = os.environ.get("ANTHROPIC_BASE_URL", "").strip()
    if not base:
        p = Path("~/.config/secaudit/api_base").expanduser()
        if p.exists():
            base = p.read_text(encoding="utf-8").strip()
    if not base:
        return API_URL
    base = base.rstrip("/")
    if base.endswith("/v1"):
        base = base[:-3]
    if not base.startswith("https://"):
        raise LLMError(f"Địa chỉ API phải dùng https: {base}")
    return base + "/v1/messages"


class AnthropicLLM:
    """Một lượt gọi = một request Messages API. Bật cache cho system prompt và danh sách tool
    (phần lặp lại ở mọi bước), nên các bước sau chỉ trả giá đọc cache."""

    def __init__(self, model: str, max_tokens: int = 8000, api_key: Optional[str] = None,
                 timeout: int = 180, retries: int = 4, effort: Optional[str] = None, thinking: str = "default"):
        self.model = model
        self.max_tokens = max_tokens
        self.effort = effort              # low | medium | high | xhigh | max (None = mặc định của model)
        self.thinking = thinking          # default (adaptive, kèm tóm tắt) | off
        self.notes: list[str] = []
        self.api_key = api_key or load_api_key()
        self.api_url = api_url()
        self.timeout = timeout
        self.retries = retries

    def complete(self, system: str, tools: list[dict], messages: list[dict]) -> dict[str, Any]:
        tools = [dict(t) for t in tools]
        if tools:
            tools[-1]["cache_control"] = {"type": "ephemeral"}
        body = {
            "model": self.model, "max_tokens": self.max_tokens,
            "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            "tools": tools, "messages": with_rolling_cache(messages),
        }
        th = self.thinking_param()
        if th:
            body["thinking"] = th
        if self.effort:
            body["output_config"] = {"effort": self.effort}
        try:
            return self._post(body)
        except LLMError as e:
            # API từ chối tham số thinking/effort (model hoặc phiên bản không hỗ trợ): bỏ đi và thử lại một lần
            msg = str(e)
            if " 400" in msg and ("thinking" in msg or "output_config" in msg or "effort" in msg) \
                    and ("thinking" in body or "output_config" in body):
                self.notes.append(f"API không nhận thinking/effort ({msg[:160]}); chạy với mặc định của model")
                self.thinking, self.effort = "default-raw", None
                body.pop("thinking", None)
                body.pop("output_config", None)
                return self._post(body)
            raise

    def thinking_param(self) -> Optional[dict[str, Any]]:
        """Haiku 5.5 tắt được thinking; Sonnet 5.5 chỉ giảm về between_tools; Opus 5.5 không tắt được.
        Mặc định để adaptive và xin bản tóm tắt suy nghĩ để ghi vào transcript."""
        if self.thinking == "off":
            if "haiku" in self.model:
                return {"type": "disabled"}
            if "sonnet" in self.model:
                return {"type": "between_tools"}
            return None
        if self.thinking == "default":
            return {"type": "adaptive", "display": "summarized"}
        return None

    def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8")
        headers = {"content-type": "application/json", "x-api-key": self.api_key,
                   "anthropic-version": API_VERSION}
        delay = 3.0
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(self.api_url, data=data, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    return json.loads(r.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", "replace")[:500]
                if e.code in (429, 500, 502, 503, 529) and attempt < self.retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                if e.code == 401:
                    raise LLMError("API key không hợp lệ (401).") from e
                raise LLMError(f"Anthropic API lỗi {e.code}: {detail}") from e
            except urllib.error.URLError as e:
                if attempt < self.retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise LLMError(f"Không kết nối được Anthropic API: {e.reason}") from e
        raise LLMError("Hết số lần thử lại")


def with_rolling_cache(messages: list[dict]) -> list[dict]:
    """Đặt điểm cache ở khối cuối của HAI tin nhắn người dùng gần nhất. Điểm thứ nhất trùng đúng
    điểm cache của lượt trước nên chắc chắn đọc được cache (API chỉ dò ngược khoảng 20 khối, mà một
    lượt có thể thêm hơn 20 khối tool); điểm thứ hai ghi cache cho lượt sau. Cùng với system và
    tools là đủ 4 điểm cache tối đa. Phần hội thoại cũ chỉ trả giá đọc cache (0.05-0.1x giá input).
    Không sửa list gốc."""
    idx = [i for i, m in enumerate(messages) if m.get("role") == "user"][-2:]
    if not idx:
        return messages
    out = list(messages)
    for i in idx:
        m = dict(out[i])
        content = m.get("content")
        if isinstance(content, str):
            content = [{"type": "text", "text": content}]
        if not content:
            continue
        content = [dict(b) for b in content]
        content[-1]["cache_control"] = {"type": "ephemeral"}
        m["content"] = content
        out[i] = m
    return out


@dataclass
class FakeLLM:
    """LLM giả cho test: mỗi lượt gọi trả về một phản hồi lấy từ hàm kịch bản."""
    script: Callable[[list[dict]], dict[str, Any]]
    model: str = "fake"
    calls: list[list[dict]] = field(default_factory=list)

    def complete(self, system: str, tools: list[dict], messages: list[dict]) -> dict[str, Any]:
        self.calls.append(list(messages))   # chụp lại lịch sử tại thời điểm gọi
        return self.script(messages)
