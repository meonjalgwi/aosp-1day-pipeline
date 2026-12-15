"""LLM 추상화 (M4). 특정 업체 SDK에 파이프라인이 묶이지 않도록 인터페이스만 노출한다.

키 관리 원칙 (feature-spec 5장)
- API 키는 환경변수로만 받는다. config.yaml 에는 provider·model·환경변수 이름만 기록.
- 키를 결과 JSON·로그·프롬프트 기록·대시보드에 절대 남기지 않는다.
- 결과에는 provider·model·prompt hash 만 기록한다 (``schemas.LlmProvenance``).
"""

from __future__ import annotations

import abc
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .config import LlmConfig
from .schemas import LlmProvenance


class LlmClient(abc.ABC):
    def __init__(self, config: LlmConfig) -> None:
        self.config = config

    @abc.abstractmethod
    def generate_structured(self, prompt: str, schema: dict[str, Any]) -> dict[str, Any]:
        """JSON schema 를 따르는 응답(dict)을 반환. 스키마 위반 시 예외."""
        raise NotImplementedError

    def provenance(self, prompt: str, prompt_path: str = "") -> LlmProvenance:
        return LlmProvenance(
            provider=self.config.provider,
            model=self.config.model,
            temperature=self.config.temperature,
            prompt_hash=hashlib.sha256(prompt.encode()).hexdigest(),
            prompt_path=prompt_path,
        )


class LlmUnavailable(RuntimeError):
    """이 환경에서 LLM 을 부를 수 없음 (CLI 없음·답 파일 없음 등). 호출한 쪽은 규칙 점수만 쓴다."""


def parse_json_text(text: str) -> dict[str, Any]:
    """응답 텍스트에서 JSON 객체 하나를 꺼낸다 (```json 블록·앞뒤 설명 허용)."""
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    body = m.group(1) if m else text[text.find("{"): text.rfind("}") + 1]
    if not body:
        raise ValueError("응답에 JSON 객체가 없음")
    return json.loads(body)


def check_schema(obj: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    """필수 키와 enum 만 확인하는 가벼운 검사 (jsonschema 의존 없이)."""
    for k in schema.get("required", []):
        if k not in obj:
            raise ValueError(f"응답에 필수 키 없음: {k}")
    for k, spec in schema.get("properties", {}).items():
        if k in obj and "enum" in spec and obj[k] not in spec["enum"]:
            raise ValueError(f"{k}={obj[k]!r} 는 허용 값 {spec['enum']} 이 아님")
    return obj


# 순위 판정은 프롬프트의 코드만 읽고 JSON 으로 답하면 되므로 도구가 필요 없다 (#97 서진 리뷰).
# --tools "": 내장 도구(파일 읽기·검색·명령 실행)를 끈다. --strict-mcp-config: 사용자 설정의 MCP 서버를 불러오지 않는다.
# 검사 대상 코드의 주석이 Claude 에게 도구 사용을 유도하거나, 실행 폴더에 따라 답이 흔들리는 것을 막는다.
NO_TOOLS = ("--tools", "", "--strict-mcp-config")


def find_claude() -> str | None:
    """PATH 의 claude, 없으면 공식 설치 위치(~/.local/bin). Windows 설치 프로그램이 PATH 를 못 고친 PC 가 있다."""
    exe = shutil.which("claude")
    if exe:
        return exe
    from pathlib import Path
    for name in ("claude.exe", "claude"):
        cand = Path.home() / ".local" / "bin" / name
        if cand.is_file():
            return str(cand)
    return None


class ClaudeCliClient(LlmClient):
    """Claude Code CLI (`claude -p`) 를 부른다. 로그인한 계정(팀 Max 구독)의 한도를 쓰며 API 키가 필요 없다."""

    def __init__(self, config: LlmConfig, timeout: int = 300) -> None:
        super().__init__(config)
        self.exe = find_claude()
        self.timeout = timeout

    def generate_structured(self, prompt: str, schema: dict[str, Any]) -> dict[str, Any]:
        if not self.exe:
            raise LlmUnavailable("claude CLI 를 찾지 못함 (Claude Code 설치·로그인 필요)")
        cmd = [self.exe, "-p", "표준 입력의 지시를 따르고, 요구한 JSON 객체 하나만 출력하라.", "--output-format", "json",
               *NO_TOOLS]
        if self.config.model:
            cmd += ["--model", self.config.model]
        r = subprocess.run(cmd, input=prompt, capture_output=True, text=True, encoding="utf-8",
                           timeout=self.timeout)
        if r.returncode != 0:
            raise LlmUnavailable(f"claude CLI 실패 (code {r.returncode}): {(r.stderr or r.stdout)[:300]}")
        try:
            outer = json.loads(r.stdout)
            text = outer.get("result", "") if isinstance(outer, dict) else r.stdout
        except json.JSONDecodeError:
            text = r.stdout
        return check_schema(parse_json_text(text), schema)


class ManualClient(LlmClient):
    """프롬프트를 파일로 내보내고, 사람이 Claude 앱 등에서 받은 답(JSON)을 읽는다.

    prompts/<key>.md 를 쓰고 answers/<key>.json 이 있으면 읽는다. 없으면 LlmUnavailable.
    """

    def __init__(self, config: LlmConfig, workdir: Path) -> None:
        super().__init__(config)
        self.workdir = Path(workdir)
        self.key = "item"

    def generate_structured(self, prompt: str, schema: dict[str, Any]) -> dict[str, Any]:
        (self.workdir / "prompts").mkdir(parents=True, exist_ok=True)
        (self.workdir / "prompts" / f"{self.key}.md").write_text(prompt, encoding="utf-8")
        ans = self.workdir / "answers" / f"{self.key}.json"
        if not ans.is_file():
            raise LlmUnavailable(f"답 파일 없음: {ans}")
        return check_schema(parse_json_text(ans.read_text(encoding="utf-8")), schema)


def get_client(config: LlmConfig, workdir: Path | None = None) -> LlmClient:
    """config.provider: claude-cli (Claude Code CLI, 구독 계정) | manual (프롬프트 내보내기·답 읽기)."""
    if config.provider in ("claude-cli", "claude_cli"):
        return ClaudeCliClient(config)
    if config.provider == "manual":
        return ManualClient(config, workdir or Path("output/llm"))
    raise NotImplementedError(f"LLM provider 미구현: {config.provider}")
