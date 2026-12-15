"""설정 로더 (F-1005).

AOSP 경로, LLM, 검증 기기 설정을 ``config.yaml`` 로 관리한다 (리포에는 config.example.yaml 만 커밋).
API 키는 config 에 쓰지 않는다 — 환경변수 이름(api_key_env)만 기록하고 값은 실행 시 환경변수에서 읽는다.
"""

from __future__ import annotations

import dataclasses
import os
from dataclasses import dataclass, field
from pathlib import Path


SERVICES_JAVA = "services/*/java/com/android/server/**/*.java"   # system_server System Service 전체
FRAMEWORK_JAVA = "core/java/android/**/*.java"                   # Framework(API) 코드

# M6 스캔 범위 — 템플릿별, aosp_root 기준 glob (PR #53 Q1~Q4 팀 결정)
DEFAULT_PATHS_BY_TEMPLATE = {
    "perm_guard": (SERVICES_JAVA,),
    "api_guard": (SERVICES_JAVA,),
    "api_usage": (SERVICES_JAVA, FRAMEWORK_JAVA),   # 대표 사례 CVE-2023-40109 가 core/java/android 에 있음
    "default": (SERVICES_JAVA,),                    # 위에 없는 템플릿(LLM 합성 규칙 등)
}
# M3 Binder 진입점 분석용 .aidl (M6 스캔 대상 아님)
DEFAULT_AIDL_PATHS = ("core/java/android/**/*.aidl",)

# 확장 범위 (선택, AOSP1DAY_SCOPE=extended). 기본 범위(PR #53 팀 결정)는 그대로 둔다.
# 공지 2023~2025 Framework 패치 중 기본 범위 밖: apex 서비스(system_server 안), SystemUI·WM Shell,
# media, SettingsProvider·SettingsLib
APEX_SERVICES_JAVA = "apex/*/service/java/com/android/server/**/*.java"
EXTENDED_FRAMEWORK_JAVA = ("apex/*/framework/java/android/**/*.java", "media/java/android/**/*.java")
EXTENDED_APPS_JAVA = ("packages/SystemUI/src/**/*.java", "libs/WindowManager/Shell/src/**/*.java",
                      "packages/SettingsProvider/src/**/*.java", "packages/SettingsLib/src/**/*.java")
EXTENDED_PATHS_BY_TEMPLATE = {
    "perm_guard": (SERVICES_JAVA, APEX_SERVICES_JAVA, "packages/SettingsProvider/src/**/*.java"),
    "api_guard": (SERVICES_JAVA, APEX_SERVICES_JAVA, *EXTENDED_APPS_JAVA),
    "api_usage": (SERVICES_JAVA, FRAMEWORK_JAVA, APEX_SERVICES_JAVA, *EXTENDED_FRAMEWORK_JAVA, *EXTENDED_APPS_JAVA),
    "default": (SERVICES_JAVA, APEX_SERVICES_JAVA),
}
EXTENDED_AIDL_PATHS = ("core/java/android/**/*.aidl", "apex/*/framework/java/**/*.aidl", "media/java/**/*.aidl")
if os.environ.get("AOSP1DAY_SCOPE") == "extended":
    DEFAULT_PATHS_BY_TEMPLATE = EXTENDED_PATHS_BY_TEMPLATE
    DEFAULT_AIDL_PATHS = EXTENDED_AIDL_PATHS


@dataclass
class LlmConfig:
    provider: str = ""                # 예: anthropic | openai — 팀 결정 후 config.yaml 에 기록
    model: str = ""
    temperature: float = 0.0          # 재현성: temperature 고정
    api_key_env: str = "LLM_API_KEY"  # 키 값이 아니라 환경변수 "이름"

    @property
    def api_key(self) -> str | None:
        """실행 시점에만 읽는다. 로그·JSON 에 남기지 말 것."""
        return os.environ.get(self.api_key_env)


@dataclass
class DeviceConfig:
    kind: str = "cuttlefish"          # cuttlefish (1차) | emulator (2주차 기준 미달 시)
    env_image: str = ""               # 환경 확인용: 최신 공식 CI 사전 빌드 이미지 (2주차)
    host_package: str = ""            # 같은 빌드의 cvd-host_package.tar.gz
    # 동적 재현용: 기준선 CVE에 맞춰 고정 (사전 빌드 이미지 또는 교체할 모듈 jar). 확보 후 확정
    vulnerable_image: str = ""        # 패치 전
    patched_image: str = ""           # 패치 후
    swap_modules: list[str] = field(default_factory=list)   # 모듈 교체 방식일 때 (예: system/framework/services.jar)
    snapshot: str = "clean"           # emulator 일 때만
    boot_timeout_sec: int = 300
    # 미리 빌드한 공용 instrumentation APK 변형 (TestCase.caller.apk_variant -> APK 경로)
    test_apks: dict[str, str] = field(default_factory=dict)
    # hidden API 정책 완화 여부 — 켠다면 패치 전/후 빌드에 똑같이 적용한다
    relax_hidden_api: bool = False


@dataclass
class ScanConfig:
    """스캔 스냅샷과 범위 (design §2.3, limitations L1). 값의 근거는 dataset/aosp_target.md.

    M6 등에서 쓰는 나머지 필드(index_cache, top_n 등)는 해당 단계 구현 때 추가한다.
    """
    source_ref: str = "android-latest-release"    # 고른 기준(manifest 브랜치). 2026-12-02 에 아래 브랜치를 가리킴
    aosp_branch: str = "android17-qpr2-release"   # frameworks/base 실제 브랜치
    aosp_revision: str = "008444ab4b0b846a884dcbe6de97d8d5cd4e7451"   # frameworks/base 고정 커밋
    apply_bulletins_since: str = ""   # 이 월(YYYY-MM) 이후 보안 공지로 superseded 판정. 미정
    # 템플릿별 M6 스캔 경로. config.yaml 에서 일부 템플릿만 써도 나머지는 기본값 유지
    paths_by_template: dict[str, list[str]] = field(default_factory=dict)
    aidl_paths: list[str] = field(default_factory=lambda: list(DEFAULT_AIDL_PATHS))

    def __post_init__(self) -> None:
        merged = {k: list(v) for k, v in DEFAULT_PATHS_BY_TEMPLATE.items()}
        merged.update({k: list(v) for k, v in (self.paths_by_template or {}).items()})
        self.paths_by_template = merged

    def paths_for(self, template_id: str) -> list[str]:
        """템플릿의 스캔 경로. 등록되지 않은 템플릿은 'default'."""
        return list(self.paths_by_template.get(template_id, self.paths_by_template["default"]))

    @property
    def scan_snapshot(self) -> str:
        """Candidate.scan_snapshot 에 넣는 표기. 예: android-latest-release(android17-qpr2-release)@008444ab"""
        ref = self.aosp_branch
        if self.source_ref and self.source_ref != self.aosp_branch:
            ref = f"{self.source_ref}({self.aosp_branch})"
        snap = f"{ref}@{self.aosp_revision[:8]}"
        if self.apply_bulletins_since:
            snap += f" + ASB {self.apply_bulletins_since}~"
        return snap


@dataclass
class Config:
    aosp_root: Path = Path("aosp/frameworks/base")   # 스캔 범위·고정 revision 은 scan 아래
    output_root: Path = Path("output")
    rules_dir: Path = Path("rules")
    baselines_dir: Path = Path("baselines")
    llm: LlmConfig = field(default_factory=LlmConfig)
    device: DeviceConfig = field(default_factory=DeviceConfig)
    scan: ScanConfig = field(default_factory=ScanConfig)

    @classmethod
    def load(cls, path: str | Path = "config.yaml") -> "Config":
        """config.yaml 로드. 파일이 없으면 기본값."""
        p = Path(path)
        if not p.is_file():
            return cls()
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError as e:
            raise RuntimeError("config.yaml 을 읽으려면 PyYAML 이 필요합니다: pip install pyyaml") from e
        return cls.from_dict(yaml.safe_load(p.read_text(encoding="utf-8")) or {})

    @classmethod
    def from_dict(cls, data: dict) -> "Config":
        if "scan_paths" in data:
            raise ValueError("scan_paths 는 scan.paths_by_template(M6) · scan.aidl_paths(M3) 로 옮겨졌습니다. "
                             "config.example.yaml 의 scan 블록을 참고해 config.yaml 을 고쳐 주세요.")
        cfg = cls()
        for f in dataclasses.fields(cls):
            if f.name not in data:
                continue
            value = data[f.name]
            current = getattr(cfg, f.name)
            if dataclasses.is_dataclass(current):
                if value is None:          # "scan:" 처럼 섹션만 쓰고 값이 비면 기본값
                    continue
                if not isinstance(value, dict):
                    raise ValueError(f"config.{f.name} 는 key: value 형태여야 합니다 (받은 값: {value!r})")
                setattr(cfg, f.name, type(current)(**value))
            elif isinstance(current, Path):
                setattr(cfg, f.name, Path(value))
            else:
                setattr(cfg, f.name, value)
        return cfg
