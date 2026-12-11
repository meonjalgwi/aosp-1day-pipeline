"""단계 레지스트리 (설계 흔적 - 실행 경로 아님).

**주의 (2026-12-11):** 이 패키지의 Stage 클래스들은 11월 설계 때 만든 뼈대이며 ``run()`` 이
``NotImplementedError`` 를 낸다. ``aosp1day run`` 과 단계 이름 서브커맨드(collect·analyze 등)도 그래서 동작하지 않는다.
실제 동작하는 구현과 명령은 아래와 같다 (#80 지적 7).

| 모듈 | 실제 구현 | 명령 |
|---|---|---|
| M1 | ``scripts/add_cve.py`` | ``python scripts/add_cve.py`` |
| M2 | ``analysis/extractor.py`` 외 | ``aosp1day extract`` |
| M3 | ``analysis/reach.py`` | ``aosp1day reach`` |
| M5 | ``ruleengine/`` (templates·validator) | ``aosp1day validate-rule`` |
| M6 | ``ruleengine/scanner.py`` | ``aosp1day scan-rules`` |
| M7 | ``prioritize.py`` | ``aosp1day rank-candidates`` |
| M9 | ``reporting.py`` | ``aosp1day report-candidates`` |
| M10 | ``dashboard/`` | ``aosp1day dashboard`` |
| M11 | ``scripts/eval_*.py``·``baseline_grep.py`` | 각 스크립트 |

M4(LLM 원인 분석)·M8(자동 검증)은 구현하지 않았다. 원래 설계(M1 -> M9 선형 실행 순서)는 기록으로 남긴다.
"""

from __future__ import annotations

from .base import PipelineContext, Stage, StageResult
from .m01_collector import Collector
from .m02_patch_analyzer import PatchAnalyzer
from .m03_binder_path import BinderPathAnalyzer
from .m04_root_cause import RootCauseAnalyzer
from .m05_pattern_generator import PatternGenerator
from .m06_scanner import Scanner
from .m07_prioritizer import Prioritizer
from .m08_harness import Harness
from .m08_verifier import Verifier
from .m09_reporter import Reporter
from .m11_evaluation import Evaluator

# CVE 한 건에 대해 순서대로 도는 핵심 파이프라인.
# 기준선 검증(Harness·Verifier)을 RootCause 바로 뒤에 둬서, 전체 스캔(M5~M7) 결과와 무관하게 먼저 돈다.
# run_all() 은 앞 단계가 실패해도 reads 가 충족된 단계는 계속 실행한다.
PIPELINE: tuple[type[Stage], ...] = (
    Collector,           # M1
    PatchAnalyzer,       # M2
    BinderPathAnalyzer,  # M3
    RootCauseAnalyzer,   # M4
    Harness,             # M8 (P0: 수동 기준선 TestCase)
    Verifier,            # M8
    PatternGenerator,    # M5
    Scanner,             # M6
    Prioritizer,         # M7
    Reporter,            # M9
)

# 선형 파이프라인에 속하지 않는 단계
STANDALONE: tuple[type[Stage], ...] = (Evaluator,)

# 서브커맨드 이름 -> Stage 클래스
REGISTRY: dict[str, type[Stage]] = {
    s.name: s for s in (*PIPELINE, *STANDALONE)
}

__all__ = [
    "Stage",
    "StageResult",
    "PipelineContext",
    "PIPELINE",
    "STANDALONE",
    "REGISTRY",
]
