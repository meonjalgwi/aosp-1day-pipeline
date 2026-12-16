# 결과와 평가

README 의 하이라이트 뒤 자세한 수치·그림·파이프라인·평가입니다. 후보 위치는 L5 에 따라 적지 않습니다.

## 핵심 결과

> 대표 CVE 5건(CVE-2023-40094 · CVE-2023-40105 · CVE-2023-40109 · CVE-2023-40111 · CVE-2024-0037)의 규칙으로 **Android 17 QPR2** 를 스캔한 결과입니다.

<p align="center"><img src="img/readme/funnel.svg" alt="검토할 위치: grep 735 → 규칙 스캔 35 → 도달성 필터 후 31 → LLM 상위 5 안에 #83 전 tp·hold 2건" width="85%"></p>

| | 결과 |
|---|---|
| 규칙 차분 검증 | 5건 모두 **PASS** (패치 전 탐지 · 패치 후 미탐지) |
| 스캔 후보 | **35건** → 라벨: 정탐(tp) 0 · 판단 보류(hold) 1 · 오탐(fp) 34 |
| 단순 이름 검색(grep) 대비 | 검토할 위치 **735 → 35 → 31** (도달성 필터 후, **95.8% 감소**), tp·hold 유지 |
| 도달성 필터 (M3) | fp 4건 제거, tp·hold 제거 0건 |
| LLM 우선순위 (M7) | #83 전 tp·hold 2건 순위 10·27위 → **1·4위** (35건 중) |
| 동적 확인 (AVD) | hold 후보 1건: **Android 17 QPR2 (보안 패치 2026-10-05)** 에서 권한 없는 일반 앱이 검증 없는 경로에 입력을 보낼 수 있음을 확인 (영향 미재현) |
| 에뮬레이터 자동 확인 (M8, `verify-avd`) | 확장 규칙 후보 중 자동 대상 6건 → 권한 검사 전 객체 생성 확인 3 · 판단 보류 3 (Android 17 ATD, 앱 한 번 실행 약 6분). 동적으로 확인된 후보는 모두 **4건**이며 영향은 재현하지 않아 L4 기준 hold 입니다 |
| 확장 규칙 후보 (2인 라벨) | #83 에서 보지 않은 58건: tp 0 · hold 4 · fp 54, 독립 판정 일치 96.6% (κ 0.65) |

<details>
<summary>실행 화면 보기</summary>

<br>

**Android 17 스캔** (`scan-rules`, 후보 35건)

<img src="../evaluation/evidence/02-scan-rules-android17.png" alt="scan-rules 실행 결과: CVE 별 파싱 파일 수와 후보 수, 합계 35건" width="720">

**동적 확인 환경** (AVD, Android 17 / API 37.2, 보안 패치 2026-10-05)

<img src="img/m8/getprop-a17.png" alt="adb getprop 결과: Android 17, SDK 37.2, user 빌드, 보안 패치 2026-10-05" width="420">

</details>

- 정탐(tp)은 L4 기준 ① 권한 없는 앱 도달 ② 검사 누락 ③ 다른 앱·사용자 영향을 모두 코드로 보인 경우입니다. 동적 확인 후보는 ①②까지만 확인해 hold 로 둡니다 (#83). 영향 재현·제보는 아직 하지 않았고, hold 후보 위치는 공개하지 않습니다 ([한계와 책임 있는 공개](#한계와-책임-있는-공개)).
- 확정 tp 는 0건입니다 (hold 포함 상한 1/35 = 2.9%). 오탐 원인과 줄인 방법, 남은 한계를 [평가](#평가)에 숨기지 않고 적었습니다.

## 파이프라인

```mermaid
flowchart TB
    subgraph R["① 패치 → 규칙"]
        direction LR
        A["CVE · 패치 커밋"] --> B["M1 수집<br/>전·후 소스"] --> C["M2 패치 분석<br/>수정 유형"] --> D["M5 규칙 생성<br/>템플릿 3종"] --> E{"차분 검증<br/>전 탐지 · 후 미탐지"}
        E -- "FAIL · OTHER" --> X["사유 기록"]
    end
    subgraph S["② 규칙 → 후보 (PASS 규칙만)"]
        direction LR
        F["M6 스캔<br/>Android 17"] --> G["M3 도달성<br/>진입점 · 권한 검사"] --> G2["논리 필터<br/>중복 · 시스템 전용"] --> H["M7 우선순위<br/>점수 + LLM"] --> V["M8 에뮬레이터<br/>자동 확인 (선택)"] --> I["M9 보고서<br/>공개용 마스킹"] --> J["M10 대시보드 · 앱"]
    end
    R -- PASS --> S
```

| 모듈 | 하는 일 | 상태 |
|---|---|---|
| **M1** Collector | 패치 커밋의 전·후 소스·diff 저장 (`scripts/add_cve.py`) | ✅ |
| **M2** Patch Analyzer | Tree-sitter 로 추가된 검사·Sink 추출, 수정 유형 분류, Guard 사전 | ✅ |
| **M3** Binder Path | 후보에서 호출자를 거슬러 AIDL 진입점까지, 경로 위 권한 검사 판정 (`resolved`·`restricted`·`guarded`·`none`·`unknown`) | ✅ |
| **M4** Root Cause | LLM 원인 분석 → M7 의 LLM 판단 근거로 대신함 | ⬜ 뼈대만 |
| **M5** Pattern / Rule | 템플릿 `perm_guard`·`api_guard`·`api_usage` + 차분 검증 (PASS / WARN / FAIL) | ✅ |
| **M6** Scanner | PASS 규칙으로 고정 revision 스캔, 노이즈 예산 | ✅ |
| **M7** Prioritizer | 도달성 점수 + LLM 질문 분해(앱 도달·검사 누락·영향). 외부 전송은 동의 시에만 | ✅ |
| **M8** Verifier | AVD 동적 확인: 수동 1건 + `verify-avd` 자동 확인(타입 없는 Parcelable 읽기 후보). 영향 재현은 향후 과제 | 🟨 일부 (자동화 완료) |
| **M9** Reporter | 후보별 근거 보고서 (Markdown·JSON), 공개용 마스킹 `--public` | ✅ |
| **M10** Dashboard | 내용(페이지 구성·표시 값·데이터 읽기 `data.py`·화면 안 L5 가림): #59·#84·#94 / 화면: 웹 판 #96(메인, [배포 주소](https://meonjalgwi.github.io/aosp-1day-pipeline/))·Streamlit 판 | ✅ 1차(#59) · 2차(#84) · 3차(#94) 완료 |
| **M11** Evaluation | hold-out 2회, grep 비교, 회고 검증, 독립 라벨 일치도 | ✅ |

## 평가

| 평가 | 무엇을 봤나 | 결과 | 자료 |
|---|---|---|---|
| hold-out 1 | 처음 보는 2025 공지 44건, 코드·정답 사전 고정 | 유형 분류 72.7%, 규칙 채택률 45.0%, 수정 위치 재탐지 40.9%, **잘못된 규칙이 검증을 통과한 경우 0건** | [evaluation/holdout](../evaluation/holdout) |
| hold-out 2 | 2024 공지 41건, 분류 일반화 | 유형 분류 65.9% (27/41) | [evaluation/holdout2](../evaluation/holdout2) |
| grep 대비 | 같은 Sink 이름 검색과 비교 | 검토 위치 735 → 31 (95.8% 감소) | [evaluation/baseline](../evaluation/baseline) |
| 도달성 필터 | 라벨 대비 제거 결과 | fp 33건 중 4건 제거, tp·hold 유지 | [evaluation/reach](../evaluation/reach) |
| 회고 검증 | 2023-12 시점 규칙으로 2024 패치 위치를 미리 잡는가 (LLM 끔) | 메서드 일치 0건 → 같은 유형이라도 API 가 다르면 못 잡음 | [evaluation/retro](../evaluation/retro) |
| Vanir 비교 | 대표 CVE 5건 OSV 시그니처를 같은 Android 17 트리에 실행 (대조군 포함) | 대조군 4/5 동작 확인. 원래 위치는 패치 전 코드 없음(우리 판정과 모순 없음). 같은 범위에서 다른 위치 매칭 0건 vs 우리 후보 35건 (tp 0 · hold 1) | [evaluation/vanir](../evaluation/vanir) |
| 독립 라벨 | 35건을 서로 보지 않고 두 번 라벨 | 3분류 κ 0.157, 이진 κ 0.356, PABAK 0.829 (#83) | - |

**정직하게 본 결론**

- 차분 검증은 "패치를 재현하는 규칙"만 통과시키는 안전장치로 잘 작동합니다 (잘못된 규칙 0건).
- 그러나 같은 유형의 **다른 API 로 구현된 변종**은 지금 규칙으로 잡기 어렵습니다 (회고 검증 0건). Sink 를 의미 단위로 추상화하는 것이 다음 과제입니다.
- 오탐의 대부분은 시스템 내부 전용 코드(`INTERNAL_ONLY`)와 상위 호출자에서 이미 검사하는 경우(`INTERPROCEDURAL_GUARD`)입니다.

## 한계와 책임 있는 공개

- **아직 패치되지 않은 것으로 보이는 후보(tp·hold)의 위치·코드·원본 ID 는 저장소·이슈·발표 자료에 올리지 않습니다.** 커밋하는 결과 파일은 `scripts/mask_l5.py` 로 가리고, `--check` 로 확인합니다.
- 평가 결과 파일(`evaluation/**/result.json`)은 집계만 담습니다.
- 정적 후보는 확정 취약점이 아닙니다. 확인된 후보는 영향 재현 후 Android VRP 제보를 검토합니다.
- 전체 한계(L1\~L8)와 라벨 판정 기준표: [docs/limitations.md](limitations.md)
