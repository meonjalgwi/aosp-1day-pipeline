<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0b1526,50:13314a,100:3ddc84&height=230&section=header&text=AOSP%201-Day%20Pipeline&fontSize=56&fontColor=ffffff&fontAlignY=36&animation=fadeIn&desc=%EB%A8%BC%EC%9E%98%EA%B7%80%20%C2%B7%20%ED%8C%A8%EC%B9%98%20%ED%95%9C%20%EA%B1%B4%EC%9C%BC%EB%A1%9C%2C%20%EB%82%A8%EC%95%84%20%EC%9E%88%EB%8A%94%20%EA%B0%99%EC%9D%80%20%EA%B2%B0%ED%95%A8%EC%9D%84%20%EC%B0%BE%EB%8A%94%EB%8B%A4&descSize=20&descAlignY=56" alt="AOSP 1-Day Pipeline - 먼잘귀 · 패치 한 건으로, 남아 있는 같은 결함을 찾는다" width="100%">

<br>

<p>
<img src="https://img.shields.io/badge/scan%20target-android17--qpr2--release%40008444ab-3DDC84?style=flat-square&logo=android&logoColor=white" alt="스캔 대상 android17-qpr2-release@008444ab">
<img src="https://img.shields.io/badge/tests-406%20passed-0A9EDC?style=flat-square&logo=pytest&logoColor=white" alt="tests 406 passed">
<img src="https://img.shields.io/badge/security%20patch-2026--10--05-3DDC84?style=flat-square&logo=android&logoColor=white" alt="동적 확인 보안 패치 2026-10-05">
</p>

<p>
<img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
<img src="https://img.shields.io/badge/Tree--sitter%20Java-1F2937?style=for-the-badge&logo=openjdk&logoColor=white" alt="Tree-sitter Java">
<img src="https://img.shields.io/badge/AOSP-3DDC84?style=for-the-badge&logo=android&logoColor=white" alt="AOSP">
<img src="https://img.shields.io/badge/AVD-3DDC84?style=for-the-badge&logo=androidstudio&logoColor=white" alt="Android Emulator">
<img src="https://img.shields.io/badge/Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white" alt="Streamlit">
<img src="https://img.shields.io/badge/Claude-D97757?style=for-the-badge&logo=claude&logoColor=white" alt="Claude">
<img src="https://img.shields.io/badge/pytest-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white" alt="pytest">
<img src="https://img.shields.io/badge/Mermaid-FF3670?style=for-the-badge&logo=mermaid&logoColor=white" alt="Mermaid">
</p>

가천대학교 P-실무프로젝트 · 팀 **먼잘귀(meonjalgwi)** · 2026.10 \~ 2026.12

</div>

---

## 목차

1. [무엇을 하는 도구인가](#무엇을-하는-도구인가)
2. [핵심 결과](#핵심-결과)
3. [파이프라인](#파이프라인)
4. [빠른 시작](#빠른-시작)
5. [평가](#평가)
6. [한계와 책임 있는 공개](#한계와-책임-있는-공개)
7. [문서 안내](#문서-안내)
8. [팀과 일정](#팀과-일정)

---

## 무엇을 하는 도구인가

Android 보안 공지의 패치는 결함 **한 곳**을 고칩니다. 그런데 같은 실수(권한 검사 누락, 타입 검증 없는 역직렬화 등)가 다른 서비스에도 남아 있는 경우가 많습니다.
이 도구는 패치 diff 에서 "무엇이 빠져 있었는지"를 뽑아 **탐지 규칙**으로 바꾸고, 그 규칙이 **패치 전 코드는 잡고 패치 후 코드는 안 잡는지** 먼저 검증한 뒤에만 AOSP 전체를 스캔합니다.

| 입력 | 출력 |
|---|---|
| CVE ID + 공개 패치 커밋 | 같은 결함 유형의 후보 위치, 근거(빠진 검사·호출 경로·도달성), 우선순위, 공개용 보고서, 대시보드 |

- **지원 대상:** AOSP Framework(Java) 코드 변경으로 고친 패치 중 3가지 유형
  - `GUARD_ADDITION` 권한·호출자 검사 추가 · `PRECONDITION_ADDITION` API 앞 조건 추가 · `API_REPLACEMENT` 위험 API 교체
- **지원 대상 밖:** 네이티브(C/C++)·커널·벤더 코드, Kotlin, 리소스·설정만 바꾼 패치 → 처리하지 않고 사유를 남깁니다 (`OTHER`)

---

## 핵심 결과

> 대표 CVE 5건(CVE-2023-40094 · CVE-2023-40105 · CVE-2023-40109 · CVE-2023-40111 · CVE-2024-0037)의 규칙으로 **Android 17 QPR2** 를 스캔한 결과입니다.

<p align="center"><img src="docs/img/readme/funnel.svg" alt="검토할 위치: grep 735 → 규칙 스캔 35 → 도달성 필터 후 31 → LLM 상위 5 안에 #83 전 tp·hold 2건" width="85%"></p>

| | 결과 |
|---|---|
| 규칙 차분 검증 | 5건 모두 **PASS** (패치 전 탐지 · 패치 후 미탐지) |
| 스캔 후보 | **35건** → 라벨: 정탐(tp) 0 · 판단 보류(hold) 1 · 오탐(fp) 34 |
| 단순 이름 검색(grep) 대비 | 검토할 위치 **735 → 35 → 31** (도달성 필터 후, **95.8% 감소**), tp·hold 유지 |
| 도달성 필터 (M3) | fp 4건 제거, tp·hold 제거 0건 |
| LLM 우선순위 (M7) | #83 전 tp·hold 2건 순위 10·27위 → **1·4위** (35건 중) |
| 동적 확인 (AVD) | hold 후보 1건: **Android 17 QPR2 (보안 패치 2026-10-05)** 에서 권한 없는 일반 앱이 검증 없는 경로에 입력을 보낼 수 있음을 확인 (영향 미재현) |
| 확장 규칙 후보 (2인 라벨) | #83 에서 보지 않은 58건: tp 0 · hold 4 · fp 54, 독립 판정 일치 96.6% (κ 0.65) |

<details>
<summary>실행 화면 보기</summary>

<br>

**Android 17 스캔** (`scan-rules`, 후보 35건)

<img src="evaluation/evidence/02-scan-rules-android17.png" alt="scan-rules 실행 결과: CVE 별 파싱 파일 수와 후보 수, 합계 35건" width="720">

**동적 확인 환경** (AVD, Android 17 / API 37.2, 보안 패치 2026-10-05)

<img src="docs/img/m8/getprop-a17.png" alt="adb getprop 결과: Android 17, SDK 37.2, user 빌드, 보안 패치 2026-10-05" width="420">

</details>

- 정탐(tp)은 L4 기준 ① 권한 없는 앱 도달 ② 검사 누락 ③ 다른 앱·사용자 영향을 모두 코드로 보인 경우입니다. 동적 확인 후보는 ①②까지만 확인해 hold 로 둡니다 (#83). 영향 재현·제보는 아직 하지 않았고, hold 후보 위치는 공개하지 않습니다 ([한계와 책임 있는 공개](#한계와-책임-있는-공개)).
- 확정 tp 는 0건입니다 (hold 포함 상한 1/35 = 2.9%). 오탐 원인과 줄인 방법, 남은 한계를 [평가](#평가)에 숨기지 않고 적었습니다.

---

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
        F["M6 스캔<br/>Android 17"] --> G["M3 도달성<br/>진입점 · 권한 검사"] --> H["M7 우선순위<br/>점수 + LLM"] --> I["M9 보고서<br/>공개용 마스킹"] --> J["M10 대시보드"]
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
| **M8** Verifier | AVD 수동 도달 확인 1건. 자동화·영향 재현은 향후 과제 | 🟨 일부 |
| **M9** Reporter | 후보별 근거 보고서 (Markdown·JSON), 공개용 마스킹 `--public` | ✅ |
| **M10** Dashboard | 내용(페이지 구성·표시 값·데이터 읽기 `data.py`·화면 안 L5 가림): #59·#84·#94 / 화면: 웹 판 #96(메인, [배포 주소](https://meonjalgwi.github.io/aosp-1day-pipeline/))·Streamlit 판 | ✅ 1차(#59) · 2차(#84) · 3차(#94) 완료 |
| **M11** Evaluation | hold-out 2회, grep 비교, 회고 검증, 독립 라벨 일치도 | ✅ |

---

## 빠른 시작

```bash
git clone https://github.com/meonjalgwi/aosp-1day-pipeline.git
cd aosp-1day-pipeline
python -m pip install -e ".[analysis]"

# 대표 CVE 차분 검증 (AOSP 소스 없이 저장소 안의 전·후 소스로 실행)
python -m aosp1day validate-rule CVE-2023-40105

# 대시보드 (저장소의 결과 파일을 읽음)
python -m aosp1day dashboard
```

Android 17 소스 받기부터 스캔·도달성·grep 비교·보고서·LLM 순위까지 전체 순서는 **[docs/run-guide.md](docs/run-guide.md)** (Windows PowerShell 기준) 에 있습니다.
새 CVE 를 넣어 직접 후보를 찾는 방법은 [docs/hunt-guide.md](docs/hunt-guide.md) 를 보세요.

---

## 평가

| 평가 | 무엇을 봤나 | 결과 | 자료 |
|---|---|---|---|
| hold-out 1 | 처음 보는 2025 공지 44건, 코드·정답 사전 고정 | 유형 분류 72.7%, 규칙 채택률 45.0%, 수정 위치 재탐지 40.9%, **잘못된 규칙이 검증을 통과한 경우 0건** | [evaluation/holdout](evaluation/holdout) |
| hold-out 2 | 2024 공지 41건, 분류 일반화 | 유형 분류 65.9% (27/41) | [evaluation/holdout2](evaluation/holdout2) |
| grep 대비 | 같은 Sink 이름 검색과 비교 | 검토 위치 735 → 31 (95.8% 감소) | [evaluation/baseline](evaluation/baseline) |
| 도달성 필터 | 라벨 대비 제거 결과 | fp 33건 중 4건 제거, tp·hold 유지 | [evaluation/reach](evaluation/reach) |
| 회고 검증 | 2023-12 시점 규칙으로 2024 패치 위치를 미리 잡는가 (LLM 끔) | 메서드 일치 0건 → 같은 유형이라도 API 가 다르면 못 잡음 | [evaluation/retro](evaluation/retro) |
| 독립 라벨 | 35건을 서로 보지 않고 두 번 라벨 | 3분류 κ 0.157, 이진 κ 0.356, PABAK 0.829 (#83) | - |

**정직하게 본 결론**

- 차분 검증은 "패치를 재현하는 규칙"만 통과시키는 안전장치로 잘 작동합니다 (잘못된 규칙 0건).
- 그러나 같은 유형의 **다른 API 로 구현된 변종**은 지금 규칙으로 잡기 어렵습니다 (회고 검증 0건). Sink 를 의미 단위로 추상화하는 것이 다음 과제입니다.
- 오탐의 대부분은 시스템 내부 전용 코드(`INTERNAL_ONLY`)와 상위 호출자에서 이미 검사하는 경우(`INTERPROCEDURAL_GUARD`)입니다.

---

## 한계와 책임 있는 공개

- **아직 패치되지 않은 것으로 보이는 후보(tp·hold)의 위치·코드·원본 ID 는 저장소·이슈·발표 자료에 올리지 않습니다.** 커밋하는 결과 파일은 `scripts/mask_l5.py` 로 가리고, `--check` 로 확인합니다.
- 평가 결과 파일(`evaluation/**/result.json`)은 집계만 담습니다.
- 정적 후보는 확정 취약점이 아닙니다. 확인된 후보는 영향 재현 후 Android VRP 제보를 검토합니다.
- 전체 한계(L1\~L8)와 라벨 판정 기준표: [docs/limitations.md](docs/limitations.md)

---

## 문서 안내

| 문서 | 내용 |
|---|---|
| [run-guide.md](docs/run-guide.md) | 새 PC 에서 처음부터 전체 실행 |
| [hunt-guide.md](docs/hunt-guide.md) | 새 CVE 로 변종 후보 찾기 |
| [feature-spec.md](docs/feature-spec.md) | 기능명세서 |
| [design.md](docs/design.md) · [architecture.md](docs/architecture.md) | 상세 설계, 시스템 구조도 |
| [walkthrough-cve-2023-40105.md](docs/walkthrough-cve-2023-40105.md) | CVE 한 건을 처음부터 끝까지 따라가는 예시 |
| [limitations.md](docs/limitations.md) | 한계와 대응, 라벨 기준, 책임 있는 공개 |
| [m8-dynamic-check.md](docs/m8-dynamic-check.md) · [avd-setup.md](docs/avd-setup.md) | AVD 동적 확인 (공개용 요약), 에뮬레이터 설치 |
| [llm-verification.md](docs/llm-verification.md) | LLM 사용 범위와 검증 구조 |
| [glossary.md](docs/glossary.md) | 용어 정리 |

<details>
<summary>디렉터리 구조</summary>

```
aosp1day/        # 도구 본체 (analysis · ruleengine · dashboard · cli)
sources/         # 대표 CVE 의 패치 전·후 원본 (SHA-256 기록)
patterns/        # M2 추출 결과 (CVE 별 수정 패턴)
baselines/       # 수동 정답
dataset/         # CVE 목록·유형 커버리지·스캔 대상 고정
examples/output/ # 대표 스캔 결과 (공개용 마스킹)
evaluation/      # 평가 결과 (집계만)
scripts/         # 평가·데이터·마스킹 스크립트
modules/         # 모듈별 설명 (M1~M11)
docs/            # 문서
tests/           # pytest
```

</details>

---

## 팀과 일정

| 이름 | GitHub | 파트 | 맡은 일 |
|---|---|---|---|
| 조서진 | [@seojinn0713](https://github.com/seojinn0713) | **A · 데이터·대시보드** | CVE 데이터·전·후 소스(M1), 스캔 대상 고정, 웹 대시보드(M10) |
| 김나연 | [@zv9uvr](https://github.com/zv9uvr) | **B · 분석·탐지·평가** | 설계, 패치 분석(M2), 규칙 보완(M5), 스캔(M6), 도달성(M3), 우선순위(M7), 보고서(M9), 평가(M11: hold-out 1·2, grep 비교, 회고 검증), AVD 동적 확인(M8), 실행 가이드, 공개용 마스킹 |
| 김현아 | [@gusdkcjs4](https://github.com/gusdkcjs4) | **C · 규칙·검증** | 규칙 템플릿·차분 검증기 초안(M5), 독립 라벨 일치도(M11), 리뷰 (팀장) |

| 기간 | 내용 |
|---|---|
| 10/26 \~ 11/23 | 범위·설계 확정 |
| 1주차 11/24 \~ 11/30 | 기준선 E2E: 패치 수집 → 패턴 추출 → 규칙 생성 → 차분 검증 |
| 2주차 12/1 \~ 12/7 | 스캔 대상 고정, Android 17 스캔, 대시보드 착수, 중간 발표 |
| 3주차 12/8 \~ 12/14 | 후보 검토·도달성·우선순위·보고서·평가 (개발 마감 12/14) |
| 4주차 12/15 \~ 12/21 | 통합·발표 (**12/17**) |

주차별 상세는 [docs/roadmap.md](docs/roadmap.md), 협업 방식은 이슈 → 브랜치 → PR(리뷰 승인 1명 이상) → Squash merge 입니다.

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:3ddc84,50:13314a,100:0b1526&height=120&section=footer" alt="" width="100%">
