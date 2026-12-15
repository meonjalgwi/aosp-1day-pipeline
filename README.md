<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0b1526,50:13314a,100:3ddc84&height=230&section=header&text=AOSP%201-Day%20Pipeline&fontSize=56&fontColor=ffffff&fontAlignY=36&animation=fadeIn&desc=%EB%A8%BC%EC%9E%98%EA%B7%80%20%C2%B7%20%ED%8C%A8%EC%B9%98%20%ED%95%9C%20%EA%B1%B4%EC%9C%BC%EB%A1%9C%2C%20%EB%82%A8%EC%95%84%20%EC%9E%88%EB%8A%94%20%EA%B0%99%EC%9D%80%20%EA%B2%B0%ED%95%A8%EC%9D%84%20%EC%B0%BE%EB%8A%94%EB%8B%A4&descSize=20&descAlignY=56" alt="AOSP 1-Day Pipeline - 먼잘귀 · 패치 한 건으로, 남아 있는 같은 결함을 찾는다" width="100%">

<br>

<p>
<img src="https://img.shields.io/badge/scan%20target-android17--qpr2--release%40008444ab-3DDC84?style=flat-square&logo=android&logoColor=white" alt="스캔 대상 android17-qpr2-release@008444ab">
<img src="https://img.shields.io/badge/tests-527%20passed-0A9EDC?style=flat-square&logo=pytest&logoColor=white" alt="tests 527 passed">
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

1. [하이라이트](#하이라이트)
2. [설치](#설치)
3. [사용법](#사용법)
4. [예시](#예시)
5. [문서](#문서)
6. [FAQ](#faq)
7. [팀과 일정](#팀과-일정)

---

Android 보안 공지의 패치는 결함 **한 곳**을 고칩니다. 같은 실수(권한 검사 누락, 타입 검증 없는 역직렬화 등)가 다른 서비스에 남아 있는 경우가 많습니다.
이 도구는 패치 diff 에서 "무엇이 빠져 있었는지"를 뽑아 **탐지 규칙**으로 바꾸고, 규칙이 패치를 재현하는지 검증한 뒤 AOSP 를 스캔해 같은 결함이 남은 후보를 근거와 함께 보여 줍니다.

<p align="center"><img src="docs/img/readme/funnel.svg" alt="검토할 위치: grep 735 → 규칙 스캔 35 → 도달성 필터 후 31 → LLM 상위 5 안에 #83 전 tp·hold 2건" width="85%"></p>

## 하이라이트

- 🔁 **패치 → 규칙 자동 생성**: 수정 유형 3종(검사 추가·조건 추가·API 교체)을 Tree-sitter 규칙으로 바꾸고, **패치 전은 잡고 패치 후는 안 잡는 규칙만** 씁니다 (대표 5건 PASS, hold-out 에서 잘못된 규칙 통과 0건)
- 📉 **검토량 95.8% 감소**: 같은 API 이름 검색(grep) 735곳 → 규칙 스캔 35곳 → 도달성 필터 31곳 (Android 17 QPR2)
- 🧭 **후보마다 근거**: Binder 진입점부터의 호출 경로, 경로 위 권한 검사, 논리 필터(중복·진입점 없음·시스템 전용), 선택적 LLM 판단
- 📱 **에뮬레이터 자동 확인**: 권한 없는 시험 앱을 자동으로 만들어 Android 17 에뮬레이터에서 실행 → 후보 **4건**에서 system_server 가 권한 검사 전에 앱이 고른 객체를 만드는 것을 확인 (영향은 재현하지 않아 hold)
- 🖥️ **설치 없는 Windows 앱**: 폴더 고르고 검사 시작 한 번으로 스캔부터 에뮬레이터 확인까지 (Android 17 전체 약 6분)
- 🔍 **정직한 평가**: 확정 정탐 0건을 숨기지 않고 hold-out 2회·독립 라벨 일치도·회고 검증·한계를 공개, 미패치 후보 위치는 공개하지 않음 (L5)

자세한 수치·파이프라인·평가: **[docs/results.md](docs/results.md)**

## 설치

**Windows 앱 (공식 배포본)**: [Releases 에서 `AOSP1DAY-Scanner.exe`](https://github.com/meonjalgwi/aosp-1day-pipeline/releases/latest) 를 받아 실행합니다. 설치가 필요 없습니다.

**명령줄 (모든 OS, Python 3.11+)**:

```bash
git clone https://github.com/meonjalgwi/aosp-1day-pipeline.git
cd aosp-1day-pipeline
python -m pip install -e ".[analysis]"
```

검사할 AOSP 소스는 `frameworks/base` 하나면 됩니다 (1\~2GB):

```bash
git clone --depth 1 -b android17-qpr2-release https://android.googlesource.com/platform/frameworks/base a17/base
```

## 사용법

1. `AOSP1DAY-Scanner.exe` 실행 → 브라우저에 **내 코드 검사** 화면이 열립니다.
2. `frameworks/base` 폴더를 고릅니다.
3. 옵션을 고릅니다: 도달성 분석(기본 켬) · 확장 범위 · 에뮬레이터 확인 · LLM 우선순위
4. **검사 시작** → 결과 표에서 후보를 눌러 탐지 위치 앞뒤 코드와 판정 근거를 봅니다.

결과는 내 PC 에만 저장되고 마스킹하지 않습니다. 옵션별 시간·결과 열 뜻·LLM 켜기·문제 해결·삭제 방법은 **[docs/app-guide.md](docs/app-guide.md)** 에 있습니다.

## 예시

**AOSP 소스 없이 앱 체험** — 저장소의 대표 CVE 패치 전 원본으로 작은 예시 트리를 만듭니다 (후보 6건이 나와야 정상):

```powershell
New-Item -ItemType Directory -Force demo\frameworks_base | Out-Null
Get-ChildItem sources -Directory -Filter "CVE-*" | ForEach-Object { Copy-Item -Recurse -Force (Join-Path $_.FullName "before\*") demo\frameworks_base }
python -m aosp1day app        # 또는 exe 실행 후 demo\frameworks_base 선택
```

**규칙이 패치를 재현하는지 검증** (차분 검증):

```bash
$ python -m aosp1day validate-rule CVE-2023-40105
[validate-rule] CVE-2023-40105: PASS  before_target=1 after_target=0 after_other=0
```

**스캔 → 필터 → 에뮬레이터 확인을 명령으로**:

```bash
python -m aosp1day scan-rules CVE-2023-40109 --aosp-root a17/base --output-root out
python -m aosp1day filter-candidates --candidates out/candidates.json --aosp-root a17/base --out out/candidates.json
python -m aosp1day verify-avd run --candidates out/candidates.json --aosp-root a17/base --work out/avd   # Windows
```

전체 실행 순서는 [docs/run-guide.md](docs/run-guide.md), 새 CVE 로 후보 찾기는 [docs/hunt-guide.md](docs/hunt-guide.md) 를 보세요.

## 문서

| 문서 | 내용 |
|---|---|
| [results.md](docs/results.md) | 결과 수치·파이프라인·모듈 상태·평가·한계 |
| [app-guide.md](docs/app-guide.md) | 데스크톱 앱 자세한 사용법·문제 해결 |
| [run-guide.md](docs/run-guide.md) · [hunt-guide.md](docs/hunt-guide.md) | 명령줄 전체 실행 · 새 CVE 로 후보 찾기 |
| [avd-verify.md](docs/avd-verify.md) · [m8-dynamic-check.md](docs/m8-dynamic-check.md) | 에뮬레이터 자동 확인 방법·판정 기준 · 수동 동적 확인 |
| [rule-precision.md](docs/rule-precision.md) | 규칙 정밀도 조건·논리 필터·포크 회고 검증 |
| [design.md](docs/design.md) · [architecture.md](docs/architecture.md) · [feature-spec.md](docs/feature-spec.md) | 설계·구조·기능명세 |
| [limitations.md](docs/limitations.md) | 한계, 라벨 판정 기준(L4), 책임 있는 공개(L5) |
| [walkthrough-cve-2023-40105.md](docs/walkthrough-cve-2023-40105.md) · [glossary.md](docs/glossary.md) | CVE 한 건 따라가기 · 용어 |

<details>
<summary>디렉터리 구조</summary>

```
aosp1day/        # 도구 본체 (analysis · ruleengine · verify · app · web · cli)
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

## FAQ

#### 정탐(tp)이 0건인데 도구가 의미가 있나요?
정탐은 L4 기준 ① 권한 없는 앱 도달 ② 검사 누락 ③ 다른 앱·사용자 영향을 모두 보인 경우입니다. 에뮬레이터로 ①②를 확인한 후보는 4건이지만 ③은 재현하지 않아 hold 로 둡니다. 도구의 가치는 검토할 곳을 95.8% 줄이고, 남은 후보에 근거를 붙여 사람이 확인할 수 있게 하는 데 있습니다 ([results.md](docs/results.md)).

#### 후보 위치는 왜 공개하지 않나요?
아직 패치되지 않은 것으로 보이는 후보(tp·hold)의 위치·코드·원본 ID 는 저장소·이슈·발표에 올리지 않습니다. 커밋하는 결과는 `scripts/mask_l5.py` 로 가리고 `--check` 로 확인합니다. 내 PC 에서 돌리는 앱 결과는 내 코드라 그대로 보여 줍니다.

#### "Agree and connect" 를 눌렀는데 LLM 우선순위가 안 켜져요.
동의만으로는 안 켜지고, 그 PC 에 Claude Code 가 설치·로그인되어 있어야 합니다 ([LLM 우선순위 켜기](docs/app-guide.md#llm-우선순위-켜기-선택)).

#### exe 가 "애플리케이션 제어 정책" 으로 막혀요.
코드 서명이 없어 Windows 스마트 앱 컨트롤이 막은 것입니다. 명령줄 설치 후 `python -m aosp1day app` 으로 같은 화면을 띄웁니다.

#### 어떤 패치를 지원하나요?
AOSP Framework(Java) 코드 변경으로 고친 패치 중 `GUARD_ADDITION`·`PRECONDITION_ADDITION`·`API_REPLACEMENT` 입니다. 네이티브(C/C++)·커널·벤더·Kotlin·리소스만 바꾼 패치는 처리하지 않고 사유(`OTHER`)를 남깁니다.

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
