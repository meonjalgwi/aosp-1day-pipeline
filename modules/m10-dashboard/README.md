# M10. Web Dashboard — 최종 산출물

- 주차: 2주차 대시보드 1차 · 3주차 후보·보고서 화면 ([docs/roadmap.md](../../docs/roadmap.md) 4주 계획)
- 담당: 서진 (@seojinn0713)
- 기능명세: [docs/feature-spec.md](../../docs/feature-spec.md) M10 (Streamlit 단독, 화면 D-1·D-3~D-7·D-9) · [docs/design.md](../../docs/design.md) §12
- 화면 구성 결정: [#54](https://github.com/meonjalgwi/aosp-1day-pipeline/issues/54) — 상단 메뉴 5페이지, 각 페이지 안 요소는 탭. 미리 만든 파일만 읽음(실행·저장 버튼 없음)

## 입력 / 출력

- 입력: 미리 생성된 파일 (아래 "데이터 출처"). 화면은 파일 값만 보여 주고 새 숫자를 계산하지 않음 (비율은 % 표기만)
- 출력: 브라우저 대시보드, 보고서 다운로드 (`report.*` 가 있을 때)

## 화면 구성

상단에서 고른 CVE 기준으로 모든 페이지가 바뀝니다. 보고서 페이지의 "평가 결과" 탭만 전체 CVE 기준입니다.
모든 페이지 위: 큰 제목 + CVE 요약, 상태 필터(전체·READY·NEEDS_WORK·HISTORICAL·EXCLUDED) + CVE 선택, 두 파일 상태 충돌 안내(CVE-2025-48549).

| 페이지 | 탭 | 내용 |
| --- | --- | --- |
| 개요 | (탭 위) 숫자 카드 4개 | 선택한 CVE 기준(#54): 수정 유형 · 규칙 판정(+기준선 정답 일치) · 변종 후보 수(+위치 비공개 수) · 판정 진행률(라벨 있는 후보/전체, tp·fp·hold). 값이 없으면 "규칙 없음"·"스캔 전"·"–" |
| | 패치 정보 | 처리 상태(코드, 설명은 ⓘ) · advisory 유무 · Android 17 반영 한 줄 · 제외 상자 · 정보 칸 8개(컴포넌트·취약 메서드·유형·영향 버전·검사 분류·공지·취약점 종류·심각도) |
| | diff | "원래 패치 (커밋 연-월, 영향 버전)" + `sources/<CVE>/patch.diff` 원문. patch.diff 가 없으면 커밋 해시와 안내만 |
| | (오른쪽) 회고 평가 요약 | `eval.json`(M11 회고) 생성 전이라 "평가 전" |
| 취약 패턴 | 패턴 · 근거 코드 · 변경 메서드 | 유형별 역할 카드(Source·Guard·Sink / 추가된 조건·대상 API / 위험·안전 API), 카드별 줄 번호 기준, Guard 위치마다 `mode · effect`(#58) |
| 탐지 규칙 | 규칙 원문 · 탐지 위치 · 원본 JSON | `.scm` 원문과 판정, 차분 검증 ①②③·허용 상한·분석 한계, 패치 전·후 탐지 위치 표, 원본 JSON(로컬 절대 경로는 상대 경로로) |
| 변종 후보 | 후보 목록 | 9열 표(서비스·메서드·Sink·누락 Guard·점수·검토·라벨·fp 사유·회고) + 행을 고르면 아래 후보 상세 |
| 보고서 | 평가 결과 | 왼쪽: `evaluation.json` 주 지표 줄(Track A+B Precision·오탐률·κ) + 안쪽 탭 5개(Android 17 반영 / 규칙 유효성 / 유사 결함 탐지 / 후보 정확성 / fp 사유). 오른쪽: 제외 사유·보류 사유 표(기록 수, 합계 없음) |
| | 보고서 미리보기 · 다운로드 | 선택한 CVE 의 `report.md` / `report.*`. 지금은 파일이 없어 "보고서 생성 전 (M9)" |

- 서비스 칸: `location.file` 이 `services/core/java/com/android/server/<패키지>/…` 이면 패키지(예: `wm`, `media`), `services/<모듈>/…` 이면 모듈(예: `autofill`), 그 밖은 파일 경로 그대로.
- 라벨: `labels.json` 의 label, 없으면 `candidates.json` 의 label. fp 사유 설명은 열 머리 ⓘ (`labels.json` fp_reasons). 라벨 저장 버튼은 없음.
- 후보 상세: 위치 `file:line`(스캔 대상 코드 기준) · snippet · missing_guard · reason · 라벨 note · verified · 도달성.
- 1440×900 한 화면에 맞춤. 넘치는 내용은 칸·탭 안에서만 스크롤.

## Android 17 반영 표시 (#80)

12/7 중간 발표 피드백("대시보드의 CVE 가 최신 Android 17(스캔 대상)에서 패치됐는지 반영").

- 판정: [`scripts/check_latest_patch.py`](../../scripts/check_latest_patch.py) (LLM 없음) → `examples/output/<CVE>/latest_check.json`.
  메서드 존재 · 패치 코드 존재(같은 메서드 또는 1단계 위임 메서드) · 원래 위치 재탐지 0건 → 반영됨 / 미반영 의심 / 확인 불가 / 불일치.
- 개요 패치 정보: `Android 17 (008444ab): 반영됨 · 근거 <파일>:<줄>` (위임이면 "· 위임된 메서드에서 확인"), ⓘ 에 확인 방법과 checks.
  미반영 의심은 위치 없이 "미반영 의심 (L5, 팀 확인 중)", 파일이 없으면 "확인 안 함 (대표 결과 5건만)".
- 보고서 > 평가 결과 > "Android 17 반영" 탭: CVE · 판정 · 확인 위치 · 원래 위치 재탐지.
- 변종 후보·보고서 위 "스캔 기준: Android 17 (android17-qpr2-release@008444ab)": revision 은 `candidates.json` 의 aosp_revision,
  브랜치는 `dataset/aosp_target.md`. 서로 다르면 경고 한 줄.

## 공개 기준 (L5 마스킹)

[docs/limitations.md](../../docs/limitations.md) L5, PR #79 `scripts/mask_l5.py` 와 같은 기준을 항상 적용합니다 (전환 버튼 없음).

- fp 로 확인된 후보만 서비스·메서드·Sink·위치·코드·note 를 보여 줍니다. tp·hold·라벨 없음 후보는 "비공개 (L5)", 후보 상세는 "위치·코드·근거 비공개 (L5)" 한 줄만.
- #79 병합 전(원본 위치)과 병합 후(`<CVE>:masked-N`, `"(비공개: L5)"`, `masked: true`) 두 형식 모두 처리합니다. 마스킹된 후보는 라벨과 관계없이 비공개.
- 변종 후보·보고서 위에 "공개 기준 마스킹 적용 중 (L5)" 표시(ⓘ 에 기준).
- 유출 검사 테스트: 실제 데이터로 모든 CVE × 5페이지 + 후보 상세(비공개 행 선택 포함) 화면 글자에 비공개 후보의 file:줄·method·snippet·note 가 없는지 확인 (`tests/test_dashboard_app.py::test_no_private_candidate_leak_anywhere`).

## 실행 방법

리포 루트에서:

```bash
source .venv/bin/activate
aosp1day dashboard            # 기본 포트 8501, 다른 포트는 --port 8502
```

- 끌 때는 **Ctrl+C**. Ctrl+Z 는 일시 정지라 프로세스가 남아 포트가 계속 잡혀 있습니다.
- 포트가 이미 쓰이고 있으면 `ss -ltnp | grep 8501` 로 어떤 프로세스인지 확인합니다.
- 리포 루트에서 실행해야 `.streamlit/config.toml`(테마·글꼴·툴바 설정)이 적용됩니다.
- 화면에 보이는 파일 내용이 바뀌었으면 페이지 오른쪽 위 "다시 읽기"로 캐시를 비웁니다.

Android 17 반영 판정을 다시 만들 때 (`aosp/frameworks/base` 가 고정 커밋이어야 함, 다르면 중단):

```bash
python scripts/check_latest_patch.py                 # examples/output 의 대표 CVE 전부
```

테스트:

```bash
.venv/bin/python -m pytest -q tests/test_dashboard_data.py tests/test_dashboard_app.py tests/test_check_latest_patch.py
```

## 데이터 출처

모든 파일 읽기는 [`aosp1day/dashboard/data.py`](../../aosp1day/dashboard/data.py) 한 곳에서 합니다. 화면은 읽기만 합니다.

- 기본은 `examples/output/` 만 읽습니다. 직접 돌린 로컬 결과(`output/`)를 먼저 보려면 환경변수를 켭니다 (`1`·`true`·`yes`·`on`).

  ```bash
  AOSP1DAY_DASHBOARD_LOCAL_OUTPUT=1 aosp1day dashboard
  ```

| 위치 | 내용 |
| --- | --- |
| `dataset/cve_inventory.json` · `dataset/excluded_cases.json` | CVE 목록·상태·advisory·보류 사유(`hold_reasons`)·제외 사유 |
| `dataset/aosp_target.md` | 스캔 대상 브랜치·커밋 ("고정 값" 표) |
| `patterns/<CVE>.json` | 취약 패턴 (추출기 결과) |
| `sources/<CVE>/` | `source.json`(커밋 날짜) · `patch.diff` 원문 |
| `examples/output/<CVE>/rules/` · `validation_result.json` | 탐지 규칙·차분 검증 (대표 결과 5건, PR #57 Q1) |
| `examples/output/<CVE>/candidates.json` · `examples/output/candidates.json` | 변종 후보 (M6, #60) |
| `examples/output/labels.json` | 후보 라벨·fp 사유·공개 기준 |
| `examples/output/evaluation/evaluation.json` | 후보 평가 (scripts/evaluate_candidates.py). 없으면 `eval.json`, 둘 다 없으면 "평가 전" |
| `examples/output/<CVE>/latest_check.json` | Android 17 반영 판정 (scripts/check_latest_patch.py) |
| `examples/output/<CVE>/report.*` · `ranked_candidates.json` | 아직 없음 → "보고서 생성 전 (M9)" · 후보는 `candidates.json` 사용 |

## 남은 일

- 도달성: 후보 파일에 `reachability` 가 없어 후보 상세에 "도달성 결과 없음 (M3 #65)". 생기면 파일 값을 그대로 표시.
- 라벨러 B 와 κ: `labels.json`·`evaluation.json` 에서 라벨러 B 가 "미정", `kappa` 가 null 이라 "–".
- superseded: 후보 상태 배지(superseded 등 design.md §12 5종)는 아직 구현하지 않음.

## 구현 위치

- [`aosp1day/dashboard/app.py`](../../aosp1day/dashboard/app.py) — 상단 메뉴, 페이지 머리, 필터 줄
- [`aosp1day/dashboard/views/`](../../aosp1day/dashboard/views) — 페이지별 화면 (`overview` · `patterns` · `rules` · `candidates` · `report`)
- [`aosp1day/dashboard/ui.py`](../../aosp1day/dashboard/ui.py) — 공통 화면 조각, 캐시
- [`aosp1day/dashboard/data.py`](../../aosp1day/dashboard/data.py) — 파일 읽기 (Streamlit 의존 없음)
- [`scripts/check_latest_patch.py`](../../scripts/check_latest_patch.py) — Android 17 반영 판정
- 테스트: `tests/test_dashboard_data.py`, `tests/test_dashboard_app.py` (Streamlit AppTest), `tests/test_check_latest_patch.py`
- CLI: `aosp1day dashboard [--port 8501]`
- Streamlit: `>=1.68` (1.68.0 에서 동작 확인, #54)

## 레퍼런스·라이선스

- UI 구성은 Streamlit Nimbus BI 데모를 레퍼런스로 참고했으며 코드는 사용하지 않음. 비상업적·교육용 프로젝트.
- 글꼴: Pretendard (SIL Open Font License 1.1, [`aosp1day/dashboard/static/OFL.txt`](../../aosp1day/dashboard/static/OFL.txt))
