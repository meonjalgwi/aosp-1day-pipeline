# M10. Web Dashboard — 최종 산출물

- 주차: 2주차 대시보드 1차 · 3주차 후보·보고서 화면 ([docs/roadmap.md](../../docs/roadmap.md) 4주 계획)
- 담당: 서진 (@seojinn0713)
- 기능명세: [docs/feature-spec.md](../../docs/feature-spec.md) M10 (Streamlit 단독, 화면 D-1·D-3~D-7·D-9) · [docs/design.md](../../docs/design.md) §12
- 화면 구성 결정: [#54](https://github.com/meonjalgwi/aosp-1day-pipeline/issues/54) — 상단 메뉴 5페이지, 각 페이지 안 요소는 탭. 미리 만든 파일만 읽음(실행 버튼 없음)

## 입력 / 출력

- 입력: 미리 생성된 파일 (아래 "데이터 출처")
- 출력: 브라우저 대시보드, 보고서 다운로드

## 진행 상태

상단에서 고른 CVE 기준으로 모든 페이지가 바뀝니다 (보고서 페이지의 "평가 결과" 탭만 전체 CVE 기준).

- [x] 공통: 상단 메뉴 5페이지, 상태 필터(전체·READY·NEEDS_WORK·HISTORICAL·EXCLUDED) + CVE 선택, 두 파일 상태 충돌 표시(CVE-2025-48549)
- [x] 공통: CVE 처리 상태와 이유 표시 (대표 결과 / 대표 결과 세트 밖 / 보류 / 범위 밖 참고용 / 제외 + 사유) — [final-demo §2](../../docs/final-demo.md)
- 개요
  - [x] 패치 정보 탭 (컴포넌트·취약 메서드·유형·영향 버전·검사 분류·공지·취약점 종류·심각도, 제외 사유)
  - [x] diff 탭 (`sources/<CVE>/patch.diff` 원문)
  - [ ] 숫자 카드 4개 — 카드 범위(선택한 CVE / 전체) #54 현아 님 답 대기
  - [ ] 회고 평가 요약 카드 — M11 `eval.json` 생성 후 ("평가 전" 표시 중)
- 취약 패턴
  - [x] 패턴 탭 (Source·Guard·Sink / 추가된 조건·대상 API / 위험 API·안전 API 카드, 카드별 줄 번호 기준)
  - [x] 근거 코드 탭 · 변경 메서드 탭
- 탐지 규칙
  - [x] 규칙 원문 탭 (`.scm` 원문, 판정)
  - [x] 탐지 위치 탭 (차분 검증 ①②③, 허용 상한, 분석 한계, 패치 전·후 탐지 위치 표)
  - [x] 원본 JSON 탭 (로컬 절대 경로는 화면에서 상대 경로로)
- 변종 후보
  - [x] 후보 목록 탭 틀 ("아직 스캔하지 않았습니다" / "스캔 대상 아님 — 이유", 열 머리)
  - [ ] 후보 데이터·배지 5종·라벨 — M6 PR(`Candidate` 확장 필드) 이후. 라벨 파일은 `labels.<라벨러>.json` (#54)
- 보고서
  - [x] 평가 결과 탭 틀 (전체 CVE 기준, 범위 밖 제외 사유 표)
  - [ ] `eval.json` 상세 — M11 (3주차). 회고·Vanir 키는 M11 에서 정한 뒤 연결
  - [ ] 보고서 미리보기·다운로드 — M9 `report.*` 생성 후 (3주차)
- 데이터 대기
  - [ ] advisory(컴포넌트·영향 버전·심각도 등)·보류 사유(`hold_reasons`) — PR #57 병합 후
- 그 밖
  - [ ] 공개 모드(`_public` 만 읽기, F-1006) — 4주차

## 실행 방법

리포 루트에서:

```bash
source .venv/bin/activate
aosp1day dashboard            # 기본 포트 8501, 다른 포트는 --port 8502
```

- 끌 때는 **Ctrl+C**. Ctrl+Z 는 일시 정지라 프로세스가 남아 포트가 계속 잡혀 있습니다.
- 포트가 이미 쓰이고 있으면 `ss -ltnp | grep 8501` 로 어떤 프로세스인지 확인합니다.
- 리포 루트에서 실행해야 `.streamlit/config.toml`(테마·글꼴·툴바 설정)이 적용됩니다.
- 기본으로는 `examples/output/` 만 읽습니다. 직접 돌린 로컬 결과(`output/`)를 먼저 보려면 환경변수를 켭니다.

  ```bash
  AOSP1DAY_DASHBOARD_LOCAL_OUTPUT=1 aosp1day dashboard
  ```

  (`1`·`true`·`yes`·`on` 이면 켜짐. 이름은 `aosp1day/dashboard/data.py` 의 `LOCAL_OUTPUT_ENV`)
- 화면에 보이는 파일 내용이 바뀌었으면 페이지 오른쪽 위 "다시 읽기"로 캐시를 비웁니다.

## 데이터 출처

모든 파일 읽기는 [`aosp1day/dashboard/data.py`](../../aosp1day/dashboard/data.py) 한 곳에서 합니다. 화면은 읽기만 합니다.

| 위치 | 내용 | 근거 |
| --- | --- | --- |
| `dataset/cve_inventory.json` · `dataset/excluded_cases.json` | CVE 목록·상태·사유 (두 파일을 합쳐 사유와 함께 표시) | [#54](https://github.com/meonjalgwi/aosp-1day-pipeline/issues/54) 본문, final-demo §2 |
| `patterns/<CVE>.json` | 취약 패턴 (#51 추출기 결과) | #54 정리 1번 |
| `examples/output/<CVE>/` | 대표 결과 5건의 `rules/`(`.scm`·`.json`)와 `validation_result.json` | #54 정리 1번, [PR #57](https://github.com/meonjalgwi/aosp-1day-pipeline/pull/57) Q1(대표 결과 5건 유지) |
| `sources/<CVE>/` | `patch.diff` 원문 | — |
| `examples/output/<CVE>/report.*` · `ranked_candidates.json` · `candidates.json`, `examples/output/eval.json` | M6·M7·M9·M11 산출물 (아직 없음 → "스캔 전"·"보고서 생성 전"·"평가 전") | design.md §1·§12 |

## 구현 위치

- [`aosp1day/dashboard/app.py`](../../aosp1day/dashboard/app.py) — 상단 메뉴, 페이지 머리, 필터 줄
- [`aosp1day/dashboard/views/`](../../aosp1day/dashboard/views) — 페이지별 화면 (`overview` · `patterns` · `rules` · `candidates` · `report`)
- [`aosp1day/dashboard/ui.py`](../../aosp1day/dashboard/ui.py) — 공통 화면 조각, 캐시
- [`aosp1day/dashboard/data.py`](../../aosp1day/dashboard/data.py) — 파일 읽기 (Streamlit 의존 없음)
- 테스트: `tests/test_dashboard_data.py`, `tests/test_dashboard_app.py` (Streamlit AppTest)
- CLI: `aosp1day dashboard [--port 8501]`
- Streamlit: `>=1.68` (1.68.0 에서 동작 확인, #54)

## 레퍼런스·라이선스

- UI 구성은 Streamlit Nimbus BI 데모를 레퍼런스로 참고했으며 코드는 사용하지 않음. 비상업적·교육용 프로젝트.
- 글꼴: Pretendard (SIL Open Font License 1.1, [`aosp1day/dashboard/static/OFL.txt`](../../aosp1day/dashboard/static/OFL.txt))
