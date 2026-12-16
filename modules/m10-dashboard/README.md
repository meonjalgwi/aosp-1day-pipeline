# M10. Web Dashboard — 최종 산출물

- 주차: 2주차 대시보드 1차 · 3주차 후보·보고서 화면 ([docs/roadmap.md](../../docs/roadmap.md) 4주 계획)
- 담당: 서진 (@seojinn0713)
- 기능명세: [docs/feature-spec.md](../../docs/feature-spec.md) M10 (Streamlit 단독, 화면 D-1·D-3~D-7·D-9) · [docs/design.md](../../docs/design.md) §12
- 화면 구성 결정: [#54](https://github.com/meonjalgwi/aosp-1day-pipeline/issues/54) — 상단 메뉴 5페이지, 각 페이지 안 요소는 탭. 미리 만든 파일만 읽음(실행·저장 버튼 없음)
- #54 결정 3(라벨러별 파일 `labels.<라벨러>.json`)은 실제로는 `labels.json` 하나(항목마다 `labeler`) + #83 독립 라벨(`evaluation/candidate-labeling/`, 집계만)로 바뀌었습니다.

## 입력 / 출력

- 입력: 미리 생성된 파일 (아래 "데이터 출처"). 화면은 파일 값만 보여 주고 새 숫자를 계산하지 않음 (비율은 % 표기만)
- 출력: 브라우저 대시보드, 보고서 다운로드 (M9 공개용 `report_public.*`, CVE 별 `report.*` 가 있으면 그것)

## 화면 구성

상단에서 고른 CVE 기준으로 모든 페이지가 바뀝니다. 보고서 페이지의 "평가 결과" 탭만 전체 CVE 기준입니다.
모든 페이지 위: 큰 제목 + CVE 요약, 상태 필터(전체·READY·NEEDS_WORK·HISTORICAL·EXCLUDED) + CVE 선택, 두 파일 상태 충돌 안내(CVE-2025-48549).

| 페이지 | 탭 | 내용 |
| --- | --- | --- |
| 개요 | (탭 위) 숫자 카드 4개 | 선택한 CVE 기준(#54): 수정 유형 · 규칙 판정(+기준선 정답 일치) · 변종 후보 수(+위치 비공개 수) · 판정 진행률(라벨 있는 후보/전체, tp·fp·hold). 값이 없으면 "규칙 없음"·"스캔 전"·"–" |
| | 패치 정보 | 처리 상태(코드, 설명은 ⓘ) · advisory 유무 · Android 17 반영 한 줄 · 제외 상자 · 정보 칸 8개(컴포넌트·취약 메서드·유형·영향 버전·검사 분류·공지·취약점 종류·심각도) |
| | diff | "원래 패치 (커밋 연-월, 영향 버전)" + `sources/<CVE>/patch.diff` 원문. patch.diff 가 없으면 커밋 해시와 안내만 |
| | (오른쪽) 회고 평가 요약 | `evaluation/retro/result.json`(#81) 의 일치 수(method·file) + 선택한 CVE 가 규칙 CVE 인 matches 행. 파일이 없으면 "회고 검증 결과 없음 (#81 병합 후 연결)" |
| 취약 패턴 | 패턴 · 근거 코드 · 변경 메서드 | 유형별 역할 카드(Source·Guard·Sink / 추가된 조건·대상 API / 위험·안전 API), 카드별 줄 번호 기준, Guard 위치마다 `mode · effect`(#58) |
| 탐지 규칙 | 규칙 원문 · 탐지 위치 · 원본 JSON | `.scm` 원문과 판정, 차분 검증 ①②③·허용 상한·분석 한계, 패치 전·후 탐지 위치 표, 원본 JSON(로컬 절대 경로는 상대 경로로) |
| 변종 후보 | 후보 목록 | 9열 표(서비스·메서드·Sink·누락 Guard·점수·검토·라벨·fp 사유·회고) + 행을 고르면 아래 후보 상세. 점수는 M7 순위 결과가 있을 때만 (아래) |
| 보고서 | 평가 결과 | 왼쪽: `evaluation.json` 주 지표 줄(Track A+B Precision·오탐률·κ) + 안쪽 탭 9개 (아래 "평가 결과 안쪽 탭"). 오른쪽: 제외 사유·보류 사유 표(기록 수, 합계 없음) |
| | 보고서 미리보기 · 다운로드 | M9 공개용 보고서 (아래 "보고서 탭"). 선택한 CVE 의 `report.md` 가 있으면 그것을 먼저 |

- 서비스 칸: `location.file` 이 `services/core/java/com/android/server/<패키지>/…` 이면 패키지(예: `wm`, `media`), `services/<모듈>/…` 이면 모듈(예: `autofill`), 그 밖은 파일 경로 그대로.
- 라벨: `labels.json` 의 label, 없으면 `candidates.json` 의 label. fp 사유 설명은 열 머리 ⓘ (`labels.json` fp_reasons). 라벨 저장 버튼은 없음.
- 라벨 판정 기준표: "라벨" 열 머리 ⓘ 에 [docs/limitations.md](../../docs/limitations.md) "라벨 판정 기준표 (L4)" 의 표(tp·fp·hold 조건)를 문서에서 그대로 읽어 보여 줌 (design.md §12).
- 점수: `candidates.json`(M6) 의 `score` 0.0 은 "순위 안 매김" 기본값이라 `ranked_candidates.json`(M7)이 없으면 "–". 후보 수 캡션 ⓘ 에 "M7 순위 결과 미반영 (#93)". `ranked_candidates.json` 이 생기면 그 파일의 score 를 그대로 씀.
- 후보 상세: 위치 `file:line`(스캔 대상 코드 기준) · snippet · missing_guard · reason · 라벨 note · verified · 도달성.
  도달성은 후보에 `reachability` 가 없어 "후보별 결과는 저장소에 없음 (L5) · 집계는 보고서 > 도달성" (값이 생기면 그 값).
- 발표 화면 크기: 1440×765 (발표 노트북, devicePixelRatio 2)와 1440×900 둘 다 페이지 스크롤 없음. 넘치는 내용은 칸·탭 안에서만 스크롤.
- 가로 스크롤도 없음. 표는 모두 `ui.table` 로 그려 오른쪽 12px 를 비움 — `st.dataframe` 의 크기 조절 손잡이가 표 밖으로 10px 나가 고정 높이 탭에 가로 스크롤을 만들고 화면을 옆으로 밀던 문제(보고서 > 평가 결과·변종 후보). 긴 칸(제외 사유 메모 등)은 표 안에서만 가로 스크롤.
  페이지 아래 여백을 Streamlit 기본 140px 에서 5px 로 줄여(`.streamlit/config.toml` `paddingBottom`) 765 에서도 칸·탭 높이가 900 과 같음.
  900 보다 큰 창에서는 늘어난 만큼 칸·탭을 키움(`ui.vh`). 창 높이는 작은 JS 부품(`st.components.v2`)이 `window.innerHeight` 로 알려 주고, 값이 오기 전에는 765 기준으로 그림.

## 보고서 탭 (M9 공개용 보고서)

- 파일: `examples/output/report/report_public.md` · `report_public.json` (CVE 전체를 묶은 한 파일). 만드는 명령:

  ```bash
  aosp1day report-candidates --candidates examples/output/candidates.json --reach output/reach/rows.json \
      --public --out-dir examples/output/report
  ```

  (`--public` 이면 `reporting.write()` 가 `report_public.*` 이름으로 씀)
- #79 마스킹 후보(`examples/output/candidates.json`, tp·hold 는 `<CVE>:masked-N`)와 #65 도달성 rows 로 생성.
  생성 뒤 `python scripts/mask_l5.py --check` 로 report json 까지 확인.
- `--reach` 의 rows 파일(`output/reach/rows.json`, L5 로 커밋 안 함)은 `scripts/eval_reach.py --rows-out` 로 만듭니다
  ([evaluation/reach/README.md](../../evaluation/reach/README.md)). 마스킹된 2건은 위치가 지워져 그대로 재면 `not_in_tree` 가 되므로,
  위치는 #79 이전 후보(`3e41578^`)에서, id 는 지금 마스킹 id 로 맞춘 임시 후보 파일(저장소 밖)로 잽니다.
  이렇게 잰 summary 가 `evaluation/reach/result.json` 과 같고(35건 분석), 보고서의 `after_reach_filter` 는 31건입니다.
- `report_public.json` 의 `summary.public` 이 `true` 일 때만 미리보기·다운로드에 보입니다. 아니면 "공개용 보고서 아님 (L5)".
  `report_public.*` 이 없으면 `report.md`·`report.json` 을 같은 기준으로 찾습니다.
- 보고서 미리보기: 캡션 "M9 공개용 보고서 · 대표 N건 전체 · report_public.md (선택한 CVE 와 무관)"(N = report json 의 rules 수), 본문은 칸 안에서만 스크롤.
- 다운로드: `report_public.md` · `report_public.json` 두 버튼 (파일 이름 그대로).
- 선택한 CVE 의 `examples/output/<CVE>/report.md` 가 있으면 그것을 먼저 보여 줍니다 (지금은 없음).

## 평가 결과 안쪽 탭

| 탭 | 출처 파일 | 내용 |
| --- | --- | --- |
| Android 17 반영 | `examples/output/<CVE>/latest_check.json` | CVE · 판정 · 확인 위치 · 원래 위치 재탐지 (아래 "Android 17 반영 표시") |
| 규칙 유효성 · 유사 결함 탐지 · 후보 정확성 · fp 사유 | `examples/output/evaluation/evaluation.json` | 채택률 · CVE별 파싱/범위/후보 · 트랙별 Precision·오탐률 · fp 사유 분포 |
| 회고 검증 | `evaluation/retro/result.json` (#81) | 규칙 시점 revision · LLM 사용 · 이후 공지 수와 상태별 수 · 규칙별 후보 수 · 일치 수 + matches 표 |
| 도달성 | `evaluation/reach/result.json` (#65) | status 분포 · fp/tp·hold 분석·제외 수 · 제외 사유별 수 · measured_at · aosp_revision |
| grep 비교 | `evaluation/baseline/result.json` (#71) | grep·스캔·도달성 뒤 수 · tp/hold/fp · metrics(설명은 ⓘ) · 검토량 감소율 · 규칙별 표 |
| 라벨 일치도 | `evaluation/candidate-labeling/result.json` · `README.md` (#83) | 숫자(독립 라벨 대상 수·일치 수·Pₒ·Pₑ·κ, 3분류/2분류, counts)는 result.json 에서 표로, README 는 아래 "문서 보기". result.json 없이 README 만 있으면 문서를 그대로 표시. ⓘ: 후보 식별자·위치는 문서에 없음 (L5), Precision 범위(53건)가 evaluation.json(35건)과 다름 |

- #81·#65·#71·#83 결과는 main 에 병합되어 있고 위 경로에서 그대로 읽어 표시합니다. 파일이 없을 때만 탭에 "… 결과 없음 (#NN 병합 후 연결)" 이 나옵니다.
- 각 탭 첫 줄에 출처 파일과 PR 번호(ⓘ). aosp_revision 이 있는 파일(도달성·grep 비교)은 스캔 기준과 다르면 경고 한 줄.
- 주 지표 줄의 κ: evaluation.json 에 값이 있으면 그 값 → 없으면 #83 result.json 의 3분류 κ "(#83)" → README 만 있으면 "κ: 라벨 일치도 탭 (#83)" → 둘 다 없으면 "κ – (#83)".
- result.json 의 `snapshot.aosp_revision`(`android17-qpr2-release@008444ab`)은 @ 뒤 해시로 스캔 기준과 비교.

## Android 17 반영 표시 (#80)

12/7 중간 발표 피드백("대시보드의 CVE 가 최신 Android 17(스캔 대상)에서 패치됐는지 반영").

- 판정: [`scripts/check_latest_patch.py`](../../scripts/check_latest_patch.py) (LLM 없음) → `examples/output/<CVE>/latest_check.json`.
  메서드 존재 · 패치 코드 존재(같은 메서드 또는 1단계 위임 메서드) · 원래 위치 재탐지 0건 → 반영됨 / 미반영 의심 / 확인 불가 / 불일치.
  `candidates.json` 의 aosp_revision 이 확인하는 revision 과 다르면 후보 수를 쓰지 않고(`rule_hits_at_original` = null) 확인 불가.
- 개요 패치 정보: `Android 17 (008444ab): 반영됨 · 근거 <파일>:<줄>` (위임이면 "· 위임된 메서드에서 확인"), ⓘ 에 확인 방법과 checks.
  미반영 의심은 위치 없이 "미반영 의심 (L5, 팀 확인 중)" (후보를 모두 fp 로 확인한 CVE 는 "원래 패치 코드 없음 · 후보 N건 모두 fp (다른 검사로 막힘)"), 파일이 없으면 "확인 안 함 (대표 결과 5건만)".
- 보고서 > 평가 결과 > "Android 17 반영" 탭: CVE · 판정 · 확인 위치 · 원래 위치 재탐지.
- 변종 후보·보고서 위 "스캔 기준: Android 17 (android17-qpr2-release@008444ab)": revision 은 `candidates.json` 의 aosp_revision,
  브랜치는 `dataset/aosp_target.md`. 서로 다르면 경고 한 줄.

## 웹 대시보드 (HTML/CSS + JSON API)

Streamlit 판과 같은 기능을 프론트(HTML/CSS/JS)와 백엔드(JSON API)로 나눈 판입니다. 디자인은 Figma "먼잘귀 변종 탐지 대시보드"(Screens 페이지, 화면마다 기능 메모)를 따릅니다.

```bash
aosp1day web                  # http://127.0.0.1:8600 (다른 포트는 --port, 끌 때는 Ctrl+C)
```

- 추가 패키지 없음: 서버는 표준 라이브러리 `http.server`, 프론트는 빌드 없는 정적 파일.
- 백엔드 [`aosp1day/web/api.py`](../../aosp1day/web/api.py): 페이지별 JSON. 파일 읽기는 전부 `data.py` 그대로 (새 숫자 계산 없음).
  L5 는 `data.candidate_row`·`data.candidate_detail` 결과만 넘겨서 지킴 (비공개 후보 상세는 `null`).
- 서버 [`aosp1day/web/server.py`](../../aosp1day/web/server.py): `/api/meta`, `/api/cve/<CVE>/{overview,patterns,rules,candidates}`, `/api/report[?cve=]`, `/api/report/file/<name>[?cve=]`.
  요청마다 파일을 다시 읽음 (캐시 없음, 화면의 ↻ 버튼). 정적 파일은 폴더 밖으로 나갈 수 없음.
- 프론트 [`aosp1day/web/static/`](../../aosp1day/web/static): `index.html` · `app.css`(Figma theme 변수와 같은 이름) · `app.js`.
  주소에 상태가 남음 (`#/candidates?cve=CVE-2024-0037&row=0`). 언어 버튼(EN/KO)은 UI 문구만 바꾸고 파일 원문은 그대로, 선택은 localStorage.
  글꼴: 영문·숫자 Poppins, 코드 IBM Plex Mono (Google Fonts, 오프라인이면 시스템 글꼴), 한글 Pretendard (`dashboard/static` 재사용).
- 반응형: 1440×900 기준, 1280×800 에서 글자·여백 줄임, 1100 미만은 사이드바 아이콘만.
- **정적 판 · GitHub Pages**: <https://meonjalgwi.github.io/aosp-1day-pipeline/> (main 에 머지될 때마다 자동 배포).
  [`scripts/build_static_web.py`](../../scripts/build_static_web.py) 가 API 응답을 `data/*.json` 으로 미리 뽑아 서버 없이 열리는 폴더(`_site/`)를 만든다.
  [`.github/workflows/pages.yml`](../../.github/workflows/pages.yml): `mask_l5.py --check` → `tests/test_web_api.py` → 빌드 → 배포. 마스킹 확인이 실패하면 배포하지 않는다.
  처음 한 번: 레포 Settings → Pages → Source 를 "GitHub Actions" 로. 커밋된 데이터만 쓰므로 로컬 `output/` 결과는 들어가지 않는다.

  ```bash
  python scripts/build_static_web.py && python -m http.server -d _site 8700   # 로컬에서 정적 판 확인
  ```
- 테스트: `tests/test_web_api.py` — 모든 CVE × 4페이지 + 보고서 응답, 정적 파일 경로 막기, 그리고
  **모든 API 응답과 내려받기 파일에 비공개 후보의 file:줄·snippet·note·원본 id 가 없는지** (Streamlit `check_no_private_leak` 과 같은 기준).
  저장소 데이터는 이미 마스킹(#79)돼 있어 비교할 원본 값이 없으므로, **원본으로 실제 값 비교**는
  `test_no_leak_with_original_unmasked_data` 가 한다. 원본(`output/private/labels.json`, `output/private/<CVE>/candidates.json`)이
  있는 로컬에서만 돌고, 없으면 건너뜀. 다른 위치면 `AOSP1DAY_L5_PRIVATE_DIR=<폴더>`.

  ```bash
  python -m pytest -q tests/test_web_api.py -rs     # 원본이 있으면 1 skipped 가 아니라 전부 passed 여야 함
  ```

## 데스크톱 앱: 내 코드 검사 (Windows exe)

공개 패치에서 만든 규칙을 **사용자가 가진 frameworks/base** 에 돌려, 같은 결함이 남은 위치를 찾는다.
웹 대시보드와 같은 화면에 "내 코드 검사" 페이지가 더해진다.

- **받기**: GitHub Releases 의 `AOSP1DAY-Scanner.exe` (태그 `app-v*` 를 올리면 `.github/workflows/app-release.yml` 이 빌드·첨부).
  PR 마다 같은 워크플로가 exe 를 만들고 점검해 Actions 아티팩트로 올린다.
- **실행**: exe 를 열면 콘솔 창이 뜨고 브라우저에서 `http://127.0.0.1:<port>/#/scan` 이 열린다. 콘솔 창을 닫으면 종료.
  개발 중에는 `aosp1day app` (같은 화면).
- **exe 가 안 열릴 때**: exe 는 코드 서명이 없어서, Windows **스마트 앱 컨트롤**이 켜진 PC 에서는 "애플리케이션 제어 정책에서 이 파일을 차단했습니다" 로 막힌다.
  이때는 리포를 받아 소스로 실행한다: `pip install -e ".[analysis]"` 후 `python -m aosp1day app` (UTF-8 모드 권장: `set PYTHONUTF8=1`). 코드 서명은 향후 과제.
- **배포용 exe 는 CI 에서만 만든다**: `packaging/aosp1day-app.spec` 은 git 에 커밋된 파일만 넣지만, 배포는 깨끗한 저장소에서 빌드하는 CI 결과(Releases·Actions 아티팩트)만 쓴다.
- **순서**: 폴더 선택 → 규칙(차분 검증 PASS 인 READY CVE) 선택 → 옵션 → 검사 시작
  1. 규칙 스캔 `scan-rules --aosp-root <폴더> --allow-revision-mismatch`
  2. 도달성 분석 `reach` (선택, 후보당 최대 40초)
  3. 논리 필터 `filter-candidates` — 중복·진입점 없음·낡은 규칙·시스템 전용 진입점·모든 경로 보호를 표시 (빼지는 않음)
  4. 우선순위 `rank-candidates` — 기본은 규칙 점수(도달성)만, LLM 우선순위를 켜면 `--provider claude-cli --send-to-llm`
  5. 에뮬레이터 확인 `verify-avd run` (선택, Windows) — 타입 없는 Parcelable 읽기 후보를 Android 17 에뮬레이터에서
     권한 없는 시험 앱으로 확인. 처음에는 SDK·ATD 이미지 설치(30분~1시간, 약 14GB). 다른 OS 에서는 시험 묶음만 만든다.
     자세한 방법·판정 기준: [docs/avd-verify.md](../../docs/avd-verify.md)
  - 옵션 "확장 범위" 를 켜면 apex 모듈·media·SystemUI 등도 스캔한다 (`AOSP1DAY_SCOPE=extended`)
- **결과**: 순위·점수·도달성·논리 필터 사유·에뮬레이터 판정·LLM 판단과, 사용자 트리에서 읽은 탐지 위치 앞뒤 코드. JSON 으로 내보낼 수 있다.
  사용자 자신의 코드라 **L5 마스킹을 하지 않는다**. 결과는 `%LOCALAPPDATA%\aosp1day\scans\` (그 외 OS: `~/.aosp1day/scans/`) 에만 쓴다. 리포의 `output/` 과 섞이지 않는다.
- **revision**: 사용자 트리는 기준 스냅샷(android17-qpr2-release@008444ab)과 다를 수 있어 결과는 "예비"로 표시한다.

### 예시로 확인하기 (AOSP 소스 없이)

대표 CVE 들의 **패치 전 원본 파일**(`sources/<CVE>/before/`)은 이미 frameworks/base 와 같은 폴더 구조로 들어 있다.
이것들을 한 폴더로 합치면 규칙이 찾아내야 하는 코드만 담긴 작은 예시 트리가 된다 (공개 AOSP 파일 9개).

1. 리포를 받는다. git 이 없으면 GitHub 에서 **Code → Download ZIP** 후 압축 풀기.
2. 예시 폴더를 만든다. 리포 폴더에서 PowerShell:
   ```powershell
   New-Item -ItemType Directory -Force demo\frameworks_base | Out-Null
   Get-ChildItem sources -Directory -Filter "CVE-*" | ForEach-Object {
     Copy-Item -Recurse -Force (Join-Path $_.FullName "before\*") demo\frameworks_base
   }
   ```
   macOS·Linux: `mkdir -p demo/frameworks_base && for d in sources/CVE-*/before; do cp -R "$d"/. demo/frameworks_base/; done`
   (`demo/` 는 커밋하지 않는다.)
3. `AOSP1DAY-Scanner.exe` 실행 → **Browse** 로 `demo\frameworks_base` 선택 → **Run scan**.
4. 기대 결과 (도달성 분석 켬, LLM 끔):

   | 순위 | 점수 | 규칙 | 위치 | 도달성 |
   |---|---|---|---|---|
   | 1 | 6 | CVE-2023-40105 perm_guard | ActivityManagerService.java:12943 | resolved |
   | 2 | 6 | CVE-2023-40111 api_guard | MediaSessionRecord.java:1066 | resolved |
   | 3 | 3 | CVE-2023-40094 perm_guard | ActivityTaskManagerService.java:3406 | restricted |
   | 4 | 3 | CVE-2023-40109 api_usage | UsbConfiguration.java:175 | unknown |
   | 5 | 0 | CVE-2024-0037 perm_guard | SaveUi.java:449 | none |
   | 6 | 0 | CVE-2024-0037 perm_guard | RemoteInlineSuggestionViewConnector.java | none |

   - 후보 6건, 규칙 5/5 에서 후보. CVE-2025-0086 은 규칙 목록에 있지만 차분 검증 실패(`VALIDATION_FAIL (AFTER_HIT)`)로 스캔에서 제외된다.
   - 논리 필터: CVE-2024-0037 두 건이 `REACH_NONE`(진입점 없음)으로 표시되고, 나머지 4건이 남는다(`kept 4`). 표시만 하고 빼지는 않는다.
   - 점수 = 도달성 점수(resolved 2 · restricted/unknown 1 · none 0) × 3 (+ LLM 을 켜면 LLM 점수)
   - 예시 트리는 git 저장소가 아니라 "기준 스냅샷과 revision 이 다름(예비 결과)" 이 표시되는 것이 정상.
   - 같은 확인을 CI 가 매 PR 마다 한다 (`app-selftest`, `.github/workflows/app-release.yml`).

### Claude Code 연동 (선택)

앱에 별도 로그인은 없다. LLM 우선순위는 **그 PC 에 설치·로그인된 Claude Code**(`claude -p`) 를 쓴다.

- 첫 실행 때 외부 전송 동의를 묻는다. 동의하지 않으면 규칙 점수만 쓰고, Claude Code 카드에서 언제든 바꿀 수 있다.
- 동의 + 설치가 확인되어야 "LLM 우선순위" 스위치가 켜진다. 서버도 동의 없이 오는 LLM 요청을 거절한다.
- 보내는 것: 후보의 파일·줄·클래스·메서드 코드, 원래 패치 요약, 도달성 결과. 사용자의 Claude 계정 한도가 적용된다.
- "로그인 창 열기" 는 새 터미널에서 `claude` 를 실행한다 (그 창에서 로그인 후 닫고 "연결 시험").

### 보안

- 서버는 127.0.0.1 에만 열고, `/api/app/*` 는 실행마다 새로 만드는 토큰(`X-App-Token`)과 Host 헤더를 확인한다.
  다른 웹사이트가 이 로컬 서버로 스캔을 돌리거나 결과(원래 코드)를 읽지 못하게 하기 위함.
- exe 에는 리포의 공개 데이터(마스킹된 상태)만 들어간다 (`packaging/aosp1day-app.spec`, 워크플로에서 `mask_l5.py --check` 먼저).

### 점검

- `pytest tests/test_app.py`: 토큰·입력 검사, 패치 전 원본 소스(`sources/<CVE>/before`)로 만든 트리를 실제로 스캔해 대표 CVE 후보가 나오는지, 가짜 `claude` 로 LLM 경로.
- `AOSP1DAY-Scanner.exe app-selftest <폴더>`: 배포 파일이 앱과 같은 경로로 스캔까지 되는지 (CI 에서 실행).
- 실제 Claude 호출은 CI·개발 환경에서 확인하지 않았다. Claude Code 가 로그인된 PC 에서 "연결 시험" 과 LLM 우선순위 검사를 한 번 돌려 확인할 것.

## 공개 기준 (L5 마스킹)

[docs/limitations.md](../../docs/limitations.md) L5, PR #79 `scripts/mask_l5.py` 와 같은 기준을 항상 적용합니다 (전환 버튼 없음).

- fp 로 확인된 후보만 서비스·메서드·Sink·위치·코드·note 를 보여 줍니다. tp·hold·라벨 없음 후보는 "비공개 (L5)", 후보 상세는 "위치·코드·근거 비공개 (L5)" 한 줄만.
- #79 병합 전(원본 위치)과 병합 후(`<CVE>:masked-N`, `"(비공개: L5)"`, `masked: true`) 두 형식 모두 처리합니다. 마스킹된 후보는 라벨과 관계없이 비공개.
- 변종 후보·보고서 위에 "공개 기준 마스킹 적용 중 (L5)" 표시(ⓘ 에 기준).
- 유출 검사 테스트(`tests/test_dashboard_app.py::check_no_private_leak`): 실제 데이터로 모든 CVE × 5페이지 + 후보 상세(비공개 행 선택 포함) + 보고서 미리보기·다운로드 파일에
  비공개 후보의 file:줄·method·snippet·note 가 없는지, 비공개 행이 "비공개 (L5)" 로 보이는지 확인. #79 마스킹 데이터와 #81·#65·#71·#83 결과가 있는 상태에서도 같은 검사를 돌림.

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

화면 테스트(AppTest)는 창 높이 765·900 두 경우로 페이지마다 예외가 없는지, 높이가 창에 맞춰 바뀌는지 확인합니다 (765·900 은 같은 높이, 그보다 큰 창은 늘어남)
(AppTest 에서는 JS 가 돌지 않아 `session_state["viewport_h"]` 로 넣음). 실제 브라우저 측정은 headless Chrome 으로 1440×765(DPR 2)·1440×900 에서 했습니다.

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
| `examples/output/report/report_public.md` · `report_public.json` | M9 공개용 보고서 (`summary.public` true 일 때만 표시) |
| `evaluation/retro/result.json` · `evaluation/reach/result.json` · `evaluation/baseline/result.json` | 회고 검증(#81) · 도달성(#65) · grep 비교(#71) 집계 (집계만 커밋, 후보별 rows.json 은 커밋 안 함) |
| `evaluation/candidate-labeling/README.md` | 독립 라벨 일치도(#83) |
| `examples/output/<CVE>/report.*` · `ranked_candidates.json` | 아직 없음 · 후보는 `candidates.json` 사용 (점수 "–") |
| `docs/limitations.md` "라벨 판정 기준표 (L4)" | "라벨" 열 머리 ⓘ (표 부분을 문서 그대로) |

## 남은 일

- 후보별 도달성: #65 는 집계(`evaluation/reach/result.json`)만 커밋하고 후보별 결과(`rows.json`)는 L5 로 커밋하지 않음.
  그래서 후보 상세의 도달성은 후보에 `reachability` 가 생기기 전까지 "후보별 결과는 저장소에 없음 (L5) · 집계는 보고서 > 도달성".
- 배지 5종·superseded: 후보 상태 배지(inferred · flag_gated · superseded · synthesized · exploratory, design.md §12)는 아직 구현하지 않음. 지금 후보 파일에 `status`·`flag_gated` 값이 없음.
- 라벨 저장: design.md §12 `save_label`(근거 줄 입력·라벨러 기록)은 만들지 않음. 대시보드는 읽기만.
- 점수·순위·LLM 검토: 순위 결과(ranked_candidates.json)가 남아 있지 않고 후보별 도달성 원본은 L5 로 커밋하지 않아, 점수·순위·LLM 검토는 이번 범위에서 제외 (#93). 수치는 README·발표 자료 기준.
- 진입점 경로·원인 (D-3·D-4): `call_path.json`·`root_cause.json` 이 없어 개요에 표시하지 않음.
- 한/영 보고서 전환 (D-9): M9 공개용 보고서는 한국어 하나.
- API 사용 점검 별도 탭 (D-13, P1): 줄이는 순서(design.md·roadmap.md·limitations.md L8 "Track C 탭")에 따라 이번 범위에서 제외. Track C 를 Precision 과 분리하는 목적은 보고서 > 평가 결과의 주 지표(Track A+B)와 후보 정확성 탭의 트랙별 행으로 충족. 지금 Track C 후보는 1건(tp, L5 비공개)이라 별도 탭에 보일 내용 없음.
- 트랙 필터 (scope-v2.3 M10 제안): 만들지 않음. 후보 화면은 CVE 하나씩 보여 주고 CVE 마다 템플릿(트랙)이 하나라 CVE 선택이 곧 트랙 선택.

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
