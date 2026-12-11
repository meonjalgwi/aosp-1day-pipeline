# hold-out 2: 2024 ASB 41건 (M2 분류 일반화)

## 절차 (hold-out 1, #63 과 같음)
1. 선정: ASB 2023·2024 Framework 185개 행에서 hold-out 1 과 같은 규칙 적용, 2024 공지 전부 41건 (`ground_truth.json` `selection`)
2. 코드 고정: `5cb4df5` (#72, 사전 조건 보강 포함)
3. 정답 사전 등록: 분류기 실행 전 Claude(세션)가 라벨
4. 블라인드 라벨: Gemini·ChatGPT·Claude(다른 에이전트)에 CVE 번호를 지우고 B01\~B41 로 섞어 요청 (`blind_label_request.md`)
5. 확정: 4명 중 3명 이상 일치하면 확정, 아니면 사람 판단. Fleiss κ = 0.825
   - 정답 분포: 사전 라벨 `counts_pre` GUARD 6 / PRECONDITION 12 / API_REPLACEMENT 1 / OTHER 22 → 최종 `counts_final` GUARD 6 / PRECONDITION 11 / API_REPLACEMENT 0 / OTHER 24. 정확도는 최종 기준입니다.

## 범위

- 이 평가는 **M2 수정 유형 분류의 일반화**만 봅니다.
- M2 공식 값은 아래 고정 코드 결과입니다. M5는 2026-12-11 현재 main으로 별도 실행했으며,
  hold-out 2를 M2 평가에서 이미 본 뒤이므로 **사전 등록 성능이 아닌 사후 일반화 점검**으로 구분합니다.
- 고정 코드 이후의 수정(#78 등)으로 얻은 값은 정답을 본 뒤의 사후 결과라 공식 값으로 쓰지 않습니다.

## 결과 (41건)

| 코드 | 분류 정확도 |
|---|---|
| main `81b75a1` (#72 이전) | 29/41 (70.7%) |
| 고정 코드 `5cb4df5` (#72) | **27/41 (65.9%)** |

- 사전 등록한 공식 값은 고정 코드 기준 27/41 입니다.
- #72 의 "기존 호출을 새 if 로 감싸기" 규칙이 맞힌 2건(CVE-2024-23713, CVE-2024-34723)보다 틀린 4건(CVE-2024-23708, CVE-2024-23710, CVE-2024-43085, CVE-2024-43086)이 더 많았습니다. hold-out 1 을 보고 만든 규칙이 새 데이터에서는 손해였다는 뜻입니다.
- 가장 많은 오류: 기존 조건식에 항목을 더한 패치를 "조건 추가"로 보는 것 (조건식 텍스트가 바뀌면 새 조건으로 셈)
- B38(CVE-2024-23712)은 2:2 로 갈려 사람이 OTHER 로 확정했습니다 (값을 null 로 바꾸고 계속 진행 → 정의상 중단 아님).
- 논의 뒤 다른 에이전트가 B05·B28 라벨 수정을 제안했지만, 블라인드성을 지키려고 제출본을 그대로 썼습니다 (`post_hoc_notes`).

## M5 규칙 생성·차분 검증 (사후 점검, 2026-12-11)

- 실행 코드: main `1d53cfb`
- 입력: 41건의 패치 전·후 Java 소스 122개. `source.json`의 SHA-256과 모두 일치한 파일만 사용
- 정의는 hold-out 1과 동일합니다.
  - 규칙 채택률: `PASS / 규칙 생성 시도`
  - 수정 위치 재탐지율: 최종 정답이 지원 유형인 사례 중 `PASS`
  - `WARN`은 이번 결과에서 발생하지 않았습니다.

| 지표 | hold-out 1 | hold-out 2 |
|---|---:|---:|
| 전체 사례 | 44 | 41 |
| 규칙 생성 시도 | 20 | 20 |
| PASS / WARN / FAIL / ERROR | 9 / 1 / 4 / 6 | **6 / 0 / 9 / 5** |
| 규칙 채택률 | 45.0% | **30.0%** |
| 정답 지원 유형 | 22 | 17 |
| 수정 위치 재탐지율 (PASS) | 9/22 = 40.9% | **6/17 = 35.3%** |
| PASS 또는 WARN | 45.5% | **35.3%** |
| 정답 OTHER인데 PASS/WARN | 0 | **0** |

hold-out 1은 당시 고정 코드 `8d85b05`, hold-out 2는 현재 코드 `1d53cfb` 결과이므로 이 표는
데이터셋·코드가 모두 달라진 **기술적 비교**이며, 성능 변화의 원인을 데이터나 코드 하나로 단정하지 않습니다.

지원 유형 17건 중 미탐 11건은 `NO_RULE 3`, `FAIL 5`, `ERROR 3`입니다. PASS 6건은
모두 패치 전 수정 지점을 찾고 패치 후에는 같은 지점을 탐지하지 않았습니다. 정답이 OTHER인
사례가 규칙 검증을 통과한 경우는 없어, 차분 검증의 거짓 규칙 차단 효과는 hold-out 2에서도 유지됐습니다.

세부 사례와 실패 사유는 `m5_evaluation.json`, 생성 패턴은 `patterns/`, 검증 로그는 `logs/`에 있습니다.

## 파일
- `ground_truth.json`: 선정·제외 사유, 사전 라벨, 블라인드 라벨, 확정 라벨, 두 코드의 예측
- `blind_labels_{gemini,chatgpt,claude_agent}.csv`, `blind_case_map.json`
- `sources/<CVE>/source.json`, `patch.diff` (before·after 원본은 커밋하지 않음, `.gitignore`)
- `m5_evaluation.json`: M5 집계, hold-out 1 비교, 41건별 상태와 실패 사유
- `patterns/<CVE>.json`, `logs/<CVE>.validate.log`: 규칙 입력 패턴과 차분 검증 결과

## 재계산 (`scripts/eval_holdout2.py`)
원본을 source.json 의 커밋에서 받고(sha256 확인), 지정한 코드로 41건을 다시 분류해 저장된 예측과 비교합니다. 다르면 실패합니다.
```
git worktree add ../frozen 5cb4df5
python scripts/eval_holdout2.py --source-repo <frameworks/base 저장소> --code ../frozen --check predicted
# → 분류 정확도 27/41, 저장된 predicted 와 41건 모두 일치
```
- `--check predicted_main_81b75a1` + `--code` 81b75a1 worktree 는 29/41 을 재현합니다.
- 고정 코드 이후 수정(#72 리뷰 반영 등)은 hold-out 2 를 본 뒤라 성능 수치로 쓰지 않습니다.

Git 객체가 없는 환경에서는 raw GitHub 미러를 사용할 수 있습니다. M5까지 실행하는 명령은 다음과 같습니다.
```bash
python scripts/eval_holdout2.py \
  --source-url-base https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base \
  --m5
```
raw 파일도 `source.json`의 SHA-256과 다르면 저장하지 않고 실패합니다.
