# 중간평가 hold-out 평가 (2026-12-07)

개발에 쓴 대표 CVE 5건과 겹치지 않는 **처음 보는 보안 패치 44건**에 파이프라인을 그대로 돌려, 도구가 일반화되는지 본다.

## 1. 과적합 방지 절차

| 단계 | 한 일 | 근거 파일 |
| --- | --- | --- |
| 코드 고정 | #58·#61·#60 을 main 에 합친 `eval/midterm` `8d85b05` 로만 실행. 결과를 보고 코드를 고치지 않음 | git log |
| 대상 선정 | 보안 공지 2025-06~2025-12 Framework 73행 → 기계 조건으로 44건 (빠진 29건과 사유 기록) | `ground_truth.json` `selection` |
| 정답 사전 등록 | diff 를 읽고 유형 정답을 **파이프라인 실행 전에** 커밋 (`3837d76`) | `ground_truth.json` `label_claude_pre` |
| 블라인드 재라벨 | Gemini·ChatGPT·Claude 에이전트(새 채팅)에 CVE 번호를 H01~H44 로 가리고 순서를 섞어 diff 와 유형 정의만 줌 | `blind_label_request.md`, `blind_labels_*.csv`, `blind_case_map.json` |
| 정답 확정 | 4명 중 3명 이상 일치 → 확정. 과반 없는 1건(H08)은 사람(나연)이 유형 정의 기준으로 판정 | `ground_truth.json` `gt_type_final`, `labeling` |

- 사후 수정 2건 (정답을 LLM 결과를 본 뒤 바꿈, 공개):
  - CVE-2025-48559 (H14): OTHER → GUARD_ADDITION (블라인드 3명 모두 GUARD)
  - CVE-2025-48558 (H08): PRECONDITION_ADDITION → OTHER (과반 없음. 권한 검사 대상이 호출자가 아닌 받는 쪽 앱이고, 검사 결과로 실행을 멈추지 않음). 우리 분류기는 GUARD 로 냈으므로 **점수를 낮추는 쪽**의 판정
- 판정 후 추가한 규칙 2줄: "권한 검사 대상이 호출자가 아니라 받는 쪽이면 GUARD 아님", "검사 결과로 동작을 멈추지 않고 대상만 고르면 OTHER"

## 2. 라벨 신뢰도

| 비교 | Cohen's κ |
| --- | --- |
| 사전 등록 정답(Claude) - Gemini / ChatGPT / Claude 에이전트 | 0.924 / 0.889 / 0.782 |
| Gemini - ChatGPT / Gemini - Claude 에이전트 / ChatGPT - Claude 에이전트 | 0.927 / 0.820 / 0.823 |
| 4명 Fleiss κ | 0.860 |
| 사전 등록 정답을 뺀 LLM 3명 Fleiss κ | 0.856 |

- 사전 등록 정답을 빼도 κ 가 거의 같아, 1차 라벨러(도구 개발 참여)가 결과를 한쪽으로 끌지 않았다.
- 최종 정답은 다수결로 만들었기 때문에 최종 정답과 각 라벨러의 κ 는 실제보다 높게 나온다 (예: Gemini 1.0). 신뢰도는 위 표의 값으로 본다.

## 3. 결과

최종 정답 유형: PRECONDITION_ADDITION 16, GUARD_ADDITION 4, API_REPLACEMENT 2, OTHER 22

### 3.1 유형 분류 (M2)

| 지표 | 값 |
| --- | --- |
| 정확도 | **32/44 = 72.7%** (H08 을 GUARD 로 보면 75.0%) |
| GUARD_ADDITION 정밀도 / 재현율 | 50% / 50% |
| PRECONDITION_ADDITION 정밀도 / 재현율 | 73.3% / 68.8% |
| API_REPLACEMENT 정밀도 / 재현율 | 100% / 50% |
| OTHER 정밀도 / 재현율 | 75.0% / 81.8% |

### 3.2 규칙 생성 + 차분 검증 (M5)

| 지표 | 값 |
| --- | --- |
| 규칙 생성 시도 (분류기가 템플릿 유형으로 분류) | 20건 |
| PASS / WARN / FAIL / 규칙 생성 오류 | 9 / 1 / 4 / 6 |
| 규칙 채택률 (PASS / 시도) | **45.0%** |
| **수정 위치 재탐지율** (정답이 지원 유형인 22건 중 PASS) | **9/22 = 40.9%** (WARN 포함 45.5%) = 미탐률 59.1% |
| 정답이 OTHER 인데 검증을 통과한 규칙 | **0건** (잘못된 규칙이 스캔까지 가지 않음) |

놓친 13건의 원인:

| 원인 | 건수 | CVE |
| --- | --- | --- |
| 분류기가 OTHER 로 분류 (규칙 안 만듦) | 6 | CVE-2025-26463 (Preconditions.checkArgument 는 if 가 아님), CVE-2025-0076, CVE-2025-48550, CVE-2025-48588 (if 로 감싸기, 조기 종료 아님), CVE-2025-48603, CVE-2025-32330 (다른 이름 API 로 교체) |
| 규칙 입력 부족 (target_api·guard API 를 못 찾음) | 3 | CVE-2025-32331, CVE-2025-48522, CVE-2025-48559 |
| 새로 생긴 파일 처리 버그 | 1 | CVE-2025-48584 |
| 차분 검증 FAIL (패치 후에도 수정 위치가 잡힘) | 2 | CVE-2025-48542, CVE-2025-22420 |
| WARN (패치 후 다른 위치 6곳 탐지) | 1 | CVE-2025-48545 |

### 3.3 스캔 (M6, PASS 규칙 9개)

- 스캔 대상: GitHub 미러 `android16-release` @ `99b01a65cc4c` (팀 고정 revision `android17-qpr2-release` 는 미러에 없어 클라우드에서 받을 수 없음. 데스크톱에서 같은 규칙으로 다시 돌릴 수 있음)
- 후보 41건: CVE-2025-26452 31, CVE-2025-48546 9, CVE-2025-48537 1, 나머지 6개 규칙 0
  - 후보별 위치는 건별 검토 전이라 저장소에 두지 않습니다 (L5, #79). `eval_holdout.py --scan-root` 를 실행하면 `output/holdout/candidates.json` (커밋 안 함)에 생기고, 집계는 `evaluation.json` 의 `scan` 에 있습니다.
- 이 중 2건은 **원래 수정 위치** (스냅샷이 패치보다 오래돼 아직 고쳐지지 않은 상태): CVE-2025-48546 `SafeActivityOptions.checkPermissions`, CVE-2025-48537 `ZenModeConditions.evaluateRule`. 변종이 아니므로 정밀도 계산에서 뺀다.
- 규칙 수준 오탐:
  - CVE-2025-26452 (31건): 대상 API `ParcelFileDescriptor.open` 은 맞지만, 앞에 와야 할 검사(frro 경로·오프셋)가 이 패치에만 해당해서 시스템 내부 파일 열기가 전부 잡힘
  - CVE-2025-48546 (8건): 대상 API 를 `activityTypeToString`(로그 문자열용)으로 잘못 고름 → dump·toString 이 잡힘
- 대표 CVE 5건과 달리 hold-out 후보는 건별 라벨 대신 규칙 단위로 분석했다 (중간평가 범위).

## 4. 결론 (발표용 요약)

- 처음 보는 패치에서 유형 분류 72.7%, 수정 위치 재탐지 40.9%. 잘못된 규칙이 검증을 통과한 경우는 0건이라, **차분 검증이 거짓 규칙을 걸러 내는 안전장치로 작동**한다.
- 미탐의 절반(6/13)은 분류기 규칙이 좁아서(Preconditions·if 감싸기·다른 이름 API 교체)이고, 3주차에 규칙을 넓히면 바로 줄일 수 있다. 단, 넓힌 뒤에는 새 hold-out 으로 다시 재야 한다.
- 스캔 후보 정밀도의 주된 문제는 대상 API 선택(너무 일반적이거나 엉뚱한 API)이다.

## 재현

```bash
git checkout eval/midterm
python scripts/eval_holdout.py --scan-root <frameworks/base> --scan-revision <브랜치@커밋>
```
`sources/<CVE>/` 의 before·after 원본은 용량 때문에 커밋하지 않았다. `source.json` 의 커밋 해시로 미러에서 다시 받는다 (`sources/README.md` 재생성 절차와 같음).
