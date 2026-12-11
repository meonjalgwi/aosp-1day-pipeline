# M6. Scanner — AOSP 유사 코드 스캔

- 주차: 2주차 (제한 경로 스캔 1차)
- 기능명세: [docs/feature-spec.md](../../docs/feature-spec.md) F-601~F-603

## 입력 / 출력

- 입력: `patterns/<CVE>.json` (M2) → M5 규칙 생성·차분 검증 → **PASS 규칙만**
- 스캔 대상: `frameworks/base` (고정 커밋: [dataset/aosp_target.md](../../dataset/aosp_target.md), `scripts/fetch_aosp_target.sh`) 중 `config.scan.paths_for(template_id)` 경로, 테스트·목 코드 제외
- 출력
  - `<output-root>/candidates.json`: 전체 요약 (사용 규칙·제외 사유·후보)
  - `<output-root>/<CVE>/candidates.json`: CVE 별, `schemas.Candidate` 모양 (`location`·`matched.sink` 가 CodeRef `side="aosp"`, `missing_guard`, `score`, `label`). 스캔한 CVE 는 후보 0건이어도 써서 대시보드가 "스캔 전" 과 "후보 없음" 을 구분

## 실행

```bash
bash scripts/fetch_aosp_target.sh                      # aosp/frameworks/base 받기 (#53)
python -m aosp1day scan-rules                          # dataset/cve_inventory.json 의 READY 전부
python -m aosp1day scan-rules CVE-2023-40109 --workers 4 --out output/candidates.json
```

- `--max-other-hits` 기본 0 (엄격). `--allow-warn` 을 주면 WARN 규칙도 스캔
- 스캔 전 `verify_aosp_snapshot()` 으로 고정 revision·로컬 수정을 확인하고, 다르면 **중단** (#53 결정). 예비 결과가 필요할 때만 `--allow-revision-mismatch` (결과에 `revision_matches: false`)
- 차분 검증과 스캔 모두 스캔 트리 기준 상속 지도(`TypeHierarchy`)로 오버로드를 판정 (worker 마다 1개)

## 동작

1. CVE 마다 규칙 생성·차분 검증. READY 가 아니거나, 패턴이 없거나, PASS 가 아니면 `excluded` 에 사유 기록 (`NOT_READY:<상태>`, `NO_PATTERN`, `VALIDATION_WARN` 등)
2. 규칙마다 후보가 될 수 있는 호출 이름(Sink·Target API·unsafe API)이 본문에 있는 파일만 파싱 (예: CVE-2023-40105 는 3,833개 중 2개)
3. 파일은 한 번만 파싱하고 해당 규칙을 모두 적용 (`matcher.parsed_methods` + `match_methods`)
4. 같은 규칙·같은 위치는 하나로 병합 (F-602)

## `candidates.json`

| 필드 | 내용 |
| --- | --- |
| `aosp_revision` · `expected_revision` · `revision_matches` | 스캔한 커밋과 고정 커밋, 일치 여부 |
| `rules[]` | 사용한 규칙: CVE, 템플릿, 검증 결과, 스캔 경로, 범위 안 파일 수, 파싱한 파일 수, 후보 수 |
| `excluded[]` | 스캔에서 뺀 CVE 와 사유 |
| `candidates[]` | `id`(= `CVE:` + rule·파일·메서드·줄·API 해시 12자, 같은 줄 다른 호출도 구분), `file`·`cls`·`method`·`line`·`api`·`receiver`·`snippet`, `rule_id`·`template_id`, `missing_check`(빠졌다고 본 검사), `reason`, `review_status`(`unreviewed` → 3주차에 `tp`·`fp`·`unknown`) |

## 2주차 결과 (예시)

[`examples/output/candidates.json`](../../examples/output/candidates.json): #53 고정 revision `android17-qpr2-release`@`008444ab` 로 만든 결과입니다 (`revision_matches: true`).

| CVE | 템플릿 | 파싱 / 범위 | 후보 |
| --- | --- | --- | --- |
| CVE-2023-40105 | perm_guard | 2 / 3,833 | 0 |
| CVE-2024-0037 | perm_guard | 11 / 3,833 | 2 |
| CVE-2023-40111 | api_guard | 583 / 3,833 | 1 (`MediaSessionService.dispatchMediaKeyEventLocked`) |
| CVE-2023-40109 | api_usage | 32 / 7,724 | 1 (`UsbInterface.CREATOR.createFromParcel` 의 1인자 `readParcelableArray`) |
| CVE-2023-40094 | perm_guard | 14 / 3,833 | 31 (`forAllDisplays` 가 흔한 내부 호출이라 대부분 오탐) |

- 최신 AOSP 의 CVE-2023-40111 수정 위치는 `if (...) { if (compat) throw; else return; }` 처럼 조기 종료가 한 단계 안쪽에 있어, 처음에는 수정된 자리도 후보로 잡혔습니다. if/else 두 갈래가 모두 종료하면 조기 종료로 보도록 고쳐 해결했습니다.
- CVE-2023-40094 처럼 Sink 가 흔한 내부 호출이면 후보가 많습니다. android16-release 예시(20건)보다 11건 늘었는데, 모두 `forAllDisplays` 호출 자리가 android17 에서 늘어난 것입니다 (새 클래스 `DisplayUpdater`·`TaskRestorationController` 등). 대부분 `Locked`·내부 메서드라 Binder 진입점이 아닐 가능성이 높아, 3주차 검토·M7 우선순위에서 진입점 여부로 거릅니다.
- #60 리뷰 반영(상속 지도 적용, #58 사전 정규화) 후 다시 스캔해 `DisplayAreaOrganizerController.registerOrganizer`(안에 `enforceTaskPermission`)가 빠져 32 → 31건이 됐습니다.

## 남은 것

- [ ] 고정 revision(android17-qpr2-release)으로 다시 스캔
- [ ] Stage(`aosp1day/stages/m06_scanner.py`)·`schemas.Candidate` 와 연결
- [ ] 후보 검토(TP·FP·Unknown) - 3주차

## 스캔 범위 노이즈 예산 (`--max-tree-hits`, #80)

- 차분 검증의 `max_other_hits` 는 패치가 바꾼 파일 안만 셉니다. 스캔 단계에서 한 규칙의 후보 수가 `--max-tree-hits`(기본 50)를 넘으면 그 규칙을 `NOISY_TREE` 로 제외합니다. `--allow-noisy` 면 후보를 남기고 `noisy` 만 표시합니다. `-1` 이면 끕니다.
- 범위·단계: `tree_hits` 는 설정된 스캔 경로(`scan_paths`) 안의 후보 수(= `candidates`)이고 트리 전체가 아닙니다. 차분 검증(`validate-rule`) 결과는 그대로 PASS 이고, 스캔 단계에서만 제외됩니다. #80 의 "차분 오라클에 트리 전체 노이즈 예산" 과는 다르며, 지적 2는 아래 한계로 남깁니다.
- 기본 50 은 대표 CVE 5건 규칙의 최대 후보 수(CVE-2023-40094, android17 31건, hold 1건 포함)보다 위로 잡았습니다. 이 값에서 현재 결과는 바뀌지 않습니다.
- 확인한 점 (2026-12-09, android16 예비 스캔): 넓은 규칙의 예였던 CVE-2024-34738(패치 파일 안 다른 위치 96)은 `--max-other-hits 5` 의 차분 검증 단계에서 이미 걸러집니다.
- 한계: hold-out 1 의 오탐 규칙(예: 31건)과 hold 가 나온 CVE-2023-40094 규칙(31건)은 후보 수가 같아, 고정된 후보 수만으로는 구분할 수 없습니다. 예산은 극단적으로 넓은 규칙을 막는 안전장치이고, 정밀도 문제를 직접 풀지는 못합니다.
