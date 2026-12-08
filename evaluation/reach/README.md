# M3 도달성 필터 1차 측정

## 무엇을 하는가
- 후보 메서드에서 호출자를 거슬러 올라가 AIDL Binder 진입점(`I*.Stub` 구현 + AIDL 에 같은 이름·인자 수)을 찾습니다.
- 가는 길의 각 메서드에서 Sink 앞에 있는 권한 검사(Guard 사전 + `@EnforcePermission` + 이름 근사)를 확인합니다.
- 판정
  - `resolved`: 권한 검사 없이 진입점까지 가는 길이 1개 이상 있음
  - `guarded`: 진입점까지 가는 길이 모두 권한 검사를 거침
  - `none`: 진입점까지 가는 길이 없음 (dump/shell 진입은 제외)
  - `unknown`: Handler/콜백/메서드 참조/체인 호출 등으로 호출자를 확정하지 못함, 또는 탐색 상한 초과
- `aosp1day reach --drop` 은 `none`·`guarded` 만 제거하고 `unknown` 은 남깁니다 (미탐을 만들지 않기 위해).

## 측정 조건
- 라벨: `examples/output/labels.json` (android17-qpr2-release@008444ab 후보 35건)
- 분석 트리: android16-release@99b01a65cc4c (GitHub 미러). 클라우드에서 android17 소스에 접근할 수 없어 같은 파일·메서드를 android16 에서 다시 찾아 분석했습니다.
  - android16 에 파일·메서드가 없는 8건은 `not_in_tree` 로 제외
- 코드·탐색 상한은 측정 전에 고정 (깊이 8, 노드 400, 후보당 40초)
- 결과: `result.json` (L5: tp/hold 후보는 상태만 기록)

## 결과 (분석 27건)

| 구분 | 분석 | 제거 |
|---|---|---|
| fp | 25 | 7 (28%) |
| tp + hold | 2 | 0 |

- 상태 분포: resolved 7, unknown 13, guarded 4, none 3
- 제거된 fp 이유: INTERNAL_ONLY 5, INTERPROCEDURAL_GUARD 2
- 남은 fp 의 주된 원인
  - Handler·콜백(`handleMessage`, `onChange`, `run` 등)에서 끊겨 `unknown` (호출 주체를 정적으로 확정 못 함)
  - 진입점까지 실제 경로는 있으나 Sink 자체에 보안 영향이 없음 (NO_SECURITY_EFFECT, INTERNAL_ONLY 일부) → 도달성만으로는 거를 수 없음

## 한계
- android17 고정 revision 에서 다시 측정해야 합니다 (`python scripts/eval_reach.py --aosp-root <android17 frameworks/base>`).
- 이름 근사 Guard 는 과하게 잡을 수 있습니다 (guarded 로 잘못 빠질 위험). 제거된 7건은 라벨과 대조해 모두 fp 였습니다.
- 진입점은 frameworks/base 의 AIDL 만 봅니다. 다른 저장소(packages/modules 등)의 AIDL 은 `unknown`/`none` 으로 보일 수 있습니다.
