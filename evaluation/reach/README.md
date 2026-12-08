# M3 도달성 필터 1차 측정

## 무엇을 하는가
- 후보 메서드에서 호출자를 거슬러 올라가 AIDL Binder 진입점을 찾습니다.
  - 진입점: `I*.Stub` 구현 + AIDL 에 같은 이름·인자 수. 이름·인자 수가 같은 오버로드가 여럿이면 파라미터 타입이 맞는 쪽만 진입점
- 가는 길의 각 메서드에서 Sink(또는 다음 호출) 앞의 Guard 를 확인합니다. 보호로 인정하는 조건 (#65 리뷰 반영)
  - 후보에 필요한 유형과 일치: perm_guard 규칙은 `missing_check.guard_types`, 사전 조건·API 교체 후보는 어떤 Guard 도 인정하지 않음
  - 제어 흐름: 검사를 감싼 블록이 Sink 를 포함해야 함 (다른 분기·람다 안이면 제외). 조건식 안의 검사는 then 이 return/throw 로 끝나거나 Sink 가 then 안에 있어야 함
  - 값 검사형(CROSS_USER, URI_USER_BOUNDARY 등)은 검사 인자와 Sink 인자가 같은 변수를 공유해야 함
  - 이름 근사(`enforce*`, `check*`)·유형 불일치·분기 밖 검사는 `other_checks` 에 기록만 함
- 판정
  - `resolved`: 보호 없이 Binder 진입점까지 가는 길이 1개 이상
  - `guarded`: 확인된 길이 모두 보호됨. 진입점까지 확인한 길(`entry_guarded_paths`)과 진입점 전에 보호 검사를 만나 멈춘 길(`guard_stopped_paths`)을 따로 기록
  - `none`: 진입점까지 가는 길이 없음 (dump/shell 진입은 제외)
  - `unknown`: Handler/콜백/메서드 참조/체인 호출 등으로 호출자를 확정하지 못함, 또는 탐색 상한 초과
- 기본은 후보에 도달성 정보를 주석으로 덧붙이기만 합니다. `--drop` (none·guarded 제거)은 실험적 기능입니다.

## 측정 조건
- 라벨: `examples/output/labels.json` (후보 35건)
- 분석 트리: android17-qpr2-release@008444ab4b0b (고정 revision, 라벨과 같은 트리)
- 코드·탐색 상한은 측정 전에 고정 (깊이 8, 노드 400, 후보당 40초)
- 결과: `result.json` (L5: tp/hold 후보는 상태만 기록)

## 결과 (35건 전부 분석, #65 리뷰 반영 후)

| 구분 | 분석 | 제거 (none·guarded) |
|---|---|---|
| fp | 33 | 6 (18%) |
| tp + hold | 2 | 0 |

- 상태 분포: unknown 17, resolved 12, none 5, guarded 1
- 제거된 fp 이유: INTERNAL_ONLY 5, INTERPROCEDURAL_GUARD 1
- 리뷰 반영 전(유형 무관·이름 근사 Guard 도 인정)에는 fp 9건 제거였습니다. 줄어든 3건은 유형이 다른 검사(CALLER_UID 등)나 이름 근사 검사로만 막혀 있던 경우입니다.
- 남은 fp 의 주된 원인
  - Handler·콜백(`handleMessage`, `onChange`, `run` 등)에서 끊겨 `unknown` (호출 주체를 정적으로 확정 못 함)
  - 진입점까지 실제 경로는 있으나 Sink 자체에 보안 영향이 없음 (NO_SECURITY_EFFECT, INTERNAL_ONLY 일부) → 도달성만으로는 거를 수 없음

## 한계
- 이름 근사 Guard 는 과하게 잡을 수 있습니다 (guarded 로 잘못 빠질 위험). 제거된 6건은 라벨과 대조해 모두 fp 였습니다.
- 진입점은 frameworks/base 의 AIDL 만 봅니다. 다른 저장소(packages/modules 등)의 AIDL 은 `unknown`/`none` 으로 보일 수 있습니다.
