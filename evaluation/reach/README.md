# M3 도달성 필터 1차 측정

## 무엇을 하는가
- 후보 메서드에서 호출자를 거슬러 올라가 AIDL Binder 진입점을 찾습니다.
  - 진입점: `I*.Stub` 구현 + AIDL 에 같은 이름·인자 수. 이름·인자 수가 같은 오버로드가 여럿이면 파라미터 타입이 맞는 쪽만 진입점
- 가는 길의 각 메서드에서 Sink(또는 다음 호출) 앞의 Guard 를 확인합니다. 보호로 인정하는 조건 (#65 리뷰 반영)
  - 후보에 필요한 유형과 일치: perm_guard 규칙은 `missing_check.guard_types`, 사전 조건·API 교체 후보는 어떤 Guard 도 인정하지 않음
  - 제어 흐름: 검사를 감싼 블록이 Sink 를 포함해야 함 (다른 분기·람다 안이면 제외). 조건식 안의 검사는 then 이 return/throw 로 끝나거나 Sink 가 then 안에 있어야 함
  - 값 검사형(CROSS_USER, URI_USER_BOUNDARY 등)은 검사 인자와 Sink 인자가 같은 변수를 공유해야 함
  - 검사의 동작 방식(#58 `GuardDictionary.behavior`, #65 2차 리뷰): 예외를 던지는 검사는 Sink 앞에서 실행되면 인정, 결과를 돌려주는 검사는 거부일 때 return/throw 하거나 허용일 때만 Sink 를 실행하는 조건일 때 인정 (반환값 버림·반대 방향·방향 불명은 불인정), 정제 검사는 값이 Sink 와 연결될 때 인정, 동작 불명은 불인정
  - 이름 근사(`enforce*`, `check*`)·유형 불일치·분기 밖 검사는 `other_checks` 에 기록만 함
- 판정
  - `resolved`: 보호 없이 Binder 진입점까지 가는 길이 1개 이상 (진입점의 호출자 제한도 없음)
  - `restricted`: 필요한 종류의 검사는 없지만, 진입점이 호출자를 제한함 (`@EnforcePermission`·`enforceCalling*`·`checkCallerIsSystem*` 등이 분기 없이 먼저 실행). 권한 보호 수준은 보지 않으므로 제거하지 않고 우선순위만 낮춤
  - `guarded`: 확인된 길이 모두 보호됨. 진입점까지 확인한 길(`entry_guarded_paths`)과 진입점 전에 보호 검사를 만나 멈춘 길(`guard_stopped_paths`)을 따로 기록
  - `none`: 진입점까지 가는 길이 없음 (dump/shell 진입은 제외)
  - `unknown`: Handler/콜백/메서드 참조/체인 호출 등으로 호출자를 확정하지 못함, 또는 탐색 상한 초과
- 기본은 후보에 도달성 정보를 주석으로 덧붙이기만 합니다. `--drop` (none·guarded 제거)은 실험적 기능입니다.

## 측정 조건
- 라벨: `examples/output/labels.json` (후보 35건)
- 분석 트리: android17-qpr2-release@008444ab4b0b (고정 revision, 라벨과 같은 트리)
- 코드·탐색 상한은 측정 전에 고정 (깊이 8, 노드 400, 후보당 40초)
- 결과: `result.json` 은 **집계만** 담습니다 (L5). 후보별 상태·호출 경로는 `output/reach/rows.json` 에 쓰고 커밋하지 않습니다.
  `report-candidates`·`rank-candidates`·`baseline_grep.py` 의 `--reach` 에는 이 rows 파일을 줍니다.

## 결과 (35건 전부 분석, #65 4차 리뷰 반영 후, 2026-12-09 재측정)

| 구분 | 분석 | 제거 (none·guarded) |
|---|---|---|
| fp | 33 | 4 (12%) |
| tp + hold | 2 | 0 |

- 상태 분포: unknown 18, resolved 13, none 3, guarded 1
- 제거된 fp 이유: INTERNAL_ONLY 3, INTERPROCEDURAL_GUARD 1
- 4차 리뷰(같은 호출자 안의 호출 지점을 각각 확인) 반영 전에는 unknown 16, none 5, 제거 6건이었습니다. 바뀐 2건(fp)은 더 많은 호출 지점을 따라가다 탐색 상한·콜백에 걸려 `none` 에서 `unknown` 이 됐습니다. 판단을 못 하면 남기는 쪽(보수적)입니다.
- 리뷰 반영 전(유형 무관·이름 근사 Guard 도 인정)에는 fp 9건 제거였습니다. 줄어든 3건은 유형이 다른 검사(CALLER_UID 등)나 이름 근사 검사로만 막혀 있던 경우입니다.
- 2차 리뷰(검사의 동작 방식·조건 방향 반영) 후에도 제거 6건은 같고, unknown 1건이 resolved 로 바뀌었습니다.
- 남은 fp 의 주된 원인
  - Handler·콜백(`handleMessage`, `onChange`, `run` 등)에서 끊겨 `unknown` (호출 주체를 정적으로 확정 못 함)
  - 진입점까지 실제 경로는 있으나 Sink 자체에 보안 영향이 없음 (NO_SECURITY_EFFECT, INTERNAL_ONLY 일부) → 도달성만으로는 거를 수 없음

## 한계
- 보호 판정은 근사입니다. 이름 근사 검사는 `other_checks` 에 기록만 하고 보호로 인정하지 않지만, 조건 방향·변수 추적은 정규식·단순 별칭 수준입니다. 제거된 4건은 라벨과 대조해 모두 fp 였습니다.
  - `!(… == PERMISSION_GRANTED)` 처럼 비교식 전체를 부정한 조건과, 정제 결과를 받은 변수에 다른 값을 재대입한 경우는 #65 5차 리뷰에서 테스트로 막았습니다.
  - 6차 리뷰: 부정 괄호 안에 `&&`·`||` 가 있으면 방향 불명(보호 불인정)으로 두고, 정제 결과 변수에 줄 어디서든 대입·복합 대입·증감(`if (…) u = …;`, 여러 줄 대입, `u += …`, `u++`)이 보이면 정제 결과로 보지 않습니다.
  - 5·6차 수정은 2026-12-09 측정 이후라, 위 결과는 PC 최종 측정 때 다시 잽니다. 두 수정 모두 보호 인정을 줄이는 방향이라 guarded 가 resolved 로만 바뀔 수 있고 제거 건수는 늘지 않습니다.
  - 그 밖의 복잡한 조건(삼항식, 메서드로 감싼 검사 결과, 필드에 담은 결과 등)은 방향을 모르면 보호로 인정하지 않는 쪽(resolved 로 남김)입니다.
- 진입점은 frameworks/base 의 AIDL 만 봅니다. 다른 저장소(packages/modules 등)의 AIDL 은 `unknown`/`none` 으로 보일 수 있습니다.
