# 후보 평가 (008444ab4b0b)

`scripts/evaluate_candidates.py` 가 만든 파일입니다. 손으로 고치지 말고 다시 생성하세요.

## 1. 규칙 유효성

| 항목 | 값 |
| --- | --- |
| 스캔한 규칙 (차분 검증 PASS) | 5 / 5 |
| 인벤토리 CVE | 15건 (READY 5, NEEDS_WORK 7, HISTORICAL 3) |
| 규칙 채택률 (PASS / READY) | 100.0% |
| 규칙 채택률 (PASS / HISTORICAL 제외 전체) | 5 / 12 = 41.7% |

## 2. 유사 결함 탐지 (후보 수·범위)

| CVE | 템플릿 | 트랙 | 파싱 / 범위 | 후보 |
| --- | --- | --- | --- | --- |
| CVE-2023-40105 | perm_guard | A | 2 / 3,833 | 0 |
| CVE-2024-0037 | perm_guard | A | 11 / 3,833 | 2 |
| CVE-2023-40111 | api_guard | B | 583 / 3,833 | 1 |
| CVE-2023-40109 | api_usage | C | 32 / 7,724 | 1 |
| CVE-2023-40094 | perm_guard | A | 14 / 3,833 | 32 |

## 3. 후보 정확성

라벨 기준: `docs/limitations.md` 라벨 판정 기준표. Precision = tp / (tp + fp), 오탐률 = fp / (tp + fp), hold 는 분모에서 뺌.

| 구분 | 후보 | tp | fp | hold | Precision | 오탐률 |
| --- | --- | --- | --- | --- | --- | --- |
| Track A 권한형 Guard | 34 | 0 | 33 | 1 | 0.0% | 100.0% |
| Track B 검사형 | 1 | 0 | 1 | 0 | 0.0% | 100.0% |
| Track C API 교체형 | 1 | 1 | 0 | 0 | 100.0% | 0.0% |
| **Track A+B (주 지표)** | 35 | 0 | 34 | 1 | 0.0% | 100.0% |
| 전체 (참고) | 36 | 1 | 34 | 1 | 2.9% | 97.1% |

- Track C 는 lint 성격이라 Precision 주 지표에서 분리합니다 (scope-v2.3 K1·K7, feature-spec D-13).

CVE 별:

| CVE | 후보 | tp | fp | hold | Precision |
| --- | --- | --- | --- | --- | --- |
| CVE-2023-40094 | 32 | 0 | 31 | 1 | 0.0% |
| CVE-2023-40109 | 1 | 1 | 0 | 0 | 100.0% |
| CVE-2023-40111 | 1 | 0 | 1 | 0 | 0.0% |
| CVE-2024-0037 | 2 | 0 | 2 | 0 | 0.0% |

## 4. 오탐 원인

| 원인 | 뜻 | 개수 |
| --- | --- | --- |
| `INTERNAL_ONLY` | ① 일반 앱이 닿는 진입점 없음 (시스템 내부·LocalService·콜백) | 20 |
| `NO_SECURITY_EFFECT` | ③ Sink 가 다른 앱·사용자 데이터·상태에 영향 없음 (읽기 전용·의도된 동작) | 5 |
| `INTERPROCEDURAL_GUARD` | ② 상위 caller 또는 호출 대상 메서드 안에 검사 있음 (메서드 하나만 보는 한계) | 4 |
| `GUARD_NOT_IN_DICT` | ② 같은 메서드 안에 검사가 있으나 Guard 사전에 없는 모양 | 2 |
| `DUPLICATE` | 같은 메서드의 다른 줄이 이미 후보 | 2 |
| `SOURCE_NOT_APP` | ① 값이 앱이 아닌 시스템 구성요소에서 옴 | 1 |

## 5. 아직 못 낸 지표

- 2인 독립 라벨 일치도(Cohen's κ): 라벨러 B 라벨이 없음
- 회고 검증, Vanir 비교: 3주차 범위
