# M2 패턴 추출 정확도 (수동 정답 비교)

`python scripts/compare_manual.py` 로 생성. 수동 정답: `baselines/ground_truth.json` + `dataset/cve_inventory.json` 의 `manual_answer`.

**전체: 69/69 항목 일치 (100.0%)**

| CVE | 정답 출처 | 변경 메서드 | 일치 / 항목 | 탐지 위치 |
| --- | --- | --- | --- | --- |
| CVE-2023-40094 | cve_inventory.json manual_answer | 1 | 7/7 | 일치 (PASS) |
| CVE-2023-40105 | ground_truth.json | 2 | 12/12 | 일치 (PASS) |
| CVE-2023-40109 | cve_inventory.json manual_answer | 1 | 8/8 | 일치 (PASS) |
| CVE-2023-40111 | cve_inventory.json manual_answer | 2 | 13/13 | 일치 (PASS) |
| CVE-2024-0037 | ground_truth.json | 4 | 22/22 | 일치 (PASS) |
| CVE-2025-0086 | cve_inventory.json manual_answer | 1 | 7/7 | 정답 없음 |

## 불일치 목록

없음

## 비교하지 못한 사례

"분류기 결과" 는 인벤토리의 `classifier_pattern_type` (M2 분류기 결과) 입니다. 수동 분류와 다른 3건(CVE-2024-31318, CVE-2022-20448, CVE-2021-0922)이 분류 불일치 목록입니다.

| CVE | 상태 | 수동 분류 | 분류기 결과 | 이유 | 보류 사유 코드 |
| --- | --- | --- | --- | --- | --- |
| CVE-2024-49740 | NEEDS_WORK | PRECONDITION_ADDITION | PRECONDITION_ADDITION | sources 없음, 수동 정답 없음 | MULTI_REPO |
| CVE-2023-45777 | NEEDS_WORK | PRECONDITION_ADDITION | PRECONDITION_ADDITION | sources 없음, 수동 정답 없음 | EXTRA_COMMIT_UNCHECKED |
| CVE-2023-21113 | NEEDS_WORK | OTHER | OTHER | sources 없음, 수동 정답 없음 | MULTI_REPO |
| CVE-2021-0327 | HISTORICAL | OTHER | OTHER | sources 없음, 수동 정답 없음 | OUT_OF_RANGE |
| CVE-2024-31318 | NEEDS_WORK | API_REPLACEMENT | OTHER | sources 없음, 수동 정답 없음 | UNSUPPORTED_FORM |
| CVE-2023-21244 | NEEDS_WORK | OTHER | OTHER | sources 없음, 수동 정답 없음 | NEEDS_FETCH |
| CVE-2022-20448 | HISTORICAL | GUARD_ADDITION | OTHER | sources 없음, 수동 정답 없음 | OUT_OF_RANGE |
| CVE-2021-0922 | HISTORICAL | OTHER | API_REPLACEMENT | sources 없음, 수동 정답 없음 | OUT_OF_RANGE |
| CVE-2025-48549 | NEEDS_WORK | OTHER | OTHER | sources 없음, 수동 정답 없음 | NEEDS_FETCH |
