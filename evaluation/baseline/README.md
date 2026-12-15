# 단순 이름 검색(grep) 대비 비교

## 무엇을 비교하는가
- **grep**: 규칙마다 Sink API 이름(`key_names`)을 같은 스캔 범위에서 `이름(` 으로 검색 (주석 줄 제외)
- **스캔**: 차분 검증을 통과한 규칙으로 찾은 후보 (M6)
- **도달성 후**: M3 도달성 필터에서 `none`·`guarded` 를 뺀 후보 (#65)

## 측정 조건
- 대상: android17-qpr2-release@008444ab4b0b (고정 revision)
- 라벨: `examples/output/labels.json` (도구 후보 35건에만 있음)
- grep 결과 중 도구가 고르지 않은 곳은 라벨이 없어 "미검토"입니다. 그래서 grep 쪽은 Precision 대신 "확인된 tp·hold 비율"만 적습니다.
- 실행: `python scripts/baseline_grep.py --aosp-root <android17 frameworks/base> --reach output/reach/rows.json`
  - `--reach` 에는 `scripts/eval_reach.py` 의 **rows 파일**(`--rows-out`, 후보별 행, 커밋 안 함)을 줍니다. 집계만 있는 `evaluation/reach/result.json` 을 주면 안내 메시지와 함께 멈춥니다 (L5, #65).
- 도달성 결과만 바뀌었을 때: `python scripts/baseline_grep.py --grep-from evaluation/baseline/result.json --reach output/reach/rows.json` (AOSP 소스 없이 재계산)
- AOSP 소스·후보·도달성 결과의 revision 이 서로 다르면 멈춥니다.
- `--grep-from` 재사용 시 규칙 입력(`template_id`, 정렬한 `key_names`, `scan_paths`, `rule_hash`)이 이전 결과와 다르면 멈춥니다. 결과의 각 행에 이 값들을 기록합니다.

## 결과

도달성 결과는 2026-12-11 재측정(#65 6차 리뷰 반영, fp 4건 제거) 기준이며, rows 파일로 `--grep-from` 재계산해 확인했습니다. 이전(6건 제거) 대비 바뀐 곳은 CVE-2023-40094 뿐입니다.

| CVE | 템플릿 | grep | 스캔 | 도달성 후 |
|---|---|---|---|---|
| CVE-2023-40094 | perm_guard | 33 | 31 | 27 |
| CVE-2023-40105 | perm_guard | 2 | 0 | 0 |
| CVE-2023-40109 | api_usage | 51 | 1 | 1 |
| CVE-2023-40111 | api_guard | 642 | 1 | 1 |
| CVE-2024-0037 | perm_guard | 7 | 2 | 2 |
| **합계** | | **735** | **35** | **31** |

| 지표 | grep | 스캔 | 도달성 후 |
|---|---|---|---|
| 검토할 위치 | 735 | 35 | 31 |
| 알려진 tp·hold 포함 | 1 | 1 | 1 |
| 확인된 tp·hold 비율 (grep) | 0.14% | - | - |
| 확정 tp Precision | 정할 수 없음 | 0.0% (0/35) | 0.0% (0/31) |
| tp·hold 포함 상한 | 정할 수 없음 | 2.9% (1/35) | 3.2% (1/31) |
| grep 대비 검토 부담 감소 | - | 95.2% | 95.8% |

- grep 결과는 대부분 라벨이 없어서 Precision 을 정할 수 없습니다. 0.14% 는 지금까지 확인된 tp·hold 의 비율이고, 미검토 위치에서 tp 가 더 나오면 올라갑니다 (#71 리뷰).
- 스캔·도달성 후 후보는 모두 라벨이 있어 확정 tp 기준 Precision 과 hold 를 포함한 상한을 나눠 적습니다.
- 검토할 위치가 735곳에서 31곳으로 줄었고, 알려진 tp·hold 1건은 모든 단계에 남았습니다 (#83 최종 판정 전 기준으로는 2건 모두 남음).
- 감소의 대부분은 범용 이름(`create` 642곳, `readParcelableArray` 51곳)에서 나옵니다. 규칙이 Guard·조건·인자 형태까지 보기 때문입니다.
- CVE-2023-40094 는 grep 33곳에 스캔 후보 31건으로 거의 줄지 않았습니다. `forAllDisplays` 호출 대부분이 권한 검사 없는 시스템 내부 코드라 규칙에 그대로 걸리기 때문이며, 도달성 필터가 여기서 4건을 더 뺐습니다 (시스템 내부 전용 3, 호출자 쪽 보호 1).

## 한계
- grep 결과에서 도구가 버린 700곳은 사람이 검토하지 않았습니다. 그 안에 tp 가 있으면 도구의 미탐입니다 (재현율은 이 비교로 알 수 없음).
- 같은 줄에 이름이 두 번 나오면 grep 은 1곳으로 셉니다.
- grep 키워드를 우리 규칙의 `key_names`(Sink API 이름)에서 뽑았기 때문에, 감소율은 구조적으로 크게 나옵니다. 규칙은 같은 이름에 Guard·조건·인자 형태를 더 보는 방식이라 후보가 grep 결과보다 많아지기 어렵습니다. 그래서 이 감소율은 "이름만 찾는 방법보다 검토 부담이 얼마나 줄었나"이지, 다른 도구와의 성능 비교가 아닙니다 (#80 지적 5).
