# 유형 커버리지 (1주차 A #37 → 2주차 A #40)

기준일 2026-12-09. 모든 커밋은 AOSP 미러에서 diff 를 직접 열어 확인했다. 상세는 [cve_inventory.json](cve_inventory.json), 제외 사례는 [excluded_cases.json](excluded_cases.json).

- **수동 분류** = A 가 diff 를 보고 붙인 값
- **분류기** = B 추출기(`aosp1day extract`). 1주차는 PR #35 브랜치 `637af28`(테스트 포함 입력), 2주차는 main `ad7547c`(#48·#51 반영)로 다시 돌린 뒤, #57 Q2 합의에 따라 **테스트 파일을 뺀 입력**으로 main `edd3b33` 에서 한 번 더 돌렸다. 입력 원본은 같은 커밋 해시의 AOSP 미러 파일이다 (READY 5건은 `sources/` 와 바이트 동일 확인).
- **상태 기준 (#44 리뷰):** ① 수동 분류와 분류기 결과가 다르면 팀이 확정할 때까지 `NEEDS_WORK` ② `READY` 는 `sources/<CVE>/` 에 전·후 소스가 있어야 함

## 2주차에 바뀐 것

- **CVE-2025-0086 → READY.** main 분류기 결과가 OTHER → PRECONDITION_ADDITION 으로 바뀌어 수동 분류와 일치(#48 메서드 구분 수정 효과)했고, `sources/CVE-2025-0086/` 을 추가해 상태 기준 ①② 를 모두 충족했다. 나머지 14건의 분류기 결과는 1주차와 같다.
- **READY 건 수동 정답 위치 추가** (`manual_answer`, #40 A "패치·소스 메타데이터 보완 (수동 정답 위치: 파일·메서드·줄)"): `baselines/ground_truth.json` 에 정답이 없던 CVE-2023-40094·40111·40109·2025-0086 의 변경 메서드 범위, 추가된 Guard·조건·교체 API 줄, 탐지 위치(패치 전 탐지·패치 후 미탐지 줄)를 `ground_truth.json` 과 같은 형식으로 적었다. 기준선 2건은 `ground_truth.json` 을 가리킨다. 대표 회귀 세트 5건 모두 C 검증기 탐지 위치와 수동 정답이 같은 것을 `tests/test_dataset.py` 로 확인한다.
- **READY 건에 공지 메타데이터 추가** (`advisory`): 공지일·컴포넌트·유형·심각도·대상 AOSP 버전·Bug ID. ASB 공지 표와 OSV 를 교차 확인했다.
- **NEEDS_WORK·HISTORICAL 건에 보류 사유 코드 추가** (`hold_reasons`, 코드 정의는 `hold_reason_codes`).
- **CVE-2024-0037 공지 시점 불일치 발견** (아래 메모).
- **#57 논의 반영 (12/5):** CVE-2023-45777 수동 분류 → PRECONDITION_ADDITION(분류 일치), 분류기 입력에서 테스트 파일 제외(CVE-2025-48549 분류 일치), CVE-2023-21244·21113 대표 커밋 확정, CVE-2024-0037 회고 기준(`retro_cutoff_*`) 기록. 분류는 확정됐지만 소스가 없는 OTHER 2건은 `NEEDS_FETCH`. CVE-2024-31318 은 12/9 ③ 합의로 `UNSUPPORTED_FORM`(아래).

## 15건 상태 (2주차)

| CVE | 수동 분류 | 분류기 1주차 (테스트 포함) | 분류기 2주차 (main `edd3b33`, 테스트 제외) | 상태 | 보류 사유 |
| --- | --- | --- | --- | --- | --- |
| CVE-2023-40105 | GUARD_ADDITION | GUARD_ADDITION | GUARD_ADDITION | **READY** | - |
| CVE-2024-0037 | GUARD_ADDITION | GUARD_ADDITION | GUARD_ADDITION | **READY** | - |
| CVE-2023-40094 | GUARD_ADDITION | GUARD_ADDITION | GUARD_ADDITION | **READY** | - |
| CVE-2023-40111 | PRECONDITION_ADDITION | PRECONDITION_ADDITION | PRECONDITION_ADDITION | **READY** | - |
| CVE-2025-0086 | PRECONDITION_ADDITION | OTHER | **PRECONDITION_ADDITION** | **READY** (2주차) | - |
| CVE-2023-40109 | API_REPLACEMENT | API_REPLACEMENT | API_REPLACEMENT | **READY** | - |
| CVE-2024-31318 | API_REPLACEMENT | OTHER | OTHER | NEEDS_WORK | UNSUPPORTED_FORM |
| CVE-2023-45777 | **PRECONDITION_ADDITION** (#57, 이전 OTHER) | PRECONDITION_ADDITION | PRECONDITION_ADDITION | NEEDS_WORK | EXTRA_COMMIT_UNCHECKED |
| CVE-2025-48549 | OTHER | API_REPLACEMENT | **OTHER** | NEEDS_WORK | NEEDS_FETCH |
| CVE-2024-49740 | PRECONDITION_ADDITION | PRECONDITION_ADDITION | PRECONDITION_ADDITION | NEEDS_WORK | MULTI_REPO |
| CVE-2023-21113 | OTHER | OTHER | OTHER | NEEDS_WORK | MULTI_REPO |
| CVE-2023-21244 | OTHER | OTHER | OTHER | NEEDS_WORK | NEEDS_FETCH |
| CVE-2022-20448 | GUARD_ADDITION | OTHER | OTHER | HISTORICAL | OUT_OF_RANGE |
| CVE-2021-0922 | OTHER | API_REPLACEMENT | API_REPLACEMENT | HISTORICAL | OUT_OF_RANGE |
| CVE-2021-0327 | OTHER | OTHER | OTHER | HISTORICAL | OUT_OF_RANGE |

테스트 파일이 있는 3건 중 테스트를 빼서 결과가 달라진 것은 CVE-2025-48549 뿐이다(포함 API_REPLACEMENT → 제외 OTHER). CVE-2023-21244·CVE-2022-20448 은 같다. CVE-2025-48549 의 커밋별 결과는 `acbd37d2` OTHER, `00344da6` OTHER(테스트 포함 시 API_REPLACEMENT), `20e363e2` OTHER 다.

## 패치 유형별 대표 사례

| 패치 유형 | READY | NEEDS_WORK |
| --- | --- | --- |
| `GUARD_ADDITION` | CVE-2023-40105, CVE-2024-0037, CVE-2023-40094 | - |
| `PRECONDITION_ADDITION` | CVE-2023-40111, CVE-2025-0086 | CVE-2024-49740 (다중 저장소), CVE-2023-45777 (추가 커밋 미확인) |
| `API_REPLACEMENT` | CVE-2023-40109 | CVE-2024-31318 (분류기 미지원 형태, #50) |
| `OTHER` | - | CVE-2023-21113, CVE-2023-21244, CVE-2025-48549 |

수동 분류 기준이다. `OTHER` 는 맞는 템플릿이 없다.

## READY 수동 정답 위치 (`manual_answer`)

줄 번호는 `sources/<CVE>/{before,after}/` 원본 기준이고, 메서드 범위는 앞 주석·어노테이션을 포함한다 (`ground_truth.json` 과 같은 기준).

| CVE | 파일 · 메서드 | 메서드 범위 (전 / 후) | 추가·교체된 코드 | 탐지 위치 (패치 전 탐지 / 패치 후 미탐지) | C 검증기와 비교 |
| --- | --- | --- | --- | --- | --- |
| CVE-2023-40105 | `ground_truth.json` | | | 12943 / 12962 | 일치 |
| CVE-2024-0037 | `ground_truth.json` | | | 88·449 / 86·450 | 일치 |
| CVE-2023-40094 | `ActivityTaskManagerService.java` `keyguardGoingAway(int)` | 3395~3413 / 3396~3415 | 후 3398 `enforceCallingPermission(CONTROL_KEYGUARD, …)` | 3406 / 3408 (`forAllDisplays`) | 일치 |
| CVE-2023-40111 | `MediaSessionRecord.java` `SessionStub.setMediaButtonReceiver(PendingIntent)` | 1057~1071 / 1057~1079 | 후 1066 `if (pi != null && pi.isActivity()) return` | 1066 / 1074 (`MediaButtonReceiverHolder.create`) | 일치 |
| CVE-2023-40109 | `UsbConfiguration.java` `createFromParcel(Parcel)` | 170~179 / 170~180 | 전 175 1인자 → 후 175~176 2인자 `readParcelableArray` | 175 / 175 | 일치 |
| CVE-2025-0086 | `AccountManagerService.java` `getAuthToken` 안 익명 `Session.onResult(Bundle)` | 3166~3239 / 3166~3245 | 후 3193 `if (!type.equals(mAccountType)) { onError; return; }` | 비워 둠 (회귀 세트 밖, Q1) | - |

- CVE-2023-40094 는 `IActivityTaskManager.aidl` 에 `@RequiresPermission(CONTROL_KEYGUARD)` 표시도 추가됐지만 강제력이 없어 Guard 로 세지 않았다.
- CVE-2023-40111 은 앱 쪽 `MediaSession.setMediaButtonReceiver` 도 바뀌었지만 Javadoc·예외 처리 변경(`pattern_type: OTHER`)이라 탐지 위치가 아니다.
- 필드 이름은 `ground_truth.json` 의 `manual` 을 따르고, 검사 추가형·API 교체형의 `added_conditions`·`replaced_calls` 는 추출기 출력과 같은 이름을 썼다. 변경 메서드 범위·상태·유형은 main 추출기 결과와도 같다.
- `ground_truth.json` 과 같이 팀 합의 전 초안이다 (#40 "기준선 정답 합의").
- 이전까지 수동 정답 데이터로 기록돼 테스트로 비교한 것은 `ground_truth.json` 의 기준선 2건(C 테스트 `test_baseline_detection_locations_match_ground_truth`)뿐이었다. CVE-2023-40094·40111 의 패치 전 탐지 줄(3406·1066)은 #49 리뷰 댓글에서 원본으로 확인했지만 정답 데이터로는 없었다.

## READY 공지 정보 (`advisory`)

값은 ASB 공지 표 기준이다 (대상 버전은 "Updated AOSP versions"). OSV(`ASB-A-<bug>`) 와 대조하면 Bug·공지일·대상 버전이 같고, OSV 는 여기에 `-next` 브랜치(14-next·15-next)를 더 적는다. 유형·심각도는 ASB 표에만 있다.

| CVE | 공지 | 컴포넌트 | 유형 | 심각도 | 대상 AOSP 버전 | Bug |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2023-40105 | 2023-11-01 | Framework | ID | High | 11, 12, 12L, 13, 14 | A-289549315 |
| CVE-2023-40109 | 2023-11-01 | Framework | EoP | High | 11, 12, 12L, 13, 14 | A-291299076 |
| CVE-2023-40111 | 2023-11-01 | Framework | EoP | High | 14 | A-272024837 |
| CVE-2023-40094 | 2023-12-01 | Framework | EoP | High | 11, 12, 12L, 13, 14 | A-288896339 |
| CVE-2025-0086 | 2025-03-01 | Framework | ID | High | 12, 12L, 13, 14, 15 | A-364269936 |
| CVE-2024-0037 | 2025-02-01 (ASB 표) / 2024-02-01 (NVD) | Framework | ID | High | 12, 12L, 13, 14, 15 | A-292104015 |

## 보류·제외 사례 (2주차 최소 완료선 "지원 불가·보류 CVE와 사유를 결과에 포함", 평가 항목 "처리하지 못한 CVE와 실패 사유")

| CVE | 상태 | 사유 | 내용 |
| --- | --- | --- | --- |
| CVE-2024-31318 | NEEDS_WORK | UNSUPPORTED_FORM | 호출 교체가 아니라 오버라이드 메서드 교체(`onShellCommand` → `handleShellCommand`). 수동 분류 API_REPLACEMENT 유지, 분류기(OTHER)가 아직 지원하지 않는 형태로 기록 (`unsupported_form: OVERRIDE_METHOD_REPLACEMENT`, `tracking_issue: #50`, #57 ③ 합의) |
| CVE-2023-45777 | NEEDS_WORK | EXTRA_COMMIT_UNCHECKED | 타입 지정 호출 → 비지정 + 정확한 클래스 비교 추가. #57 Q2 로 PRECONDITION_ADDITION 확정. 추가 커밋 `f4644b55` 미확인 |
| CVE-2025-48549 | NEEDS_WORK | NEEDS_FETCH | Java 커밋 3개 합친 패치. 테스트 제외로 분류 일치(OTHER). 소스 미확보, 받을 범위(커밋 3개)도 그때 정함 |
| CVE-2024-49740 | NEEDS_WORK | MULTI_REPO | `packages/services/Telephony` 커밋 `b1ab472f` 미확인 |
| CVE-2023-21113 | NEEDS_WORK | MULTI_REPO | 커밋이 build/soong · frameworks/base · prebuilts 에 걸침. 대표 커밋은 #57 Q3 로 CVE 레코드 `17dd1124` 확정 (Notion `922e52bc` 는 같은 버그의 다른 구현) |
| CVE-2023-21244 | NEEDS_WORK | NEEDS_FETCH | 대표 커밋은 #57 Q3 로 재적용본 `5a3d0c13` 확정 (최초 수정 `3a448067` 은 원본 `43b17113` 의 cherry-pick, revert `20aedba4` 는 `43b17113` 를 되돌림). 소스 미확보 |
| CVE-2022-20448 | HISTORICAL | OUT_OF_RANGE | 2022-11 공지. 수동 GUARD / 분류기 OTHER (상태에는 영향 없음) |
| CVE-2021-0922 | HISTORICAL | OUT_OF_RANGE | 2021-11 공지. 수동 OTHER / 분류기 API_REPLACEMENT (상태에는 영향 없음) |
| CVE-2021-0327 | HISTORICAL | OUT_OF_RANGE | 2021-02 공지 |
| CVE-2023-40091 | EXCLUDED | NATIVE_CODE | `IncidentService.cpp` (C++) |
| CVE-2025-48549 (frameworks/av 2개) | EXCLUDED (부분) | NATIVE_CODE | frameworks/av 커밋 2개만 제외, Java 커밋 3개는 위 NEEDS_WORK |
| CVE-2023-21029 | EXCLUDED | NO_PUBLIC_COMMIT | Pixel 공지뿐, 공개 AOSP 커밋 없음 |

## 지표

| 지표 | 1주차 | 2주차 | 비고 |
| --- | --- | --- | --- |
| 분류 커버리지 | 3/3 | 3/3 | 대표 사례(READY) 확보 유형 수 ÷ 3 |
| 소스 확보 커버리지 | 3/3 | 3/3 | READY 사례의 전·후 소스까지 확보한 유형 수 ÷ 3 |
| 사용 가능 CVE 비율 | 5/17 (29%) | 6/17 (35%) | 조사 CVE 17건(중복 제외). Notion 10건만: 2/10 → 3/10 |
| 제외 사유 분포 | NATIVE_CODE 2 · NO_PUBLIC_COMMIT 1 | 같음 | CVE-2025-48549 는 frameworks/av 커밋 2개만 부분 제외 |
| 보류 사유 분포 | - | UNSUPPORTED_FORM 1 · MULTI_REPO 2 · NEEDS_FETCH 2 · EXTRA_COMMIT_UNCHECKED 1 · OUT_OF_RANGE 3 | NEEDS_WORK 6건·HISTORICAL 3건, 지금은 한 건에 사유 1개 |
| 수동 분류 vs 분류기 일치 | 9/15 | 12/15 | 불일치 3건: NEEDS_WORK 1건(CVE-2024-31318, 분류기 미지원 형태), HISTORICAL 2건 |

## 팀 결정

**#57 에서 정한 것 (12/5·12/9 반영)**

| 질문 | 결정 |
| --- | --- |
| Q1 | CVE-2025-0086 은 READY 데이터로만 쓰고, 대표 회귀 세트는 5건 유지 |
| Q2 | CVE-2023-45777 수동 분류 → PRECONDITION_ADDITION · 분류기 입력에서 테스트 파일 제외 · HISTORICAL 2건은 불일치 기록만 유지 |
| Q3 | CVE-2023-21244 `5a3d0c13`, CVE-2023-21113 `17dd1124` |
| Q4 | CVE-2024-0037 의 ASB·NVD 날짜는 그대로 두고, 회고 기준을 커밋 반영일(`retro_cutoff_at`)로 따로 기록 (아래 메모) |
| Q5 | 수동 정답 위치는 `manual_answer` 에 유지, `ground_truth.json` 통합은 #40 기준선 합의 때 |
| CVE-2024-31318 (12/9) | ③: 수동 분류 API_REPLACEMENT 유지, 보류 사유 `UNSUPPORTED_FORM` + 세부값 `manual_pattern_type`·`unsupported_form: OVERRIDE_METHOD_REPLACEMENT`·`tracking_issue: #50` (현아 제안, 나연 동의). #50 반영 후 재분류·회귀 검증 |

**남은 것** (`cve_inventory.json` 의 `pending`)

1. `NEEDS_FETCH` 2건처럼 템플릿이 없는 OTHER 건의 소스 확보·READY 기준 - 예외 처리를 다룰 때 함께 정함 (`docs/final-demo.md` §2 범위 밖·예외 처리)
2. 수동 정답 위치의 `ground_truth.json` 통합 - #40 기준선 정답 합의 때

## 메모

- **CVE-2024-0037 공지 시점 불일치 (2주차 확인):** CVE 레코드(NVD)는 2024-02-01 공지와 커밋 `55fc00a0`(2023-12-06 UTC 커밋)을 참조하지만, ASB 2024-02-01 공지 표(Framework)에는 이 CVE 가 없다. ASB 2025-02-01 공지 Framework 표와 OSV(`ASB-A-292104015`)에는 있고, OSV 참조 커밋 `2d1d69e1` 은 `55fc00a0` 와 Change-Id(`I48879174…`)가 같은 다른 브랜치 커밋이다(2024-12-12 UTC 커밋, `SaveUi.java` 변경 없음). 같은 커밋의 다른 Bug `A-286235483` 은 CVE-2023-40122(ASB 2025-02-01)다. 대표 회고 검증은 "CVE-2024-0037(2024-02)로 규칙 생성 → 이후 고쳐진 3곳"인데, 회고 대상 CVE-2024-43082 는 OSV 기준 2024-11-01 공지라 2025-02 를 기준으로 하면 0037 보다 먼저 공개된다. 인벤토리 `bulletin` 은 1주차 값(2024-02)을 그대로 두고 `advisory` 에 두 값을 모두 기록했다. #57 Q4 합의(③)에 따라 회고 기준은 `advisory.retro_cutoff_at` = `55fc00a0` 커밋 반영일 2023-12-06T22:44:03Z 로 따로 기록했다. 작성일(2023-09-12)이 아니라 반영일을 쓴 이유: 회고 대상 CVE-2024-0053 커밋 `74b03835` 는 작성일 2023-07-17·반영일 2024-01-11 이라, 작성일 기준이면 0053 이 0037 보다 앞선다. `patch_public_at` 은 CVE 레코드가 참조한 공지 2024-02-01 이고, AOSP 실제 공개일을 직접 확인한 자료는 없다.
- **CVE-2025-48549 (11/28 #44 리뷰 반영):** CVE 레코드 커밋 5개 중 frameworks/av 2개(C++)만 제외하고, frameworks/base Java 커밋 3개(`acbd37d2`·`00344da6`·`20e363e2`)를 따로 분류했다. 수동 분류는 세 커밋 모두 OTHER.
- **CVE-2023-40094·40105 커밋 불일치는 문제 아님:** Notion 커밋과 CVE 레코드 커밋이 같은 Change-Id 로 묶이는 브랜치별 커밋이다 (design v2.4 L6 `group_by_change_id` 대상).
- **CVE-2023-40109** 의 부모 커밋은 기준선 CVE-2023-40105 패치 커밋(`935eb5ed`)이다.
- **CVE-2023-40111** 은 커밋에 Bug 가 2개(A-272737196, A-272024837)인데 ASB 표와 OSV 는 A-272024837 이다.
