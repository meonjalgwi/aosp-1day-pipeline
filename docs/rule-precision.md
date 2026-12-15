# 규칙 정밀도 개선 (2026-12-12)

공개 패치 하나로 만든 규칙이 "이름만 같은 무관한 호출"까지 잡는 문제(오탐 과다, validate-rule WARN)를 줄이기 위한 조건 네 가지와 전후 측정 결과. 후보 위치는 적지 않는다 (docs/limitations.md L5).

## 추가한 조건 (aosp1day/ruleengine)

| 번호 | 조건 | 내용 |
|---|---|---|
| 1 | receiver 타입 | 원본 호출 receiver 의 정적 타입(M2 `receiver_type`)을 규칙에 기록. 다른 위치는 같은 타입·하위 타입·같은 서비스 계층(IFoo / FooInternal / FooService / FooImpl)일 때만 후보. 타입을 모르면 남긴다 (놓침 방지). List·Map 같은 범용 컨테이너와 Context·ContentResolver·Handler 같은 만능 객체는 변수 이름도 같이 비교 |
| 2 | 오버로드 | perm_guard 가 원본 지점 밖에서 이름만 보던 것을 인자 수·타입까지 비교 |
| 3 | 값 출처 (간단판) | 원본 sink 인자가 메서드 입력(파라미터, Binder.getCallingUid 등)에서 왔으면 다른 위치도 그럴 때만 후보. 변수 이름이 아니라 출처로 비교 (지역 변수 대입 2단계까지) |
| 4 | 위치 조건 | `super.x()` 타깃은 감싸는 클래스의 부모 타입으로 비교 (예: 생명주기 메서드 규칙) |
| 5 | 생성된 권한 검사 | `@EnforcePermission` 이 만드는 `<메서드>_enforcePermission()` 을 검사로 인정 |

## 측정 (Android 17 android17-qpr2-release @ 008444ab)

같은 입력(보안 공지 2023-01~2025-12 Framework 패턴 125개)으로 수정 전·후를 측정.

| 지표 | 수정 전 | 수정 후 |
|---|---|---|
| 차분 검증 PASS / WARN / FAIL | 31 / 16 / 38 | **37 / 10** / 38 |
| 엄격 기준 스캔에 쓰인 규칙 | 15 | 18 |
| Android 17 후보 | 181 | **135** |
| 변종 심기 63건: 탐지 / 놓침 / 오탐 / 정상 통과 | 32 / 11 / 8 / 12 | 32 / 11 / **5** / 15 |
| 기존 tp 1·hold 1 (#83 최종: hold 1·fp 1) | 탐지 | 탐지 (유지) |
| LineageOS 회고 사례(lineage-sdk, CVE-2023-40109 규칙): 수정 전 탐지 / 수정 후 사라짐 | 예 / 예 | 예 / 예 (유지) |
| LineageOS 회고 사례 엄격 기준 후보 수 (수정 전 / 수정 후 코드) | 1 / 0 | 1 / 0 |
| LineageOS 자체 코드 넓은 기준(WARN 포함, 노이즈 예산 끔) 후보 (수정 전 / 수정 후 코드) | 98 / 97 | **3 / 2** |

- WARN → PASS: CVE-2023-21266, CVE-2024-0046, CVE-2024-31319, CVE-2025-22416, CVE-2025-26422, CVE-2025-26428
- 변종 심기 오탐 감소 3건은 모두 "이름만 같은 다른 오버로드"(N1). 남은 오탐 5건은 모두 "호출자가 검사"(C2, 메서드 하나만 보는 한계)
- 놓침은 늘지 않음. 개발 중 한 번 늘었던 6건(CVE-2023-40105)은 Android 17 에서 같은 API 가 IBackupManager → BackupManagerInternal 로 옮겨 간 탓 → 서비스 계층 이름 묶기로 해결
- 사라진 Android 17 후보 중 기존 라벨이 있는 것은 fp (INTERPROCEDURAL_GUARD) 였음

## 새로 나온 Android 17 후보 검토
- 수정 후 새로 나온 후보 11건을 코드로 확인: 모두 fp
  - dump 4건(CVE-2025-26422): 검사가 PriorityDumper(doDump·dumpCritical) 안에 있거나 바로 위 조건에 있음
  - killBackgroundProcesses 1건(CVE-2023-21266): 원 패치 위치. Android 17 에 같은 수정이 다른 모양으로 들어가 있음
  - LockTask 1건(CVE-2025-26428): 같은 뜻의 조건(이미 잠김 여부)이 앞에 있고 시스템 내부 경로
  - filterEquals 2건(CVE-2024-49724): 시스템 내부 Intent 비교, 패치가 막은 하위 클래스 문제와 무관
  - sendOrderedBroadcastAsUser 3건(CVE-2025-48614): Context 타입 비교가 만든 오탐 → Context 를 만능 객체로 분류해 제거 (후보 139 → 136, 규칙은 PASS 유지)

## LineageOS 적용 (lineage-24.0 @ 2b6dce09, Android 17 기반)
- frameworks_base 포크: 후보 129건. 원본 Android 17 과 같은 위치 112, 포크에만 7. 포크에만 있는 7건은 모두 원본에도 있는 메서드로 Lineage 가 기반한 Android 17 빌드와의 버전 차이 (Lineage 고유 코드 아님), 유형은 원본에서 fp 로 본 것과 같음
- lineage-sdk(Lineage 고유 코드 전체): 24.0 최신 0건 (수정 전 규칙으로는 노이즈 95건). 지원이 끝난 옛 브랜치 결과는 비공개 문서에만 둠 (L5)
- GrapheneOS 17-qpr2 @ db7d7a29 (Android 17 기반): 후보 137건. 원본과 같은 위치 125, 포크에만 2 (GrapheneOS 가 직접 바꾼 앱 프로세스 쪽 코드, sendIntent 규칙 2개가 같은 줄을 잡음, fp 유형). 원본에만 있는 후보 0
- CVE-2024-0038 원 패치 위치는 Android 17·Lineage 모두 @EnforcePermission 으로 바뀌어 오탐 → 5번 조건으로 제거

## 2차 개선 (2026-12-12 오후)

| 번호 | 내용 |
|---|---|
| 6 | 검사 래퍼: sink 앞에서 부른 같은 파일 helper 안에 검사가 있으면 검사로 인정 (원본 지점 밖) |
| 7 | 역직렬화 API 묶음: Parcel·Bundle·Intent 의 타입 없는 읽기 하나를 고친 패치면 형제 API 도 같은 실수로 봄. Parcel 은 Parcelable 읽기 4개만, Parcel 을 푸는 메서드 안에서만 (readValue·readMap 등은 노이즈가 커서 뺌) |
| 8 | 논리 필터 `filter-candidates` (M3 뒤): 중복, 진입점 없음, 모든 경로 보호, 낡은 규칙(이후 플랫폼 완화), 시스템 전용 진입점(시스템 UID 비교 후 중단·signature/privileged 권한·enforceCallerIsSystem 류). unknown 은 빼지 않음 |
| 9 | 확장 스캔 범위 (선택, `AOSP1DAY_SCOPE=extended`): apex 서비스·framework, media, SystemUI, WM Shell, SettingsProvider, SettingsLib |

| 지표 | 1차 후 | 2차 후 |
|---|---|---|
| Android 17 스캔 후보 (기본 범위) | 135 | 141 (묶음 규칙 +6) |
| 논리 필터 뒤 (기본 범위) | - | 82 |
| 확장 범위 포함 스캔 / 필터 뒤 | - | 156 / 96 |
| 라벨된 대표 35건 필터 뒤 (tp·hold 유지) | 31 (기존 M3 제외 뒤) | 27 |
| 변종 심기 63건: 탐지 / 놓침 / 오탐 | 32 / 11 / 5 | 32 / 11 / 5 |
| LineageOS 회고 사례: 수정 커밋이 고친 곳 중 탐지 | 1 / 3 | 3 / 3 (수정 후 0) |

- 논리 필터가 뺀 이유 (기본 범위 141건): 중복 25, 진입점 없음 20, 낡은 규칙 14, 시스템 전용 진입점 10, 모든 경로 보호 1
- 라벨 35건에서 시스템 전용 진입점으로 빠진 2건은 모두 fp. tp·hold 는 남음
- 패턴 재추출(테스트 파일 제외)로 FAIL·ERROR 78개를 살리려 했으나 PASS 증가 0 → 되돌림. ERROR 40 = 사전 조건에 함수 호출이 없음 28(순수 비교 조건), 사전에 없는 검사 12

## 회고 실험: 구글보다 먼저 찾았을 변종 (AOSP 자체)
- 공지 패치 238개의 수정 전·후 파일에 최종 규칙을 돌려, 앞선 CVE 규칙이 나중 CVE 가 고친 메서드를 수정 전에만 잡는지 확인 (같은 수정의 다른 브랜치 반영, 규칙 자신의 패치 위치는 제외)
- 결과 1건: CVE-2023-21081(2023-04 공지) 규칙이 CVE-2023-40079(2023-12 공지)의 수정 전 코드에서 그 CVE 가 고친 메서드를 잡음. 같은 실수(BAL 옵션 없이 PendingIntent 전송)를 구글은 8개월 뒤 다른 서비스에서 따로 고쳤다 (둘 다 공개·수정된 버그)
- 한계: 패치가 바꾼 파일만 보므로, 나중 CVE 가 다른 파일만 고친 경우는 보지 못함

## 남은 한계
- 호출자가 검사하는 경우(C2), 검사 결과 무시·한쪽 분기, 다른 API 로 같은 실수는 그대로
- 타입을 모르는 receiver(메서드 체인 등)는 남기므로 그런 오탐은 남음
- WARN 10개는 여전히 스캔에서 제외
