# Vanir 대비 비교 (L7)

[docs/limitations.md](../../docs/limitations.md) L7 의 "제안서 베이스라인 비교(Vanir)"를 대표 CVE 5건으로 실행한 결과입니다.
숫자는 모두 [`result.json`](result.json) 에 출처 파일·필드와 함께 있습니다. Vanir 원본 보고서(json·html)는 `output/vanir/` 에만 두고 커밋하지 않습니다 (L5).

## 무엇을 비교하는가
- **Vanir**: 알려진 보안 패치의 시그니처(패치 전 코드의 해시)로, 대상 코드에 그 패치가 **빠져 있는지** 찾는 도구 ([google/vanir](https://github.com/google/vanir)).
- **우리 도구 (M6 스캔)**: 패치에서 뽑은 결함 구조(규칙)로, 같은 결함이 **다른 위치**에 남았는지 찾는 도구.
- 두 도구는 측정 대상이 다릅니다. 이 비교는 같은 입력(대표 CVE 5건)·같은 대상(android17@008444ab)에서 각 도구가 무엇을 내는지 나란히 놓은 것입니다.

## 측정 조건
- 대상: android17-qpr2-release@008444ab4b0b (`platform/frameworks/base`), `scripts/fetch_aosp_target.sh` 의 sparse checkout(`services`, `core/java`)
- Vanir: commit `493630b2df32`, Bazel 9.0.0 (`.bazeliskrc`, Bazelisk v1.31.0), `bazel build //:detector_runner`
- 시그니처: OSV 의 Android 항목 5건을 그대로 사용 (버전 항목을 고르지 않음). Vanir 시그니처는 `affected[].ecosystem_specific.vanir_signatures` 에 있습니다.

  | CVE | OSV ID | 시그니처 (Line/Function) | 시그니처가 있는 버전 | 대상 파일 |
  |---|---|---|---|---|
  | CVE-2023-40094 | ASB-A-288896339 | 12 (6/6) | 11 · 12 · 12L · 13 · 14 · 14-next | `services/core/java/com/android/server/wm/ActivityTaskManagerService.java` |
  | CVE-2023-40105 | ASB-A-289549315 | 12 (6/6) | 11 · 12 · 12L · 13 · 14 · 14-next | `services/core/java/com/android/server/am/ActivityManagerService.java` |
  | CVE-2023-40109 | ASB-A-291299076 | 12 (6/6) | 11 · 12 · 12L · 13 · 14 · 14-next | `core/java/android/hardware/usb/UsbConfiguration.java` |
  | CVE-2023-40111 | ASB-A-272024837 | 8 (4/4) | 14 · 14-next | `media/java/android/media/session/MediaSession.java`, `services/core/java/com/android/server/media/MediaSessionRecord.java` |
  | CVE-2024-0037 | ASB-A-292104015 | 62 (31/31) | 12 · 12L · 13 · 14 · 15 · 15-next | autofill `Helper.java`, `ui/SaveUi.java`, `ui/RemoteInlineSuggestionViewConnector.java`, `ui/DialogFillUi.java`, `ui/FillUi.java` |

  - OSV 항목 `modified` 는 5건 모두 `2026-12-11T16:29:06Z`. 파일 sha256 은 `result.json` `reproduction.signatures`.
  - OSV API 응답은 객체 1개인데, Vanir `--vulnerability_file_name` 은 OSV 항목의 **리스트**를 받습니다 (`vanir/vulnerability_manager.py` `generate_from_file`). 그래서 `[응답]` 으로만 감쌌고, 감싼 리스트의 `[0]` 이 원본과 같은지 확인했습니다.
- 실행 5가지 (모두 `package_scanner Android platform/frameworks/base`, 시그니처 5개 파일을 `--vulnerability_file_name` 으로 반복)

  | 실행 | 대상 선택 | 대상 폴더 | 무엇을 보는가 |
  |---|---|---|---|
  | C_before | `exact_path_match` | `sources/<CVE>/before/*.java` 복사본 | 대조군: 패치 전 파일을 Vanir 가 잡는지 |
  | C_after | `exact_path_match` | `sources/<CVE>/after/*.java` 복사본 | 대조군: 패치 후 파일은 잡지 않는지 |
  | A | `exact_path_match` | `aosp/frameworks/base` | 원래 패치 위치(시그니처 대상 파일 경로)에 패치 전 코드가 있는지 |
  | B | `all_files` | `aosp/frameworks/base` (작업 폴더 전체) | 다른 위치 매칭 — 우리 도구 범위를 포함하는 더 넓은 범위, 참고 |
  | **B2** | `all_files` | 우리 규칙 5개의 스캔 범위를 모두 포함하는 7724개 파일 복사본 | 다른 위치 매칭 — **주 비교** |

  - B2 파일 목록은 `aosp1day/ruleengine/scanner.py` `scan_files` 와 같게 만들었습니다: `Path.glob` + `_TEST_DIR`(`(^|/)(tests?|testing|mock\w*)/`) 제외. `services/*/java/com/android/server/**/*.java` 3833 + `core/java/android/**/*.java` 3891 = 7724 (`candidates.json` `rule.files_in_scope` 3833·7724 와 같음).
- 실행 명령 (`$VANIR` = Vanir clone, `$REPO` = 이 저장소, 원문은 `output/vanir/*_cmd.txt`)

  ```bash
  SIGS="--vulnerability_file_name=$REPO/output/vanir/sigs_list/ASB-A-288896339.json \
        --vulnerability_file_name=$REPO/output/vanir/sigs_list/ASB-A-289549315.json \
        --vulnerability_file_name=$REPO/output/vanir/sigs_list/ASB-A-291299076.json \
        --vulnerability_file_name=$REPO/output/vanir/sigs_list/ASB-A-272024837.json \
        --vulnerability_file_name=$REPO/output/vanir/sigs_list/ASB-A-292104015.json"
  RUN="$VANIR/bazel-bin/detector_runner"
  # A
  $RUN --target_selection_strategy=exact_path_match $SIGS --report_file_name_prefix=$REPO/output/vanir/A_exact_path_match \
       package_scanner Android platform/frameworks/base $REPO/aosp/frameworks/base
  # B
  $RUN --target_selection_strategy=all_files $SIGS --report_file_name_prefix=$REPO/output/vanir/B_all_files \
       package_scanner Android platform/frameworks/base $REPO/aosp/frameworks/base
  # B2
  $RUN --target_selection_strategy=all_files $SIGS --report_file_name_prefix=$REPO/output/vanir/B2_all_files \
       package_scanner Android platform/frameworks/base $REPO/output/vanir/scope_ours
  # C_before / C_after
  $RUN --target_selection_strategy=exact_path_match $SIGS --report_file_name_prefix=$REPO/output/vanir/C_before \
       package_scanner Android platform/frameworks/base $REPO/output/vanir/ctrl_before
  $RUN --target_selection_strategy=exact_path_match $SIGS --report_file_name_prefix=$REPO/output/vanir/C_after \
       package_scanner Android platform/frameworks/base $REPO/output/vanir/ctrl_after
  ```
- `result.json` 은 `scripts/eval_vanir.py` 로 `output/vanir/` 에서 만든다.
- 원본 파일의 SHA-256 은 [`manifest.sha256`](manifest.sha256) (`output/vanir/` 기준)

## 결과

### 실행별 (Vanir)

| 실행 | 스캔 파일 | 걸린 시간 | covered_cves | missing_patches | 파싱 경고 (구문 오류 / no hash) |
|---|---|---|---|---|---|
| C_before | 8 | 14초 | 5건 | **4건** | 0 / 0 |
| C_after | 8 | 9초 | 5건 | 0 | 0 / 0 |
| A | 9 | 10초 | 5건 | 0 | 0 / 0 |
| B | 11324 | 159초 | 5건 | 0 | 8 / 1 |
| **B2** | **7724** | 101초 | 5건 | **0** | 8 / 1 |

- covered_cves 는 모든 실행에서 대표 5건뿐입니다 (OSV 에서 추가로 받은 항목 없음). covered_cves 는 불러온 시그니처의 CVE 목록이라 매칭 여부와 관계없습니다 (`vanir/detector_runner.py` 577–580행).
- A·C 의 걸린 시간은 실행 당시 셸 출력 값입니다 (시간 파일 없음).

대조군 C_before 의 CVE 별 매칭 (매칭된 시그니처 / 그 CVE 의 전체 시그니처):

| CVE | C_before | C_after | 매칭 위치 (원래 패치 위치) |
|---|---|---|---|
| CVE-2023-40094 | 5 / 12 | 0 | `ActivityTaskManagerService.java` (`keyguardGoingAway`) |
| CVE-2023-40105 | 11 / 12 | 0 | `ActivityManagerService.java` (`backupAgentCreated`) |
| CVE-2023-40109 | 12 / 12 | 0 | `UsbConfiguration.java` (`createFromParcel`) |
| CVE-2023-40111 | **0 / 8** | 0 | - |
| CVE-2024-0037 | 27 / 62 | 0 | autofill `Helper.java` (`checkRemoteViewUriPermissions`), `ui/SaveUi.java` (`applyCustomDescription`), `ui/RemoteInlineSuggestionViewConnector.java` (`renderSuggestion`) |

### 우리 도구 vs Vanir (B2: 7724개 = 우리 규칙 5개의 스캔 범위를 모두 포함)

| CVE | 우리 도구 스캔 범위 (files_in_scope) | 우리 도구 후보 | 도달성 후 | Vanir B2 missing_patches |
|---|---|---|---|---|
| CVE-2023-40094 | 3833 | 31 | 27 | 0 |
| CVE-2023-40105 | 3833 | 0 | 0 | 0 |
| CVE-2023-40109 | 7724 | 1 | 1 | 0 |
| CVE-2023-40111 | 3833 | 1 | 1 | 0 (판단 불가, 아래) |
| CVE-2024-0037 | 3833 | 2 | 2 | 0 |
| **합계** | | **35** | **31** | **0** |

- 우리 도구 숫자 출처: `examples/output/<CVE>/candidates.json` `rule.files_in_scope`·`rule.candidates`, `evaluation/baseline/result.json` `summary.scan_candidates`·`summary.after_reach`·`rules[].after_reach` ([evaluation/baseline](../baseline)).
- 우리 후보 35건의 라벨 (`examples/output/report/report_public.json` `summary.labels`): 판단 보류(hold) 1 · 오탐(fp) 34. #83 최종 판정(#102) 반영. 동적 확인 후보는 L4 ③ 근거가 없어 hold.
- `evaluation/candidate-labeling` 의 53건은 대표 35건 + 확장 18건(#78 반영 전 스냅샷)이라 대표 5건 범위가 아니어서 이 비교에 쓰지 않았습니다.

## 해석
- **대조군**: Vanir 는 4건(CVE-2023-40094 · 40105 · 40109 · CVE-2024-0037)을 패치 전 파일에서 탐지했고, 패치 후 파일에서는 0건이었습니다. 이 4건에 대해서는 Vanir 가 이 입력으로 동작하는 것을 확인했습니다.
- **CVE-2023-40111**: 패치 전 파일에서도 매칭이 0이라 Vanir 로는 판단할 수 없습니다 (이유는 확인 못 함).
- **A**: 위 4건의 원래 패치 위치에서 패치 전 코드가 발견되지 않았습니다. `examples/output/<CVE>/latest_check.json` 의 "반영됨" 판정과 모순되지 않습니다.
- **B2**: 우리 도구 규칙 5개의 스캔 범위를 모두 포함하는 7724개 파일(perm_guard·api_guard 규칙은 그 안의 3833개, api_usage 규칙은 7724개)에서 Vanir 는 다른 위치 매칭이 0건이었습니다. 같은 범위에서 우리 도구는 후보 35건(도달성 후 31건)을 냈습니다. 두 도구는 측정 대상이 다릅니다 — Vanir 는 알려진 패치의 누락, 우리 도구는 같은 결함 구조의 다른 위치.

## 한계
- **sparse checkout 범위**: 작업 폴더는 `services`, `core/java` 만 풀려 있습니다 (커밋의 `.java` 20542개 중 작업 폴더 11147개). 작업 폴더 밖의 `.java` 는 두 도구 모두 보지 않았습니다. 그래서 CVE-2023-40111 의 시그니처 대상 `media/java/android/media/session/MediaSession.java` 는 커밋에는 있지만 A·B·B2 에서 대상 파일이 없었습니다.
- **시그니처 기준 버전**: 시그니처가 있는 OSV 항목은 Android 11~15(`14-next`·`15-next` 포함) 기준입니다. android17 용 항목은 없습니다.
- **파서가 읽지 못한 파일**: B·B2 에서 구문 오류 경고가 난 파일 8개(`ApkLiteParseUtils.java`, `SelectionActionMenuClient.java`, `AudioModeSession.java`, `KeyGestureController.java`, `SecureLockDeviceSettingsFileStore.java`, `ActivityRecord.java`, devicepolicy `engine/Core.java`, `engine/PolicyTopology.java`)와 line chunk 해시가 없다는 경고 1개(`InputMethodDeviceConfigs.java`). 이 파일들이 얼마나 분석됐는지는 확인 못 했습니다.
- **CVE-2023-40111 비교 불가**: 대조군 패치 전 파일에서도 매칭 0.
- **대조군에 대상 파일이 없던 시그니처**: CVE-2024-0037 의 `services/autofill/java/com/android/server/autofill/ui/DialogFillUi.java`, `ui/FillUi.java` 대상 시그니처 (우리 `sources/` 패치에는 이 두 파일이 없음).
- **참고**: `docs/run-guide.md` 60행의 Windows sparse 설정(`--no-cone "services/*/java/" "core/java/android/"`)은 Linux 스크립트(`--cone services core/java`)와 범위가 다릅니다. 이 측정은 Linux 스크립트 기준입니다.
