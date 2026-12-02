# AOSP 스캔 대상 고정 (2주차 A)

기준일 2026-12-02. M6 Scanner 가 유사 결함 후보를 찾을 **AOSP 코드의 버전**을 한 커밋으로 고정한 기록입니다.

## 왜 고정하나

- 후보(`candidates.json`)의 위치는 `CodeRef(side="aosp", revision=...)` 로 남습니다. 커밋이 고정돼 있어야 파일·줄 번호가 바뀌지 않고, 팀원 누구나 같은 결과를 다시 만들 수 있습니다 (M6 `aosp_revision()`, M3·M6 `CodeIndex` 캐시 `output/_index/<revision>.json.gz`).
- 2026년부터 AOSP 소스는 2·4분기에만 공개되고, 권장 브랜치는 `android-latest-release` 입니다. 설계 v2.4 L1 의 스캔 기준은 **"최신 공개 릴리스 + 이후 보안 공지"** 입니다 ([limitations.md](../docs/limitations.md) L1, [design.md](../docs/design.md) §2.3 `ScanConfig`).
- 브랜치 이름만 쓰면 Google 이 새 릴리스를 올리는 순간 스캔 대상이 바뀝니다. 그래서 **브랜치 + 커밋 해시**를 함께 고정합니다.

## 고정 값

| 항목 | 값 |
| --- | --- |
| 기준 | `android-latest-release` (2026-12-02 확인) |
| 실제 브랜치 | `android17-qpr2-release` (manifest `default.xml` 의 `<default revision>`; `frameworks/base` 는 별도 revision 없이 이 값을 따름) |
| 저장소 | `platform/frameworks/base` |
| **커밋** | **`008444ab4b0b846a884dcbe6de97d8d5cd4e7451`** |
| 커밋 날짜 | 2026-11-02 (26Q4 릴리스 브랜치로의 cherry-pick 머지 커밋) |
| 원본 | https://android.googlesource.com/platform/frameworks/base/+/008444ab4b0b846a884dcbe6de97d8d5cd4e7451 |
| 스냅샷 표기 (`Candidate.scan_snapshot`) | `android-latest-release(android17-qpr2-release)@008444ab` |

프로젝트 기간(~12/21) 동안 이 값을 바꾸지 않습니다. 다음 공개 릴리스(2027 Q2)가 나와도 그대로 둡니다.

## 받는 방법

```bash
bash scripts/fetch_aosp_target.sh            # 기본 위치: aosp/frameworks/base (.gitignore 대상)
```

- **googlesource 에서 받아야 합니다.** 1주차 `sources/` 를 받은 GitHub 미러(`aosp-mirror/platform_frameworks_base`)에는 `android16-qpr1-release` 까지만 있고 android17 브랜치가 없습니다 (2026-12-02 확인).
- 용량을 줄이려고 partial clone(`--filter=blob:none`) + sparse checkout(`services/`, `core/java/`)을 씁니다. `scan_paths` 가 이 두 경로 안에 있습니다. 다른 경로가 필요해지면 `SPARSE=0 bash scripts/fetch_aosp_target.sh` 로 전체를 받습니다.
- 스크립트 마지막에 `git rev-parse HEAD` 가 고정 커밋과 같은지 확인합니다.

`config.yaml` 에는 `config.example.yaml` 의 `scan:` 블록을 그대로 복사하면 됩니다.

## 확인 방법 (팀원)

```bash
git -C aosp/frameworks/base rev-parse HEAD
# 008444ab4b0b846a884dcbe6de97d8d5cd4e7451 이어야 함
```

## 아직 정할 것

1. **`apply_bulletins_since` (superseded 판정 시작 월).** 이 스냅샷에 몇 월 보안 공지까지 들어 있는지 확인한 뒤 정합니다. 커밋 날짜(2026-11-02)로 보면 2026-12 ASB 부터 대조하면 되지만, 2026-11 공지 패치가 포함됐는지는 아직 확인하지 않았습니다. 정해지면 이 문서와 `config.example.yaml` 에 기입합니다. 실제 대조(`check_later_fixes`)는 3주차 이후입니다.
2. **회고 검증용 과거 revision (3주차, M11).** 대표 회고 검증은 CVE-2024-0037(2024-02) 직전 시점을 스캔합니다 ([scope-v2.3.md](../docs/scope-v2.3.md) 대표 회고 검증 2번). 이 값은 이번 스캔 스냅샷과 별개라 여기서 정하지 않습니다.
