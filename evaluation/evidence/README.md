# 중간평가 실행 증거 화면 (2026-12-07 04:40, 데스크톱 Windows)

| 파일 | 내용 |
| --- | --- |
| `01-aosp-target-revision.png` | `git -C aosp/frameworks/base log --oneline -1` → `008444ab` (android17-qpr2-release, #53 고정 revision) |
| `02-scan-rules-android17.png` | `py -m aosp1day scan-rules --workers 4` → 대표 CVE 5건, 후보 35건 (main `078c31b` 기준) |
| `03-pytest.png` | `py -m pytest -q tests/test_scanner.py tests/test_guard_semantics.py` → 27 passed |

후보 위치가 보이는 화면은 L5 에 따라 남기지 않는다.
