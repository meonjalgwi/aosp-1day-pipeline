# 새 CVE 로 변종 후보 찾기 (직접 실행 가이드)

> 2026-12-09 · 김나연
> 대표 CVE 5건 말고 **새 공개 패치를 넣어서** android17 에 같은 결함이 남았는지 찾는 순서입니다.
> 처음 받는 PC 설정(Python, Git, 저장소, android17 소스)은 [run-guide.md](run-guide.md) 0\~2절을 먼저 따릅니다.

## ⚠️ 먼저 (L5)

- `output/`, `candidates.json`, 보고서, 캡처는 **커밋·이슈·PR·발표에 위치를 그대로 넣지 않습니다.** 미패치로 보이면 [limitations.md](limitations.md) L5 절차를 따릅니다.
- 공개 패치 원본(`sources/<CVE>/`, `patterns/<CVE>.json`)은 이미 공개된 내용이라 커밋해도 됩니다.

## 0. 경로 잡기 (PowerShell, 저장소 루트에서)

```powershell
$FB = "aosp\frameworks\base"          # run-guide 2절에서 받은 android17 소스
python -m pip install -e ".[analysis]"  # Tree-sitter 포함 (없으면 extract 가 ImportError)
python -m aosp1day -h                  # 동작 확인
```

## 1. 새 CVE 고르기

조건: **frameworks/base 의 Java 코드를 고친 패치**여야 합니다 (Kotlin 은 지원하지 않음).

1. 보안 공지(https://source.android.com/docs/security/bulletin)에서 Framework·System 항목의 AOSP 링크를 엽니다.
2. 링크가 `platform/frameworks/base/+/<커밋>` 이면 그 커밋 해시를 씁니다.
3. 바로 쓸 수 있는 목록: `evaluation/holdout2/ground_truth.json` 의 `cases[].cve`, `cases[].commit` (2024 공지 41건)
   - 클라우드에서 android16 기준으로 미리 돌려 본 결과, 아래 CVE 가 차분 검증(4절)을 통과했습니다. 여기서 시작하면 빠릅니다.

| CVE | 커밋 | 차분 검증 | android16 스캔 후보 |
|---|---|---|---|
| CVE-2024-0038 | `3e88d987235f` | PASS | 8 |
| CVE-2024-31319 | `3cc021bf608f` | PASS | 1 |
| CVE-2024-31324 | `f16cc1135b41` | #78 이후 `OTHER` (지원 밖, 3절에서 멈춤) | - |
| CVE-2024-40676 | `e8a53246607b` | PASS (다른 위치 2) | 2 |
| CVE-2024-0046 | `d68cab5ac1aa` | PASS (다른 위치 1) | 0 |
| CVE-2024-31310 | `74afbb05ca08` | PASS | 0 |
| CVE-2024-31331 | `c8694bbccfb9` | PASS | 0 |
| CVE-2024-34738 | `21d764807b3d` | PASS 이지만 다른 위치 96 → **규칙이 너무 넓음, 쓰지 않음** | - |

- CVE-2024-31324 는 처음에 PASS·후보 5건이었지만, #78 에서 주석 안 인자를 세던 문제를 고친 뒤 `OTHER` 로 분류됩니다.

## 2. 패치 원본 넣기

```powershell
python scripts/add_cve.py CVE-2024-0038 --commit 3e88d987235f --repo $FB `
  --bulletin https://source.android.com/docs/security/bulletin/2024-02-01
```

- `sources/CVE-2024-0038/` 에 패치 전·후 원본, `patch.diff`, `source.json` 이 생깁니다.
- 패치가 새로 추가·삭제한 파일은 넣지 않고 `source.json` 의 `skipped_files` 에 이유와 함께 남깁니다. "주의" 가 출력되면 그 파일에 핵심 수정이 있는지 `patch.diff` 로 확인합니다.
- 커밋이 로컬에 없으면 자동으로 `git fetch` 합니다 (1\~2분).

## 3. 패턴 추출 (M2)

```powershell
python -m aosp1day extract CVE-2024-0038
```

- `patterns/CVE-2024-0038.json` 이 생깁니다. `fix_kind` 가 `OTHER` 면 지원 밖이라 여기서 멈춥니다.

## 4. 규칙 생성·차분 검증 (M5)

```powershell
python -m aosp1day validate-rule CVE-2024-0038 --decl-root $FB
```

- **PASS** 만 다음으로 갑니다. 패치 전 코드는 잡고(`before_target>=1`), 패치 후 코드는 안 잡아야(`after_target=0`) 합니다.
- `after_other` 가 크면(예: 10 이상) 규칙이 너무 넓습니다. 스캔해도 후보가 수천 건 나오니 빼는 게 낫습니다.
- `FAIL BEFORE_MISS` / `AFTER_HIT` / `RULE_INPUT_ERROR` 는 이 CVE 에서 규칙을 못 만든 것입니다. 다른 CVE 로 넘어갑니다.

## 5. android17 스캔 (M6)

```powershell
python -m aosp1day scan-rules CVE-2024-0038 CVE-2024-31319 CVE-2024-40676 `
  --aosp-root $FB --workers 4 --output-root output\hunt
```

- 여러 CVE 를 한 번에 줄 수 있습니다. 끝에 CVE 별 후보 수가 나옵니다.
- `--allow-warn` 은 붙이지 않습니다 (넓은 규칙이 섞여 후보가 폭증함).

## 6. 도달성·보고서 (M3, M9)

```powershell
python -m aosp1day reach --candidates output\hunt\candidates.json --aosp-root $FB
python -m aosp1day report-candidates --candidates output\hunt\candidates.json --out-dir output\hunt\report
notepad output\hunt\report\report.md
```

- `reachability` 가 `resolved`(Binder 진입점까지 경로 있음)·`unknown` 인 것부터 봅니다. `restricted`(진입점이 권한·UID·`enforce*`/`assert*` 등으로 호출자를 제한, #78)·`none`·`guarded` 는 뒤로 미룹니다.

## 7. 후보 직접 확인

후보마다 아래를 확인합니다 (라벨 기준표: [limitations.md](limitations.md) L4).

1. **원래 CVE 의 패치 diff** (`sources/<CVE>/patch.diff`)를 열어 "무엇이 빠져 있었는지" 한 줄로 적습니다.
2. 후보 위치를 열어 같은 것이 빠져 있는지 봅니다.
3. 그 코드에 **일반 앱이 닿는지**: Binder 메서드(AIDL)에서 시작하는지, 앞에서 권한 검사(`enforceCallingPermission`, `checkCallingPermission` 등)를 하는지.
4. 판단을 `tp`(같은 결함), `hold`(애매), `fp`(아님) 로 기록합니다. 기록 파일은 커밋하지 않습니다.

## 8. 동적 확인 (M8)

`tp`·`hold` 로 본 후보는 [avd-setup.md](avd-setup.md) 로 Android 17 AVD 를 띄워 일반 앱 권한으로 호출해 봅니다.
방법과 결과 형식은 [m8-dynamic-check.md](m8-dynamic-check.md) 를 참고합니다. 테스트 앱 코드와 원본 로그는 비공개로 보관합니다.

## 막힐 때

| 증상 | 해결 |
|---|---|
| `add_cve.py` 에서 `git fetch ... 실패` | `$FB` 가 git 저장소인지, 인터넷 연결 확인. `git -C $FB remote -v` 가 googlesource 여야 함 |
| `ImportError: Tree-sitter 가 필요합니다` | `python -m pip install -e ".[analysis]"` |
| `merge` 중 `Committer identity unknown` | `git config user.name ...; git config user.email ...` 후 다시 merge |
| `validate-rule` 이 오래 걸림 | `--decl-root` 를 빼고 다시 실행 (오버로드 판단 정확도는 조금 떨어짐) |
| `scan-rules` 가 revision 불일치로 중단 | run-guide 2절의 고정 revision 으로 checkout. 예비로 돌리려면 `--allow-revision-mismatch` |
