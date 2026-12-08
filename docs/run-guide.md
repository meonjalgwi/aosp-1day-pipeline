# 실행 가이드 (처음 받는 PC 에서 그대로 따라 하기)

새 PC 에서 설치부터 스캔·필터·평가·보고서·LLM 순위까지 같은 결과를 내는 순서입니다.
Windows(PowerShell) 기준이고, Linux·macOS 는 각 단계의 "Linux·macOS" 줄을 씁니다.

> 아직 머지 전인 기능이 있습니다. 표의 PR 이 머지되기 전에는 해당 브랜치에서 실행합니다 (`git fetch` 후 `git checkout <브랜치>`).
>
> | 단계 | 명령 | PR / 브랜치 |
> |---|---|---|
> | 5. 도달성 필터 | `reach`, `scripts/eval_reach.py` | #65 `feature/m3-reach` |
> | 6. grep 비교 | `scripts/baseline_grep.py` | #71 `feature/baseline-grep` |
> | 7. 보고서 | `report-candidates` | #70 `feature/m9-report` |
> | 8. LLM 순위 | `rank-candidates` | #74 `feature/m7-llm` |
> | 9. hold-out 2 | `evaluation/holdout2` | #73 `eval/holdout2` |

## 0. 준비물 설치 (한 번만)

Windows PowerShell:
```powershell
mkdir $HOME\workspace; cd $HOME\workspace
Invoke-WebRequest https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe -OutFile py.exe
Start-Process .\py.exe -ArgumentList "/quiet InstallAllUsers=0 PrependPath=1 Include_test=0" -Wait
Invoke-WebRequest https://github.com/git-for-windows/git/releases/download/v2.47.1.windows.1/Git-2.47.1-64-bit.exe -OutFile git.exe
Start-Process .\git.exe -ArgumentList "/VERYSILENT /NORESTART" -Wait
$env:Path = [Environment]::GetEnvironmentVariable("Path","User") + ";" + [Environment]::GetEnvironmentVariable("Path","Machine")
git --version; python --version
```
- `python` 을 쳤을 때 "Python" 한 단어만 나오면 Windows 스토어 안내가 뜬 것입니다. 위 설치를 하고 창을 새로 여세요.
- winget 이 오류(0x8a15000f 등)를 내는 PC 가 있어 직접 내려받는 방식을 씁니다.

## 1. 저장소 받기

```powershell
cd $HOME\workspace
git clone https://github.com/meonjalgwi/aosp-1day-pipeline.git
cd aosp-1day-pipeline
python -m pip install -e ".[analysis]"
git config user.name "<GitHub 아이디>"
git config user.email "<GitHub 이메일>"
```
- 비공개 저장소라 clone 할 때 브라우저 로그인 창이 뜹니다. 공용 PC 면 끝나고 로그아웃합니다 (마지막 절).

## 2. 스캔 대상 AOSP 소스 받기 (고정 revision)

android17-qpr2-release@008444ab (`config.example.yaml` `scan`). 필요한 폴더만 받습니다 (약 1 GB, 10분 안팎).

Windows PowerShell:
```powershell
git clone --filter=blob:none --no-checkout --branch android17-qpr2-release https://android.googlesource.com/platform/frameworks/base aosp/frameworks/base
cd aosp/frameworks/base
git sparse-checkout set --no-cone "services/*/java/" "core/java/android/"
git checkout 008444ab4b0b846a884dcbe6de97d8d5cd4e7451
cd ../../..
```
Linux·macOS:
```bash
bash scripts/fetch_aosp_target.sh
```

## 3. 대표 CVE 5건 차분 검증 (M5)

```powershell
foreach ($c in "CVE-2023-40094","CVE-2023-40105","CVE-2023-40109","CVE-2023-40111","CVE-2024-0037") { python -m aosp1day validate-rule $c }
```
- 5건 모두 `PASS` (패치 전 탐지, 패치 후 미탐지, 다른 위치 0건) 가 나와야 합니다.

## 4. AOSP 스캔 (M6)

```powershell
python -m aosp1day scan-rules --aosp-root aosp/frameworks/base --workers 4
```
- 결과: `output/candidates.json` (+ CVE 별 파일). 고정 revision 이 아니면 멈춥니다 (`--allow-revision-mismatch` 로 예비 실행 가능).
- 같은 revision 이면 `examples/output/candidates.json` 과 같은 35건이 나옵니다.

## 5. 도달성 필터 (M3)

```powershell
# 후보에 reachability·call_path 를 붙임 (제거는 하지 않음)
python -m aosp1day reach --candidates output/candidates.json --aosp-root aosp/frameworks/base
# 라벨과 비교한 측정 (evaluation/reach/result.json, 15-20분 걸림)
python scripts/eval_reach.py --aosp-root aosp/frameworks/base
```
- `--drop` 은 실험적 기능입니다 (none·guarded 후보 제거).

## 6. 단순 이름 검색(grep) 대비 비교 (M11)

```powershell
python scripts/baseline_grep.py --aosp-root aosp/frameworks/base --reach evaluation/reach/result.json
```
- 결과: `evaluation/baseline/result.json`. 1\~2분.
- 도달성 결과만 다시 쟀으면 AOSP 소스 없이 재계산: `python scripts/baseline_grep.py --grep-from evaluation/baseline/result.json --reach evaluation/reach/result.json`
- AOSP 소스·후보·도달성 결과의 revision 이 다르면 멈춥니다.

## 7. 보고서 (M9)

```powershell
python -m aosp1day report-candidates --candidates examples/output/candidates.json --reach evaluation/reach/result.json
python -m aosp1day report-candidates --candidates examples/output/candidates.json --reach evaluation/reach/result.json --public
```
- 결과: `output/report/report.md`·`report.json`, 공개용은 `report_public.*`
- 발표·공유에는 **공개용만** 씁니다 (tp·hold 후보의 위치·코드가 빠짐).
- 후보와 도달성 결과의 revision 이 다르면 멈춥니다 (`--allow-revision-mismatch` 를 주면 보고서에 주의 문구를 넣고 만듦).

## 8. LLM 후보 순위 (M7, 팀 Claude 구독 사용)

API 키 없이 Claude Code CLI 로 팀 구독 계정을 씁니다.

```powershell
irm https://claude.ai/install.ps1 | iex
# 설치 메시지에 "not in your PATH" 가 나오면:
$env:Path = "$HOME\.local\bin;" + $env:Path
[Environment]::SetEnvironmentVariable("Path", "$HOME\.local\bin;" + [Environment]::GetEnvironmentVariable("Path","User"), "User")
claude
```
- 첫 실행: 테마는 Enter, 로그인 방식은 **구독 계정(Claude account with subscription)**, 폴더 신뢰 질문은 **Yes, I trust this folder**, 브라우저에서 팀 계정으로 로그인 후 `/exit`.

```powershell
python -m aosp1day rank-candidates --candidates examples/output/candidates.json --aosp-root aosp/frameworks/base --reach evaluation/reach/result.json --labels examples/output/labels.json --provider claude-cli --model sonnet --output-root $HOME\workspace\m7
```
- 후보마다 `llm=숫자` 가 찍혀야 합니다. `llm=None` 이고 실패 0건이면 `--provider claude-cli` 가 빠진 것입니다.
- CLI 를 쓸 수 없으면 `--provider manual`: 프롬프트가 `<output-root>/llm/prompts/` 에 생기고, 답(JSON)을 `llm/answers/<같은 이름>.json` 으로 넣은 뒤 다시 실행합니다.

## 9. hold-out 평가 (M11)

```powershell
python scripts/eval_holdout.py                      # hold-out 1 (evaluation/holdout, 44건)
```
- hold-out 2(2024 ASB 41건)의 선정·라벨·결과는 `evaluation/holdout2/README.md` 에 있습니다.
- hold-out 원본 소스(before/after)는 커밋하지 않았습니다. `sources/<CVE>/source.json` 의 커밋으로 GitHub 미러에서 다시 받습니다.

## 10. 테스트

```powershell
python -m pytest -q
```
- Windows 에서 `test_snapshot` 일부가 bash·cp949 때문에 실패하는 것은 환경 문제입니다.

## 주의

- **L5 (책임 있는 공개):** tp·hold 후보의 위치·코드·호출 경로는 저장소·이슈·발표 자료에 넣지 않습니다. `output/` 과 `$HOME\workspace\m7` 은 커밋하지 않습니다.
- **PowerShell `>` 금지:** `>` 로 만든 파일은 UTF-16 이라 Python 이 못 읽습니다. 파일 복사는 `Copy-Item` 을 씁니다.
- **브랜치 전환 전:** 측정 스크립트가 `evaluation/*/result.json` 을 바꿔 두면 `git checkout` 이 막힙니다. 필요하면 다른 곳에 `Copy-Item` 한 뒤 `git checkout -- <파일>`.
- **공용 PC 정리:**
  ```powershell
  claude /logout
  cd $HOME; Remove-Item -Recurse -Force $HOME\workspace
  ```
  브라우저의 GitHub 로그인도 로그아웃합니다.
