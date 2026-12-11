# 실행 가이드 (처음 받는 PC 에서 그대로 따라 하기)

새 PC 에서 설치부터 스캔·필터·평가·보고서·LLM 순위까지 같은 결과를 내는 순서입니다.
Windows(PowerShell) 기준이고, Linux·macOS 는 각 단계의 "Linux·macOS" 줄을 씁니다.

> **기본은 관련 PR 이 머지된 뒤 `main` 에서 실행합니다.** 아래 기능이 아직 머지 전이면, 기능 브랜치를 하나씩 `checkout` 하지 말고 (브랜치끼리 서로의 기능을 갖고 있지 않음) 통합 브랜치를 만들어 한꺼번에 합친 뒤 실행합니다.
>
> | 단계 | 명령 | PR / 브랜치 |
> |---|---|---|
> | 5. 도달성 필터 | `reach`, `scripts/eval_reach.py` | #65 `feature/m3-reach` |
> | 6. grep 비교 | `scripts/baseline_grep.py` | #71 `feature/baseline-grep` |
> | 8. LLM 순위 | `rank-candidates` | #74 `feature/m7-llm` |
> | 9. hold-out 2 | `scripts/eval_holdout2.py` | #73 `eval/holdout2` |
>
> ```powershell
> git fetch
> git checkout -b integrate origin/main
> git merge --no-edit origin/feature/m3-reach origin/feature/baseline-grep origin/feature/m7-llm origin/eval/holdout2
> ```
> 충돌이 나면 멈추고 팀에 알립니다. 통합 브랜치는 실행용이며 push 하지 않습니다.

## 0. 준비물 설치 (한 번만)

이 프로젝트 전용 폴더 `$W` 를 하나 만들어 모든 작업을 그 안에서 합니다 (마지막 정리 때 이 폴더만 지움). PowerShell 창을 새로 열 때마다 첫 줄을 다시 실행합니다.

Windows PowerShell:
```powershell
$W = "$HOME\meonjalgwi-work"
New-Item -ItemType Directory -Force $W | Out-Null; cd $W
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
cd $W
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
# 라벨과 비교한 측정 (집계: evaluation/reach/result.json, 후보별: output/reach/rows.json 커밋 안 함, 15-20분 걸림)
python scripts/eval_reach.py --aosp-root aosp/frameworks/base
```
- `--drop` 은 실험적 기능입니다 (none·guarded 후보 제거).
- **tp·hold 가 빠지지 않는지 확인하는 측정에는 비공개 원본 후보·라벨을 씁니다.** 저장소의 `examples/output` 은 L5 로 tp·hold 위치를 지웠기 때문에, 그대로 돌리면 이 2건이 `not_in_tree` 로 빠져 "tp·hold 제거 0건" 을 확인할 수 없습니다.
  ```powershell
  # 비공개 원본은 output/private/ (커밋 안 됨)에 둡니다. 팀 비공개 보관소에서 받기
  python scripts/eval_reach.py --aosp-root aosp/frameworks/base --candidates output/private/candidates.json --labels output/private/labels.json
  ```

- **재현성 기록:** 2026-12-11 새로 설치한 다른 PC 에서 이 절의 명령(같은 revision 008444ab, 비공개 원본 후보·라벨)으로 도달성을 다시 쟀고, 2026-12-09 결과(guarded 1·none 3·resolved 13·unknown 18, fp 4건 제거, tp·hold 제거 0)와 같았습니다 (#85).

## 6. 단순 이름 검색(grep) 대비 비교 (M11)

```powershell
python scripts/baseline_grep.py --aosp-root aosp/frameworks/base --reach output/reach/rows.json
```
- 결과: `evaluation/baseline/result.json`. 1\~2분.
- 도달성 결과만 다시 쟀으면 AOSP 소스 없이 재계산: `python scripts/baseline_grep.py --grep-from evaluation/baseline/result.json --reach output/reach/rows.json`
- AOSP 소스·후보·도달성 결과의 revision 이 다르면 멈춥니다.

## 7. 보고서 (M9)

```powershell
python -m aosp1day report-candidates --candidates examples/output/candidates.json --reach output/reach/rows.json
python -m aosp1day report-candidates --candidates examples/output/candidates.json --reach output/reach/rows.json --public
```
- 결과: `output/report/report.md`·`report.json`, 공개용은 `report_public.*`
- 발표·공유에는 **공개용만** 씁니다 (tp·hold 후보의 위치·코드가 빠짐).
- 후보와 도달성 결과의 revision 이 다르면 멈춥니다 (`--allow-revision-mismatch` 를 주면 보고서에 주의 문구를 넣고 만듦).

## 8. LLM 후보 순위 (M7, 선택)

기본은 LLM 없이 도달성 점수로만 순위를 매깁니다. LLM 을 쓰면 **후보의 파일·줄·메서드 코드가 외부 서비스(Anthropic Claude)로 전송됩니다.** 아직 공개되지 않은 취약점 후보가 섞여 있을 수 있으므로 (L5) 팀이 동의한 경우에만 씁니다.

```powershell
# LLM 없이 (기본)
python -m aosp1day rank-candidates --candidates examples/output/candidates.json --aosp-root aosp/frameworks/base --reach output/reach/rows.json --labels examples/output/labels.json --output-root $W\m7
```

LLM 을 쓸 때 (Claude Code CLI, 팀 구독 계정):
1. Claude Code 를 [공식 설치 안내](https://docs.anthropic.com/en/docs/claude-code/setup) 에 따라 설치합니다. 설치 스크립트를 바로 실행(`| iex`)하지 말고, 파일로 받아 출처(`claude.ai`)와 내용을 확인한 뒤 실행합니다.
   ```powershell
   Invoke-WebRequest https://claude.ai/install.ps1 -OutFile $W\install-claude.ps1
   notepad $W\install-claude.ps1   # 내용 확인
   powershell -ExecutionPolicy Bypass -File $W\install-claude.ps1
   ```
   설치 메시지에 "not in your PATH" 가 나오면:
   ```powershell
   $env:Path = "$HOME\.local\bin;" + $env:Path
   ```
2. `claude` 첫 실행: 테마는 Enter, 로그인 방식은 **구독 계정(Claude account with subscription)**, 폴더 신뢰 질문은 **Yes, I trust this folder**, 브라우저에서 팀 계정으로 로그인 후 `/exit`.
3. 실행 (`--send-to-llm` 이 전송 동의입니다):
   ```powershell
   python -m aosp1day rank-candidates --candidates examples/output/candidates.json --aosp-root aosp/frameworks/base --reach output/reach/rows.json --labels examples/output/labels.json --provider claude-cli --model sonnet --send-to-llm --output-root $W\m7
   ```
- 실행 전 전송 항목과 주의가 출력됩니다. `--labels` 에서 tp·hold 인 후보는 보내지 않습니다 (`--include-private` 로만 포함).
- 후보·AOSP 소스·도달성 결과의 revision 이 다르면 멈춥니다.
- `--provider manual`: 프롬프트를 `<output-root>/llm/prompts/` 에 로컬 파일로만 씁니다. 답(JSON)을 `llm/answers/<같은 이름>.json` 으로 넣고 다시 실행합니다.
- 결과·프롬프트 폴더(`$W\m7`)는 커밋하지 않습니다.

## 9. hold-out 평가 (M11)

```powershell
python scripts/eval_holdout.py                      # hold-out 1 (evaluation/holdout, 44건)
```
- hold-out 2(2024 ASB 41건): 원본 소스를 받아 고정 코드로 다시 분류하고, 저장된 예측과 다르면 실패합니다.
  ```powershell
  git worktree add ..\frozen 5cb4df5
  python scripts/eval_holdout2.py --source-repo aosp/frameworks/base --code ..\frozen --check predicted
  ```
  `aosp/frameworks/base` 에 2024 커밋이 없으면 그 저장소에서 `git fetch origin <커밋>` 을 먼저 합니다. 선정·라벨은 `evaluation/holdout2/README.md`.
- hold-out 원본 소스(before/after)는 커밋하지 않습니다 (`.gitignore`).

## 10. 테스트

```powershell
python -m pytest -q
```
- Windows 에서 `test_snapshot` 일부가 bash·cp949 때문에 실패하는 것은 환경 문제입니다.

## 주의

- **L5 (책임 있는 공개):** tp·hold 후보의 위치·코드·호출 경로는 저장소·이슈·발표 자료에 넣지 않습니다. `output/` 과 `$W\m7` 은 커밋하지 않습니다.
- **PowerShell `>` 금지:** `>` 로 만든 파일은 UTF-16 이라 Python 이 못 읽습니다. 파일 복사는 `Copy-Item` 을 씁니다.
- **브랜치 전환 전:** 측정 스크립트가 `evaluation/*/result.json` 을 바꿔 두면 `git checkout` 이 막힙니다. 필요하면 다른 곳에 `Copy-Item` 한 뒤 `git checkout -- <파일>`.
- **공용 PC 정리:** 이 프로젝트 폴더(`$W`)만 지웁니다. 경로를 먼저 확인합니다.
  ```powershell
  $W = "$HOME\meonjalgwi-work"
  Get-Item $W            # 지울 폴더가 맞는지 확인
  claude /logout         # Claude Code 를 썼다면
  cd $HOME; Remove-Item -Recurse -Force $W
  cmdkey /delete:git:https://github.com
  ```
  브라우저의 GitHub·Claude 로그인도 로그아웃합니다. 다운로드 폴더에 받은 파일은 따로 확인해 지웁니다.
