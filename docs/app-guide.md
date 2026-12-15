# 데스크톱 앱 사용 안내

공식 배포본은 **Windows 데스크톱 앱 `AOSP1DAY-Scanner.exe`** 입니다. 설치 없이 파일 하나로 실행되고, 내 PC 의 `frameworks/base` 를 검사해 결과를 브라우저 화면으로 보여 줍니다.

## 1. 받기

| 항목 | 내용 |
|---|---|
| 다운로드 | **[최신 Release 에서 `AOSP1DAY-Scanner.exe`](https://github.com/meonjalgwi/aosp-1day-pipeline/releases/latest)** |
| 운영체제 | Windows 10/11 x64 (다른 OS 는 [명령줄](#명령줄로-쓰기)) |
| 검사할 소스 | AOSP `frameworks/base` 폴더 (기준: `android17-qpr2-release`). 소스 받기는 아래 [Android 17 소스 받기](#android-17-소스-받기) |
| 에뮬레이터 확인 (선택) | CPU 가상화 켜짐(BIOS), 한 드라이브에 여유 약 14GB, 처음 한 번 인터넷으로 SDK·이미지 설치 |
| LLM 우선순위 (선택) | 그 PC 에 설치·로그인된 [Claude Code](https://claude.ai/code) |

## 2. 실행

1. `AOSP1DAY-Scanner.exe` 를 더블클릭합니다. 콘솔 창이 뜨고 브라우저에 **내 코드 검사** 화면이 열립니다.
   - 브라우저가 안 열리면 콘솔에 나온 `http://127.0.0.1:<포트>/#/scan` 을 직접 엽니다.
   - 콘솔 창을 닫으면 앱이 끝납니다.
2. **폴더 선택**: `frameworks/base` 폴더를 고릅니다 (예: `D:\a17\base`).
3. **규칙 선택**: 차분 검증을 통과한 대표 CVE 규칙이 기본으로 모두 선택되어 있습니다.
4. **옵션**을 고르고 **검사 시작**을 누릅니다.
5. 끝나면 결과 표에서 후보를 눌러 탐지 위치 앞뒤 코드와 판정 근거를 봅니다. **JSON 내보내기**로 결과를 저장할 수 있습니다.

## 3. 검사 옵션

| 옵션 | 기본 | 하는 일 | 시간 (Android 17 전체 트리 기준) |
|---|---|---|---|
| 도달성 분석 | 켬 | Binder 진입점에서 후보까지 호출 경로·권한 검사 확인 (M3) | 후보당 최대 40초 |
| 확장 범위 | 끔 | apex 모듈·media·SystemUI·WM Shell·SettingsProvider/Lib 도 스캔 | 스캔 약 2분 |
| 에뮬레이터 확인 | 끔 | 권한 없는 시험 앱으로 Android 17 에뮬레이터에서 후보를 실제로 확인 (M8, [docs/avd-verify.md](avd-verify.md)) | 처음 30분\~1시간, 다음부터 약 4분 |
| LLM 우선순위 | 끔 | 후보 코드를 내 Claude Code 로 보내 우선순위 판단 (M7). 처음에 외부 전송 동의를 묻습니다 | 후보 수에 비례 |

검사는 `규칙 스캔 → 도달성 → 논리 필터 → 우선순위 → 에뮬레이터 확인` 순서로 자동 진행되고, 진행 상황 칸에 단계별 로그가 나옵니다.

## 4. 결과 읽기

| 열 | 뜻 |
|---|---|
| 점수·순위 | 도달성 점수(resolved 2 · restricted/unknown 1 · none 0) × 3, LLM 을 켜면 LLM 점수를 더함 |
| 도달성 | `resolved` 진입점에서 닿음 · `restricted` 권한 필요 · `guarded` 모든 경로 보호 · `none` 진입점 없음 · `unknown` 판단 못 함 |
| 필터 | 논리 필터 결과. `남김` 또는 제외 사유(`DUPLICATE` · `REACH_NONE` · `REACH_GUARDED` · `SUPERSEDED_RULE` · `ENTRY_SYSTEM_ONLY`). 표시만 하고 지우지 않습니다 |
| 에뮬레이터 | `확인된 후보` 권한 없는 앱이 보낸 객체를 system_server 가 권한 검사 전에 만듦 · `판단 보류` · `fp` · `–` 시험 대상 아님 |

- 에뮬레이터 `확인된 후보` 는 **취약점 확정이 아닙니다.** 다른 앱·사용자에 대한 영향은 재현하지 않으므로 L4 기준으로는 hold 입니다.
- 결과는 내 코드라 **마스킹하지 않습니다.** 결과를 공개 자료에 쓸 때는 위치를 가려 주세요 ([책임 있는 공개](limitations.md)).

## LLM 우선순위 켜기 (선택)

처음 화면의 **Agree and connect** 는 외부 전송 동의일 뿐이고, 실제 연결은 그 PC 에 **Claude Code(`claude` 명령)** 가 설치·로그인되어 있어야 켜집니다. Claude 데스크톱(채팅) 앱으로는 대신할 수 없습니다.

1. 앱(콘솔 창)을 닫습니다.
2. PowerShell 에서 Claude Code 를 설치합니다 (관리자 권한·git 불필요):
   ```powershell
   irm https://claude.ai/install.ps1 | iex
   ```
3. **새** PowerShell 창에서 `claude --version` 으로 설치를 확인하고, `claude` 를 실행해 브라우저 안내대로 로그인한 뒤 창을 닫습니다. Pro 이상 요금제가 필요합니다 (무료 요금제는 Claude Code 를 쓸 수 없음).
   - 설치 끝에 "`...\.local\bin` is not in your PATH" 경고가 나오면 `claude` 대신 `& "$env:USERPROFILE\.local\bin\claude.exe"` 로 실행해 로그인합니다. 앱은 이 위치도 찾으므로 PATH 를 고치지 않아도 됩니다.
4. exe 를 **다시** 실행합니다 (실행 중에 설치하면 새 경로를 못 읽음). Claude Code 카드에서 **연결 시험** 이 성공하면 "LLM 우선순위" 스위치가 켜집니다.

LLM 을 켜면 후보의 파일·줄·메서드 코드, 원래 패치 요약, 도달성 결과가 내 Claude 계정으로 전송되고 계정 사용 한도가 적용됩니다. 설치 안내: [Claude Code setup](https://code.claude.com/docs/en/setup)

## 5. 예시로 해 보기 (AOSP 소스 없이)

저장소의 대표 CVE 패치 전 원본(`sources/<CVE>/before/`)을 한 폴더로 합치면 작은 예시 트리가 됩니다.

```powershell
git clone https://github.com/meonjalgwi/aosp-1day-pipeline.git   # 또는 Code → Download ZIP
cd aosp-1day-pipeline
New-Item -ItemType Directory -Force demo\frameworks_base | Out-Null
Get-ChildItem sources -Directory -Filter "CVE-*" | ForEach-Object { Copy-Item -Recurse -Force (Join-Path $_.FullName "before\*") demo\frameworks_base }
```

앱에서 `demo\frameworks_base` 를 고르고 검사하면 후보 6건이 나옵니다 (기대 결과: [modules/m10-dashboard/README.md](../modules/m10-dashboard/README.md#예시로-확인하기-aosp-소스-없이)).

## Android 17 소스 받기

`frameworks/base` 하나만 있으면 됩니다 (AOSP 전체 불필요). 최신 코드만 받으면 1\~2GB, 10\~30분입니다.

```powershell
git clone --depth 1 -b android17-qpr2-release https://android.googlesource.com/platform/frameworks/base D:\a17\base
```

## 문제 해결

| 증상 | 해결 |
|---|---|
| "애플리케이션 제어 정책에서 이 파일을 차단했습니다" | exe 에 코드 서명이 없어 Windows **스마트 앱 컨트롤**이 막은 것입니다. [명령줄](#명령줄로-쓰기)의 `python -m aosp1day app` 으로 같은 화면을 띄웁니다 |
| Windows 의 PC 보호(SmartScreen) 창 | **추가 정보 → 실행** |
| 에뮬레이터 단계 `NEED_ADMIN` | 하이퍼바이저 드라이버(AEHD) 설치에 관리자 권한이 필요합니다. 결과 폴더의 `avd\run.bat` 을 한 번 실행한 뒤 다시 검사합니다 |
| 에뮬레이터 단계 `no stable emulator setting` | CPU 가상화(BIOS 의 VT-x/AMD-V)가 꺼져 있거나 그래픽 드라이버가 맞지 않습니다. `avd\out\emu*-out.txt` 를 확인합니다 |
| 동의(Agree and connect)했는데 LLM 우선순위 스위치가 안 켜짐 | 그 PC 에 Claude Code 가 없거나 로그인 전입니다. [LLM 우선순위 켜기](#llm-우선순위-켜기-선택) 순서대로 설치·로그인 후 exe 를 다시 실행합니다 |
| 화면이 "Failed to fetch" | 앱(콘솔 창)이 꺼진 상태입니다. exe 를 다시 실행하면 새 탭이 열립니다 |
| 결과가 "예비" 로 표시됨 | 검사한 트리가 기준 스냅샷(`android17-qpr2-release@008444ab`)과 다르다는 표시입니다. 결과는 그대로 유효합니다 |

## 결과·설치 파일 지우기

- 검사 결과: `%LOCALAPPDATA%\aosp1day` (후보 위치가 들어 있으니 공용 PC 에서는 꼭 지웁니다)
- 에뮬레이터 SDK·이미지·AVD: 여유 공간이 가장 많은 드라이브의 `meonjalgwi-work` 폴더. 결과 폴더의 `avd\cleanup.bat` 으로 에뮬레이터를 끄고 함께 지울 수 있습니다
- Claude Code (공용 PC 라면 로그인 정보까지): `claude` 실행 → `/logout` 후
  ```powershell
  Remove-Item "$env:USERPROFILE\.local\bin\claude.exe","$env:USERPROFILE\.claude.json" -Force
  Remove-Item "$env:USERPROFILE\.local\share\claude","$env:USERPROFILE\.claude" -Recurse -Force
  ```

## 명령줄로 쓰기

```bash
git clone https://github.com/meonjalgwi/aosp-1day-pipeline.git
cd aosp-1day-pipeline
python -m pip install -e ".[analysis]"

python -m aosp1day app                              # 데스크톱 앱과 같은 화면 (모든 OS)
python -m aosp1day validate-rule CVE-2023-40105     # 대표 CVE 차분 검증 (저장소 안의 전·후 소스)
python -m aosp1day web                              # 공개용 대시보드 (마스킹된 결과)
```

Android 17 소스 받기부터 스캔·도달성·grep 비교·보고서·LLM 순위까지 전체 순서는 **[docs/run-guide.md](run-guide.md)** (Windows PowerShell 기준), 새 CVE 로 직접 후보를 찾는 방법은 [docs/hunt-guide.md](hunt-guide.md), 에뮬레이터 확인을 명령으로 돌리는 방법은 [docs/avd-verify.md](avd-verify.md) 에 있습니다.
