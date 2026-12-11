# AVD(Android 에뮬레이터) 설치·실행 가이드 (Windows)

> 2026-12-09 · 김나연
> M8 동적 확인용. 공용 PC(i5-14400F, RTX 5060, C 여유 5.8GB)에서 실제로 진행한 순서입니다.
> 후보 위치·재현 코드는 [limitations.md](limitations.md) L5 에 따라 이 문서와 저장소에 넣지 않습니다.

## 0. 사전 확인

```powershell
Get-CimInstance Win32_Processor | Select-Object Name, VirtualizationFirmwareEnabled, VMMonitorModeExtensions
(Get-CimInstance Win32_ComputerSystem).HypervisorPresent
Get-PSDrive -PSProvider FileSystem | Select-Object Name, @{n='FreeGB';e={[math]::Round($_.Free/1GB,1)}}
```

- `VirtualizationFirmwareEnabled` 가 `True` 여야 합니다. `False` 면 BIOS 설정이 필요하므로 다른 PC 를 씁니다.
- `HypervisorPresent` 가 `True` 면 Hyper-V 가 켜진 상태입니다. 이때는 AEHD 대신 WHPX 를 씁니다(이 문서 범위 밖).
- 가상 기기를 둘 드라이브에 여유 공간이 10GB 이상 있어야 합니다(이미지 1개에 약 7.4GB).
- `systeminfo` 는 콘솔 인코딩 때문에 한글이 깨질 수 있어 `Get-CimInstance` 로 확인합니다.

## 1. SDK command-line tools 설치

1. https://developer.android.com/studio#command-line-tools-only 에서 `commandlinetools-win_latest.zip` 을 받습니다.
2. 압축을 풀고 경로를 잡습니다.

```powershell
$SDK = "$HOME\meonjalgwi-work\android-sdk"
New-Item -ItemType Directory -Force "$SDK\cmdline-tools" | Out-Null
Expand-Archive "$HOME\Downloads\commandlinetools-win*.zip" -DestinationPath "$SDK\cmdline-tools" -Force
Rename-Item "$SDK\cmdline-tools\cmdline-tools" latest
$env:ANDROID_HOME = $SDK
$env:Path = "$SDK\cmdline-tools\latest\bin;$SDK\platform-tools;$SDK\emulator;" + $env:Path
```

- `sdkmanager` 는 deprecated 이며 새 `android` CLI(`android.exe`)를 씁니다.
- 새 PowerShell 창을 열 때마다 위 `$SDK`, `$env:Path` 두 줄을 다시 실행합니다.

## 2. 가상 기기 생성

```powershell
android emulator create --list-profiles   # medium_phone, small_phone 등
android emulator create medium_phone      # 시스템 이미지 자동 다운로드
android emulator list
```

- `phone` 처럼 목록에 없는 이름은 `isn't a valid profile` 오류가 납니다.
- 2026-12-09 기준 `medium_phone` 은 Google Play 이미지(Android 16 / API 36, `user` 빌드)로 만들어졌습니다.

## 3. 하이퍼바이저 드라이버(AEHD) 설치

`emulator -accel-check` 결과가 `hypervisor driver is not installed` 이면 설치합니다.

- `android sdk install "extras;google;Android_Emulator_Hypervisor_Driver"` 는 새 CLI 에서 `Package ... not found` 가 납니다.
- 대신 https://github.com/google/android-emulator-hypervisor-driver/releases 에서 `aehd-windows*.zip` 을 받습니다.
- **관리자 PowerShell** 에서 실행합니다. 재부팅은 필요 없습니다.

```powershell
$SDK = "$HOME\meonjalgwi-work\android-sdk"
$D = "$HOME\meonjalgwi-work\aehd"
Expand-Archive "$HOME\Downloads\aehd-windows*.zip" -DestinationPath $D -Force
Get-ChildItem $D -Recurse -Filter silent_install.bat | Select-Object -First 1 | ForEach-Object { cd $_.DirectoryName; .\silent_install.bat }
& "$SDK\emulator\emulator.exe" -accel-check   # "AEHD (version 2.2) is installed and usable."
```

![accel-check 결과](img/m8/accel-check.png)

## 4. 실행

C 드라이브 공간이 부족하면 `Not enough space to create userdata partition ... need 7372.80 MB` 로 바로 종료됩니다.
`-partition-size` 를 줄여도 필요 공간은 그대로였기 때문에, 가상 기기를 여유 있는 드라이브로 옮깁니다.

```powershell
$A = "D:\meonjalgwi-avd"
New-Item -ItemType Directory -Force $A | Out-Null
Move-Item "$HOME\.android\avd\medium_phone.avd" $A -Force
Move-Item "$HOME\.android\avd\medium_phone.ini" $A -Force
(Get-Content "$A\medium_phone.ini") -replace '^path=.*', "path=$A\medium_phone.avd" | Set-Content "$A\medium_phone.ini" -Encoding ascii
$env:ANDROID_AVD_HOME = $A
Start-Process "$SDK\emulator\emulator.exe" -ArgumentList "-avd medium_phone -partition-size 2047 -no-snapshot"
```

- `Start-Process` 로 띄우면 PowerShell 창을 닫아도 에뮬레이터가 꺼지지 않습니다.
- `-partition-size` 최댓값은 2047 입니다(2048 은 오류).
- `android emulator start` 는 오류 내용을 보여 주지 않습니다. 로그는 `$HOME\.android\medium_phone\emulator.log` 에 있습니다.
  - `Select-String -Path <log> -Pattern "FATAL|ERROR"`
- 첫 부팅은 1\~3분 걸립니다. 화면이 검은 것은 정상입니다. 중간에 `qemu-system-x86_64.exe 응답 없음` 창이 뜨면 "응답 대기"를 누릅니다.
부팅이 끝난 화면:

<img src="img/m8/emulator-home.png" alt="에뮬레이터 홈 화면" width="260">

- 창을 닫아 에뮬레이터가 두 개 떠 충돌하면 모두 끄고 다시 실행합니다.

```powershell
Get-Process qemu*, emulator* -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item "D:\meonjalgwi-avd\medium_phone.avd\*.lock" -Recurse -Force -ErrorAction SilentlyContinue
```

## 5. 확인

```powershell
adb devices                                   # emulator-5554  device
adb shell getprop ro.build.version.release    # 16
adb shell getprop ro.build.version.sdk        # 36
adb shell getprop ro.build.type               # user
adb shell getprop ro.build.version.security_patch
```

![getprop 결과](img/m8/getprop.png)

## 6. (선택) 테스트 앱 빌드 도구

일반 앱 권한으로 확인할 때 씁니다. 앱 소스는 저장소에 넣지 않습니다(L5).

```powershell
android --sdk=$SDK sdk list --all "build-tools*"
android --sdk=$SDK sdk install "platforms/android-36" "build-tools/36.0.0"
$B = "D:\meonjalgwi-build"; New-Item -ItemType Directory -Force $B | Out-Null
$ProgressPreference = 'SilentlyContinue'
Invoke-WebRequest "https://api.adoptium.net/v3/binary/latest/17/ga/windows/x64/jdk/hotspot/normal/eclipse" -OutFile "$B\jdk.zip"
Expand-Archive "$B\jdk.zip" -DestinationPath "$B\jdk" -Force
```

- 빌드 순서: `javac -source 8 -target 8 -classpath android.jar` → `d8 --min-api 28` → `aapt2 link` → APK 에 `classes.dex` 추가 → `zipalign` → `keytool` 로 디버그 키 생성 → `apksigner sign` → `adb install`
- `sdk list` 는 `--all` 을 붙여야 설치 가능한 패키지가 보입니다.

## 7. 정리 (공용 PC)

```powershell
adb emu kill
# 관리자 PowerShell
sc.exe stop aehd; sc.exe delete aehd
Remove-Item "D:\meonjalgwi-avd", "D:\meonjalgwi-build" -Recurse -Force -ErrorAction SilentlyContinue
# 이번 작업에서 만든 것만 지움 (다른 AVD·adb 설정은 그대로)
Remove-Item "$HOME\.android\avd\medium_phone.*", "$HOME\.android\medium_phone" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "$HOME\meonjalgwi-work" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "$HOME\Downloads\commandlinetools-win*.zip", "$HOME\Downloads\aehd-windows*.zip" -ErrorAction SilentlyContinue
```

## 겪은 오류

| 증상 | 원인 | 해결 |
|---|---|---|
| `phone isn't a valid profile` | 프로필 이름 | `--list-profiles` 의 이름(`medium_phone`) 사용 |
| `hypervisor driver is not installed` | AEHD 미설치 | GitHub 릴리스로 설치(관리자) |
| `Package ... not found` | 새 CLI 에 AEHD 패키지 없음 | GitHub 릴리스 사용 |
| `Not enough space ... need 7372.80 MB` | C 여유 공간 부족 | AVD 를 D 로 이동 + `ANDROID_AVD_HOME` |
| `partition-size (2048) must be between 10MB and 2047MB` | 최댓값 초과 | 2047 사용 |
| `android` 명령을 찾을 수 없음 | 새 창에 PATH 없음 | 1절 두 줄 다시 실행 |
| `systeminfo` 한글 깨짐 | 콘솔 인코딩 | `Get-CimInstance` 로 확인 |
