# aosp1day verify-avd: PC 에서 한 번에 실행 (Windows PowerShell 5.1)
#   설치(JDK·SDK·Android 17 ATD 이미지·하이퍼바이저 드라이버) -> 에뮬레이터 부팅(안정된 그래픽 설정 자동 선택)
#   -> 시험 앱 빌드·설치·실행 -> out\logcat.txt 수집
# 사용: run.bat 더블클릭 (관리자 권한으로 다시 열림). 결과 out\logcat.txt 를 judge 에 넣는다.
param(
    [string]$Api = "__API__",
    [string]$ImageKind = "__IMAGE_KIND__",
    [string]$Avd = "m8probe",
    [switch]$KeepEmulator
)
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
$PSDefaultParameterValues = @{"Invoke-WebRequest:ErrorAction" = "Stop"; "Expand-Archive:ErrorAction" = "Stop"; "Invoke-RestMethod:ErrorAction" = "Stop"}
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Out = Join-Path $Root "out"
New-Item -ItemType Directory -Force $Out | Out-Null
Start-Transcript -Path "$Out\run.log" -Force | Out-Null
function Step($m) { Write-Host "== $(Get-Date -Format HH:mm:ss) $m" -ForegroundColor Cyan }
$Pkg = "kr.meonjalgwi.m8probe"

try {
# ---------- 0. 작업 폴더 (이미 있으면 재사용, 없으면 가장 여유 있는 드라이브) ----------
$W = Get-PSDrive -PSProvider FileSystem | ForEach-Object { Join-Path $_.Root "meonjalgwi-work" } |
    Where-Object { Test-Path "$_\android-sdk" } | Select-Object -First 1
if (-not $W) {
    $drive = Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match '^[A-Z]:\\$' } | Sort-Object Free -Descending | Select-Object -First 1
    if ($drive.Free -lt 14GB) { throw "Need about 14GB free on one drive" }
    $W = Join-Path $drive.Root "meonjalgwi-work"
}
$Sdk = "$W\android-sdk"; $Jdk = "$W\jdk"
New-Item -ItemType Directory -Force $W, "$Sdk\cmdline-tools" | Out-Null
Step "work=$W"
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
"cpu=$($cpu.Name) virt=$($cpu.VirtualizationFirmwareEnabled) hypervisor=$((Get-CimInstance Win32_ComputerSystem).HypervisorPresent)"

# ---------- 1. JDK ----------
if (-not (Test-Path "$Jdk\bin\java.exe")) {
    Step "JDK 17 download"
    Invoke-WebRequest "https://aka.ms/download-jdk/microsoft-jdk-17-windows-x64.zip" -OutFile "$W\jdk.zip"
    Expand-Archive "$W\jdk.zip" "$W\jdk-tmp" -Force
    Move-Item (Get-ChildItem "$W\jdk-tmp" | Select-Object -First 1).FullName $Jdk
    Remove-Item "$W\jdk-tmp", "$W\jdk.zip" -Recurse -Force
}
$env:JAVA_HOME = $Jdk
$env:ANDROID_HOME = $Sdk; $env:ANDROID_SDK_ROOT = $Sdk; $env:ANDROID_AVD_HOME = "$W\avd"
$env:Path = "$Jdk\bin;$Sdk\cmdline-tools\latest\bin;$Sdk\platform-tools;$Sdk\emulator;" + $env:Path

# ---------- 2. SDK ----------
if (-not (Test-Path "$Sdk\cmdline-tools\latest\bin\sdkmanager.bat")) {
    Step "cmdline-tools download"
    Invoke-WebRequest "https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip" -OutFile "$W\clt.zip"
    Expand-Archive "$W\clt.zip" "$Sdk\cmdline-tools" -Force
    Rename-Item "$Sdk\cmdline-tools\cmdline-tools" latest
    Remove-Item "$W\clt.zip"
}
$yes = ("y`n" * 40)
$yes | sdkmanager --licenses | Out-Null
Step "find Android API $Api $ImageKind x86_64 image"
$list = sdkmanager --list 2>$null | Out-String
$img = [regex]::Matches($list, "system-images;android-$Api(\.\d+)?;$ImageKind;x86_64") | ForEach-Object { $_.Value } | Sort-Object -Unique | Select-Object -Last 1
if (-not $img) { throw "no image system-images;android-$Api;$ImageKind;x86_64" }
"image=$img"
Step "install packages (first time: several GB)"
$yes | sdkmanager --install "platform-tools" "emulator" $img "platforms;android-36" "build-tools;36.0.0" | Select-Object -Last 2

# ---------- 3. hypervisor ----------
$acc = & "$Sdk\emulator\emulator.exe" -accel-check 2>&1 | Out-String
if ($acc -notmatch "usable") {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw "NEED_ADMIN: 하이퍼바이저 드라이버(AEHD) 설치에 관리자 권한이 필요합니다. 이 폴더의 run.bat 을 한 번 실행한 뒤 다시 시도하세요 ($Root)" }
    Step "AEHD install"
    $rel = Invoke-RestMethod "https://api.github.com/repos/google/android-emulator-hypervisor-driver/releases/latest"
    $asset = $rel.assets | Where-Object { $_.name -like "*windows*.zip" } | Select-Object -First 1
    Invoke-WebRequest $asset.browser_download_url -OutFile "$W\aehd.zip"
    Expand-Archive "$W\aehd.zip" "$W\aehd" -Force
    $bat = Get-ChildItem "$W\aehd" -Recurse -Filter silent_install.bat | Select-Object -First 1
    Push-Location $bat.DirectoryName; cmd /c silent_install.bat; Pop-Location
}

# ---------- 4. AVD ----------
New-Item -ItemType Directory -Force $env:ANDROID_AVD_HOME | Out-Null
if (-not (Test-Path "$env:ANDROID_AVD_HOME\$Avd.avd")) {
    Step "create AVD $Avd"
    "no" | avdmanager create avd -n $Avd -k $img -d pixel_6 --force
    $cfg = "$env:ANDROID_AVD_HOME\$Avd.avd\config.ini"
    ((Get-Content $cfg) | Where-Object { $_ -notmatch '^disk\.dataPartition\.size' }) + "disk.dataPartition.size=8G" | Set-Content $cfg -Encoding ascii
}

# ---------- 5. build probe app (Gradle 없이) ----------
Step "build"
$BT = "$Sdk\build-tools\36.0.0"; $JAR = "$Sdk\platforms\android-36\android.jar"
$B = "$Out\build"
Remove-Item $B -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$B\classes", "$B\dex" | Out-Null
$manifest = (Get-Content "$Root\app\AndroidManifest.xml" -Raw) -replace '<manifest ', "<manifest package=`"$Pkg`" "
[System.IO.File]::WriteAllText("$B\AndroidManifest.xml", $manifest)
& "$BT\aapt2.exe" link -o "$B\base.apk" -I $JAR --manifest "$B\AndroidManifest.xml" --min-sdk-version 33 --target-sdk-version 36 --version-code 1 --version-name 1.0
if ($LASTEXITCODE -ne 0) { throw "aapt2 failed" }
$srcs = (Get-ChildItem "$Root\app\java" -Recurse -Filter *.java).FullName
javac --release 17 -encoding UTF-8 -cp $JAR -d "$B\classes" $srcs
if ($LASTEXITCODE -ne 0) { throw "javac failed" }
$classes = (Get-ChildItem "$B\classes" -Recurse -Filter *.class).FullName
& "$BT\d8.bat" --lib $JAR --min-api 33 --output "$B\dex" $classes
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$z = [System.IO.Compression.ZipFile]::Open("$B\base.apk", "Update")
[System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z, "$B\dex\classes.dex", "classes.dex") | Out-Null
$z.Dispose()
& "$BT\zipalign.exe" -f -p 4 "$B\base.apk" "$B\aligned.apk"
keytool -genkeypair -keystore "$B\debug.jks" -storepass android -keypass android -alias m8 -keyalg RSA -keysize 2048 -validity 365 -dname "CN=m8probe" 2>&1 | Out-Null
& "$BT\apksigner.bat" sign --ks "$B\debug.jks" --ks-pass pass:android --key-pass pass:android --out "$B\m8probe.apk" "$B\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }

# ---------- 6. emulator: 안정된 그래픽 설정 찾기 ----------
function Stop-Emu {
    cmd /c "adb emu kill >nul 2>&1"; Start-Sleep 5
    foreach ($n in "qemu-system-x86_64.exe", "qemu-system-x86_64-headless.exe", "emulator.exe", "netsimd.exe", "crashpad_handler.exe") { cmd /c "taskkill /F /IM $n >nul 2>&1" }
    Start-Sleep 3; cmd /c "adb kill-server >nul 2>&1"; cmd /c "adb start-server >nul 2>&1"
    for ($i = 0; $i -lt 10 -and ((adb devices | Out-String) -match "emulator-"); $i++) { Start-Sleep 3 }
}
function SysPid { "$(adb -s emulator-5554 shell pidof system_server 2>&1)".Trim() }
$base = "-avd $Avd -no-snapshot -no-audio -no-boot-anim -no-window -no-metrics -memory 4096 -cores 4"
$variants = @("-gpu swiftshader_indirect -feature -GLDMA,-GLDMA2", "-gpu swiftshader_indirect", "-gpu host -feature -GLDMA,-GLDMA2", "-gpu guest")
$okVar = ""
foreach ($v in $variants) {
    Step "emulator: $v"
    Stop-Emu
    $tag = $variants.IndexOf($v) + 1
    $emu = Start-Process "$Sdk\emulator\emulator.exe" -ArgumentList "$base $v" -PassThru `
        -RedirectStandardOutput "$Out\emu$tag-out.txt" -RedirectStandardError "$Out\emu$tag-err.txt"
    $t = 0; $booted = $false
    while ($t -lt 600) {
        Start-Sleep 10; $t += 10
        if ($emu.HasExited) { Write-Host "emulator exited"; break }
        if ("$(adb -s emulator-5554 shell getprop sys.boot_completed 2>&1)".Trim() -eq "1") { $booted = $true; break }
    }
    if (-not $booted) { continue }
    Step "booted after ${t}s; settle 30s, stability 2 min"
    Start-Sleep 30
    $p0 = SysPid; $stable = $p0 -match '^\d+$'
    for ($i = 0; $i -lt 8 -and $stable; $i++) { Start-Sleep 15; $p = SysPid; Write-Host "  system_server $p"; if ($p -ne $p0) { $stable = $false } }
    if ($stable) { $okVar = $v; break }
}
if (-not $okVar) { throw "no stable emulator setting (see out\emu*-out.txt)" }
"variant=$okVar" | Out-File "$Out\variant.txt" -Encoding ascii

# ---------- 7. install, run, collect ----------
cmd /c "adb logcat -G 16M >nul 2>&1"
# 빌드마다 서명 키가 새로 만들어지므로 예전 시험 앱을 먼저 지운다 (INSTALL_FAILED_UPDATE_INCOMPATIBLE 방지)
cmd /c "adb uninstall $Pkg >nul 2>&1"
$r = cmd /c "adb install -r `"$B\m8probe.apk`" 2>&1" | Out-String; Write-Host $r.Trim()
if ($r -notmatch "Success") { throw "install failed" }
cmd /c "adb shell dumpsys package $Pkg > `"$Out\package.txt`" 2>&1"
Step "run probes"
adb shell am start -n "$Pkg/.MainActivity" --ez auto true
$done = $false
for ($t = 0; $t -lt 300; $t += 5) {
    Start-Sleep 5
    if ((adb logcat -d -s M8PROBE:I 2>&1 | Out-String) -match "ALL\|DONE") { $done = $true; break }
}
Start-Sleep 3
cmd /c "adb logcat -d -b all -v threadtime > `"$Out\logcat.txt`" 2>&1"
Step "ALL DONE (probes finished=$done) -> out\logcat.txt"
if (-not $KeepEmulator) { Step "stop emulator"; Stop-Emu }
} catch {
    Write-Host "RUN FAILED: $_" -ForegroundColor Red
    $failed = $true
} finally {
    Stop-Transcript | Out-Null
}
if ($failed) { exit 1 }
