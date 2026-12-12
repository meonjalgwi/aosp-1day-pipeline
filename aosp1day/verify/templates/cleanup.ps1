# 공용 PC 정리: 에뮬레이터 끄기, meonjalgwi-work(SDK·이미지·AVD)·.android 삭제
foreach ($d in Get-PSDrive -PSProvider FileSystem) {
    $W = Join-Path $d.Root "meonjalgwi-work"
    if (Test-Path "$W\android-sdk\platform-tools\adb.exe") { cmd /c "`"$W\android-sdk\platform-tools\adb.exe`" emu kill >nul 2>&1" }
}
Start-Sleep 5
foreach ($n in "qemu-system-x86_64.exe", "qemu-system-x86_64-headless.exe", "emulator.exe", "netsimd.exe", "crashpad_handler.exe", "adb.exe") { cmd /c "taskkill /F /IM $n >nul 2>&1" }
Start-Sleep 3
foreach ($d in Get-PSDrive -PSProvider FileSystem) {
    $W = Join-Path $d.Root "meonjalgwi-work"
    if (Test-Path $W) { Write-Host "delete $W"; Remove-Item $W -Recurse -Force -ErrorAction SilentlyContinue }
}
foreach ($d in "$HOME\meonjalgwi-work", "$HOME\.android") {
    if (Test-Path $d) { Write-Host "delete $d"; Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
}
Write-Host "This folder (with out\logcat.txt) is left as is. Delete it yourself after copying the results."
Write-Host "CLEANUP DONE"
