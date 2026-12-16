# 변종 후보 보고서 (공개용)

- 스캔 대상: `008444ab4b0b`
- 후보: 35건, 도달성 필터 후 31건 (none·guarded 제외. 목록에는 모두 표시), 일반 앱 경로 후보(resolved·unknown) 31건
- 판정: 오탐(fp) 34, 판단 보류(hold) 1
- 도달성: guarded 1, none 3, resolved 13, unknown 18
- 오탐 이유: INTERNAL_ONLY 21, INTERPROCEDURAL_GUARD 5, NO_SECURITY_EFFECT 4, DUPLICATE 2, GUARD_NOT_IN_DICT 1, SOURCE_NOT_APP 1
- 공개용: 오탐으로 확인된 후보만 위치를 남기고, 나머지는 위치·코드를 지웠습니다 (책임 있는 공개, L5).

## 규칙

| CVE | 템플릿 | 검증 | 파싱 파일 | 후보 |
|---|---|---|---|---|
| CVE-2023-40105 | perm_guard | PASS | 2/3833 | 0 |
| CVE-2024-0037 | perm_guard | PASS | 11/3833 | 2 |
| CVE-2023-40111 | api_guard | PASS | 583/3833 | 1 |
| CVE-2023-40109 | api_usage | PASS | 32/7724 | 1 |
| CVE-2023-40094 | perm_guard | PASS | 14/3833 | 31 |

## 원래 CVE 패치 (근거)

- **CVE-2023-40094** GUARD_ADDITION `1120bc7e5117` (platform/frameworks/base)
  - 추가: `ActivityTaskManagerService.java:3398 mAmInternal.enforceCallingPermission(CONTROL_KEYGUARD, "unlock keyguard")`
- **CVE-2023-40109** API_REPLACEMENT `387d258cf10a` (platform/frameworks/base)
  - 추가: `UsbConfiguration.java:175 in.readParcelableArray(UsbInterface.class.getClassLoader(), UsbInterface.class)`
- **CVE-2023-40111** PRECONDITION_ADDITION `55d3d57cbffc` (platform/frameworks/base)
  - 추가: `MediaSessionRecord.java:1066 if (pi != null && pi.isActivity()) return`
- **CVE-2024-0037** GUARD_ADDITION `55fc00a0788e` (platform/frameworks/base)
  - 추가: `RemoteInlineSuggestionViewConnector.java:80 Helper.sanitizeSlice(mInlinePresentation.getSlice())`
  - 추가: `SaveUi.java:447 Helper.sanitizeRemoteView(batchUpdates.getUpdates())`

## 후보

### 1. CVE-2023-40109 판단 보류(hold)

- ID: `CVE-2023-40109:masked-2`
- 규칙: CVE-2023-40109-api_usage (api_usage)
- 위치: (비공개: L5)
- 탐지 API: `(비공개: L5)`
- 누락으로 본 검사: 안전 API: readParcelableArray(2)
- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))

### 2. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:masked-1`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: (비공개: L5)
- 탐지 API: `(비공개: L5)`
- 누락으로 본 검사: PERMISSION
- 도달성: resolved (Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음))
- 오탐 이유: NO_SECURITY_EFFECT - (비공개: L5)

### 3. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:dae957b92285`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/ActivityTaskManagerService.java:3575` ActivityTaskManagerService.setLockScreenShownLocked(boolean,boolean)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRootWindowContainer.forAllDisplays(displayContent ->{mKeyguardController.setKeyguardShown(displayContent.getDisplayId(), keyguardShowing, aodShowing);})
```

- 도달성: resolved (Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음))
- 오탐 이유: INTERPROCEDURAL_GUARD - [android17 확인] 호출자 2곳 모두 상위 검사: ActivityTaskManagerService.java:3538 setLockScreenShown 의 checkCallingPermission(DEVICE_POWER), WindowOrganizerController.applyKeyguardState(2182) 는 applyHierarchyOp(1482) 를 거쳐 applyTransaction(247)·startTransition(319)·finishTransition(492) 의 enforceTaskPermission 뒤에서만 불리고, TaskFragmentOrganizer 경로는 enforceTaskFragmentOrganizerPermission(2749) 이 이 op 를 SecurityException 으로 막음

### 4. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:76f39a2fc046`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/ActivityTaskManagerService.java:4419` ActivityTaskManagerService.startRunningVoiceLocked(IVoiceInteractionSession,int)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRootWindowContainer.forAllDisplays(DisplayContent::wakeIfNeeded)
```

- 도달성: resolved (Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음))
- 오탐 이유: INTERNAL_ONLY - [android17 확인] 호출자 onLocalVoiceInteractionStartedLocked 는 ActivityTaskManagerService.LocalService(6945).onLocalVoiceInteractionStarted(7088) 와 내부 setLastResumedActivityUncheckLocked(5916) 에서만 불림. 앱 Binder 진입점 아님

### 5. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:1e783198e258`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/ActivityTaskManagerService.java:4428` ActivityTaskManagerService.finishRunningVoiceLocked()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRootWindowContainer.forAllDisplays(DisplayContent::sleepIfNeeded)
```

- 도달성: resolved (Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음))
- 오탐 이유: INTERNAL_ONLY - [android17 확인] 호출자 setLastResumedActivityUncheckLocked(5918, 내부), Task.finishIfVoiceActivity(private static)

### 6. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:0adbb129bb1a`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/ActivityTaskSupervisor.java:2190` ActivityTaskSupervisor.shutdownLocked(int)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRootWindowContainer.forAllDisplays(display -> display.setIsSleeping(true))
```

- 도달성: guarded (확인한 경로가 모두 필요한 검사로 막힘)
- 오탐 이유: INTERNAL_ONLY - [android17 확인] ActivityTaskManagerService.LocalService.shuttingDown(7487) 에서만 불림. 그 밖 grep 결과는 이름만 같은 다른 클래스

### 7. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:486d11e4798d`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/DesktopModeLaunchParamsModifier.java:444` DesktopModeLaunchParamsModifier.isInProjectedMode()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mAtms.mRootWindowContainer.forAllDisplays(dc ->{if(dc != defaultDisplay){hasDesktopDisplay[0]|= isDesktopModeSupportedOnDisplay(dc);}})
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: NO_SECURITY_EFFECT - forAllDisplays 로 boolean 만 계산하는 읽기 전용 메서드

### 8. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:0974c85332c4`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/DisplayContent.java:7112` DisplayContent.remove()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mAtmService.mRootWindowContainer.forAllDisplays(DisplayContent::sleepIfNeeded)
```

- 도달성: resolved (Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음))
- 오탐 이유: INTERNAL_ONLY - 디스플레이 제거 처리(DisplayManager 콜백 경로). grep 결과 15개는 이름만 같은 remove() 호출

### 9. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:558c67679690`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/DisplayUpdater.java:208` DisplayUpdater.updateContentModeIfNeeded(Transition)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRootWindowContainer.forAllDisplays(displayContent ->{final boolean displayContentInReparentTransition = transition != null && ENABLE_DISPLAY_DISCONNECT_INTERACTION.isTrue()&&(transition.isDestinationForDisconnectDisplay(displayContent.mDisplayId)|| transition.isDisconnectDisplaySource(displayContent.mDisplayId));if(!displayContentInReparentTransition){displayContent.updateContentMode();}})
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: INTERNAL_ONLY - DisplayUpdater.onDisplaysChanged(DisplayManager 리스너)에서만 불림

### 10. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:c99658570773`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/DisplayUpdater.java:325` DisplayUpdater.applyDisplayInfos(Transition,SparseArray)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRootWindowContainer.forAllDisplays(displayContent ->{final int displayId = displayContent.getDisplayId();if(!newDisplayInfos.contains(displayId)){if(displayContent.isDefaultDisplay){throw new IllegalArgumentException("Can't remove the primary display.");}if(!handleReparentOnRemoveIfNeeded(transition, displayContent, displayChanges)){transition.collectExistenceChange(displayContent);removeDisplayContent(displayContent);transition.setReady(displayContent, true);}if(DEBUG){debugLog.append("- Removed[id=").append(displayId).append("]\n");}}})
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: INTERNAL_ONLY - DisplayUpdater.onDisplaysChanged(DisplayManager 리스너)에서만 불림

### 11. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:adecc7391a5a`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/DisplayWindowListenerController.java:52` DisplayWindowListenerController.registerListener(IDisplayWindowListener)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mService.mAtmService.mRootWindowContainer.forAllDisplays((displayContent)->{displayIds.add(displayContent.mDisplayId);})
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: INTERPROCEDURAL_GUARD - [android17 확인] 유일한 호출자 WindowManagerService.registerDisplayWindowListener(5628) 가 5629 에서 mAtmService.enforceTaskPermission 후 호출. 반환값도 디스플레이 id 목록뿐

### 12. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:0f685d99fb28`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/DragState.java:470` DragState.InputInterceptor.InputInterceptor(Display)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mService.mRoot.forAllDisplays(dc ->{dc.getDisplayRotation().pause();})
```

- 도달성: resolved (Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음))
- 오탐 이유: NO_SECURITY_EFFECT - 앱 자신의 drag 동안 회전 일시정지. 의도된 동작

### 13. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:c532892b6922`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/DragState.java:485` DragState.InputInterceptor.tearDown()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mService.mRoot.forAllDisplays(dc ->{dc.getDisplayRotation().resume();})
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: NO_SECURITY_EFFECT - drag 종료 후 회전 재개. 의도된 동작

### 14. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:8de4d59581d6`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/InputManagerCallback.java:162` InputManagerCallback.notifyConfigurationChanged()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mService.mRoot.forAllDisplays(DisplayContent::sendNewConfiguration)
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: INTERNAL_ONLY - [android17 확인] InputManagerService.notifyInputDevicesChanged(2640, '// Native callback') 에서만 불림

### 15. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:772d7d28243d`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/RootWindowContainer.java:2981` RootWindowContainer.updateDisplayImePolicyCache()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
forAllDisplays(dc ->{displayImePolicyMap.put(dc.getDisplayId(), dc.getImePolicy());displayImeFallbackDisplayMap.put(dc.getDisplayId(), dc.getImeFallbackDisplayId());})
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: INTERNAL_ONLY - 디스플레이 IME 정책 캐시 갱신. 호출자 모두 내부 설정 경로

### 16. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:94d7080fdbb5`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/RootWindowContainer.java:877` RootWindowContainer.performSurfacePlacement()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
forAllDisplays(dc ->{dc.getInputMonitor().updateInputWindowsLw(true);dc.updateSystemGestureExclusion();dc.updateKeepClearAreas();})
```

- 도달성: resolved (Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음))
- 오탐 이유: INTERNAL_ONLY - WindowSurfacePlacer 레이아웃 루프. 앱이 직접 부르지 않음

### 17. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:a76ecdaebcfb`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/RunningTasks.java:76` RunningTasks.getTasks(int,List,int,RecentTasks,WindowContainer,int,ArraySet)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
((RootWindowContainer)root).forAllDisplays(dc ->{final Task focusedTask = dc.mFocusedApp != null ? dc.mFocusedApp.getTask(): null;if(focusedTask != null){mTmpFocusedTasks.add(focusedTask);}processTaskInWindowContainer(dc);})
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: GUARD_NOT_IN_DICT - RunningTasks.java:863-867 callingUid·FLAG_ALLOWED·FLAG_CROSS_USERS 로 결과를 걸러냄(메서드 안 필터). 사전 Guard 호출 모양이 아니라 놓침

### 18. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:8cd6a867c5e6`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/TaskRestorationController.java:136` TaskRestorationController.restoreUserVisibleTasks(int)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRootWindowContainer.forAllDisplays(display ->{if(shouldIgnoreDisplayForTaskRestoration(display)){return;}if(!getUserManagerInternal().isUserVisible(userId, display.mDisplayId)){return;}boolean restored = false;if(userTasks != null){final IntArray rootTaskIdsToRestore = userTasks.get(display.mDisplayId);if(rootTaskIdsToRestore != null){for(int j = 0;j < rootTaskIdsToRestore.size();j++){final Task rootTask = mRootWindowContainer.getRootTask(rootTaskIdsToRestore.get(j));if(restoreRootTaskOnDisplay(rootTask, display.mDisplayId)){restored = true;}}}}if(!restored && display.getDefaultTaskDisplayArea().canHostHomeTask()){mRootWindowContainer.resumeHomeActivity(null, "switchUserOnDisplay", display.getDefaultTaskDisplayArea());}})
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: INTERNAL_ONLY - [android17 확인] [17] 과 같은 경로

### 19. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:0b8e559493d3`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/TaskRestorationController.java:70` TaskRestorationController.saveUserVisibleTasks(int)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRootWindowContainer.forAllDisplays(displayContent ->{if(shouldIgnoreDisplayForTaskRestoration(displayContent)){return;}if(!isDisplayVisibleToCurrentUser(displayContent.mDisplayId)){return;}final IntArray visibleRootTasks = new IntArray();displayContent.forAllRootTasks(rootTask ->{if(rootTask.isVisible()){visibleRootTasks.add(rootTask.getRootTaskId());}}, false);if(visibleRootTasks.size()> 0){visibleRootTasksPerDisplay.put(displayContent.mDisplayId, visibleRootTasks);}})
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: INTERNAL_ONLY - [android17 확인] RootWindowContainer.switchUser(2070) <- ActivityTaskManagerService.LocalService.switchUser(8330) <- WindowManagerService 사용자 전환. 앱 진입점 아님

### 20. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:f960e191498d`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/WindowManagerConstants.java:104` WindowManagerConstants.WindowManagerConstants(WindowManagerService,DeviceConfigInterface)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
service.mRoot.forAllDisplays(DisplayContent::updateSystemGestureExclusionLimit)
```

- 도달성: none (Binder 진입점까지 가는 경로 없음)
- 오탐 이유: INTERNAL_ONLY - WindowManagerService 생성자에서 DeviceConfig 콜백으로만 불림

### 21. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:9947533aa529`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/WindowManagerService.java:1070` WindowManagerService.SettingsObserver.updateDisplaySettingsLocation()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRoot.forAllDisplays(display ->{mDisplayWindowSettings.applySettingsToDisplayLocked(display);display.reconfigureDisplayLocked();})
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: INTERNAL_ONLY - Settings.Global 옵저버. 해당 설정 쓰기는 WRITE_SECURE_SETTINGS 필요

### 22. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:e9e4a1b8378c`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/WindowManagerService.java:1693` WindowManagerService.onInputDevicesChanged()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRoot.forAllDisplays(dc -> dc.reapplyMagnificationSpec(t))
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: INTERNAL_ONLY - [android17 확인] IWindowManager.aidl 에 없음. InputManagerCallback.notifyConfigurationChanged 에서 불림

### 23. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:06676fb0066d`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/WindowManagerService.java:4260` WindowManagerService.switchUserInternal(int)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRoot.forAllDisplays(display ->{mDisplayWindowSettings.applySettingsToDisplayLocked(display);display.reconfigureDisplayLocked();if(DesktopExperienceFlags.ENABLE_DISPLAY_CONTENT_MODE_MANAGEMENT.isTrue()){display.updateShouldShowSystemDecorations();}})
```

- 도달성: resolved (Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음))
- 오탐 이유: INTERNAL_ONLY - [android17 확인] 호출자 startUserSwitchTransition 이 IWindowManager.aidl 에 없음 (시스템 내부 사용자 전환)

### 24. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:6181a42c1109`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/WindowManagerService.java:4438` WindowManagerService.performEnableScreen()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRoot.forAllDisplays(dc ->{if(dc.mDisplay.getType()== Display.TYPE_INTERNAL){dc.setMaxUiWidth(mMaxUiWidth);dc.reconfigureDisplayLocked();}})
```

- 도달성: resolved (Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음))
- 오탐 이유: INTERNAL_ONLY - [android17 확인] 호출자 enableScreenAfterBoot·performBootTimeout·showBootMessage 가 IWindowManager.aidl 에 없음 (부팅 처리)

### 25. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:c897b14619de`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/WindowManagerService.java:6162` WindowManagerService.displayReady()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRoot.forAllDisplays(DisplayContent::reconfigureDisplayLocked)
```

- 도달성: none (Binder 진입점까지 가는 경로 없음)
- 오탐 이유: INTERNAL_ONLY - [android17 확인] displayReady 가 IWindowManager.aidl 에 없음. SystemServer.startOtherServices 에서만 불림

### 26. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:745f10158a39`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/WindowManagerService.java:7604` WindowManagerService.dumpWindowsLocked(PrintWriter,boolean,ArrayList)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRoot.forAllDisplays(dc ->{final int displayId = dc.getDisplayId();pw.print(" Minimum task size of display#");pw.print(displayId);pw.print(' ');pw.println(dc.mMinSizeOfResizeableTaskDp);})
```

- 도달성: none (Binder 진입점까지 가는 경로 없음)
- 오탐 이유: INTERPROCEDURAL_GUARD - [android17 확인] dump(7772) 가 7773 DumpUtils.checkDumpPermission 후 PriorityDump 로 doDump 호출. 출력만 함

### 27. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:57dbb27644d1`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/WindowManagerService.java:8015` WindowManagerService.onOverlayChanged()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRoot.forAllDisplays(dc -> dc.getDisplayPolicy().updateCurrentUserResources())
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: INTERNAL_ONLY - [android17 확인] onOverlayChanged 가 IWindowManager.aidl 에 없음

### 28. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:978bcee62194`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/WindowManagerService.java:8016` WindowManagerService.onOverlayChanged()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRoot.forAllDisplays(dc -> dc.getDisplayPolicy().onResourcesUpdated())
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: DUPLICATE - [26] 과 같은 메서드의 다른 forAllDisplays 호출 줄

### 29. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:af7ae89200ca`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/WindowManagerService.java:8019` WindowManagerService.onOverlayChanged()
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRoot.forAllDisplays(dc -> dc.getDisplayPolicy().onOverlayChanged())
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: DUPLICATE - [26] 과 같은 메서드의 다른 forAllDisplays 호출 줄

### 30. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:6ab153f7cc56`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/WindowManagerService.java:8903` WindowManagerService.LocalService.updateImeTargetWindow(IBinder)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRoot.forAllDisplays(display ->{if(display.getDisplayId()!= currentDisplayId){display.setImeInputTarget(null);}})
```

- 도달성: resolved (Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음))
- 오탐 이유: INTERNAL_ONLY - [android17 확인] WindowManagerService.LocalService.updateImeTargetWindow (WindowManagerInternal)

### 31. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:cc8fcc1d8f19`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/WindowManagerService.java:9541` WindowManagerService.LocalService.addRefreshRateRangeForPackage(String,float,float)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRoot.forAllDisplays(dc -> dc.getDisplayPolicy().getRefreshRatePolicy().addRefreshRateRangeForPackage(packageName, minRefreshRate, maxRefreshRate))
```

- 도달성: resolved (Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음))
- 오탐 이유: INTERNAL_ONLY - [android17 확인] WindowManagerService.LocalService.addRefreshRateRangeForPackage (WindowManagerInternal)

### 32. CVE-2023-40094 오탐(fp)

- ID: `CVE-2023-40094:dcdc02f378ab`
- 규칙: CVE-2023-40094-perm_guard (perm_guard)
- 위치: `services/core/java/com/android/server/wm/WindowManagerService.java:9550` WindowManagerService.LocalService.removeRefreshRateRangeForPackage(String)
- 탐지 API: `forAllDisplays`
- 누락으로 본 검사: PERMISSION
- 판단 근거: missing_guard_before_sink

```java
mRoot.forAllDisplays(dc -> dc.getDisplayPolicy().getRefreshRatePolicy().removeRefreshRateRangeForPackage(packageName))
```

- 도달성: resolved (Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음))
- 오탐 이유: INTERNAL_ONLY - [android17 확인] WindowManagerService.LocalService.removeRefreshRateRangeForPackage (WindowManagerInternal)

### 33. CVE-2023-40111 오탐(fp)

- ID: `CVE-2023-40111:fbd3f78cc924`
- 규칙: CVE-2023-40111-api_guard (api_guard)
- 위치: `services/core/java/com/android/server/media/MediaSessionService.java:2934` MediaSessionService.SessionManagerImpl.dispatchMediaKeyEventLocked(String,int,int,boolean,KeyEvent,boolean)
- 탐지 API: `create`
- 누락으로 본 검사: 조건: isActivity
- 판단 근거: missing_precondition_before_api

```java
MediaButtonReceiverHolder.create(mCurrentFullUserRecord.mFullUserId, pi, "")
```

- 도달성: resolved (Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음))
- 오탐 이유: SOURCE_NOT_APP - [android17 확인] PendingIntent 는 mCustomMediaKeyDispatcher.getMediaButtonReceiver 가 돌려줌. 디스패처는 시스템 클래스패스의 클래스를 리플렉션으로 만든 객체라 PendingIntent 를 앱이 직접 넘기지 않음 (원 CVE 는 앱이 넘긴 PendingIntent)

### 34. CVE-2024-0037 오탐(fp)

- ID: `CVE-2024-0037:9d5a26896452`
- 규칙: CVE-2024-0037-perm_guard (perm_guard)
- 위치: `services/autofill/java/com/android/server/autofill/RemoteInlineSuggestionRenderService.java:92` RemoteInlineSuggestionRenderService.renderSuggestion(IInlineSuggestionUiCallback,InlinePresentation,int,int,IBinder,int,int,int)
- 탐지 API: `renderSuggestion`
- 누락으로 본 검사: URI_USER_BOUNDARY
- 판단 근거: missing_guard_before_sink

```java
s.renderSuggestion(callback, presentation, width, height, hostInputToken, displayId, userId, sessionId)
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: INTERPROCEDURAL_GUARD - [android17 확인] 유일한 호출자 RemoteInlineSuggestionViewConnector.renderSuggestion(89) 이 91 에서 Helper.sanitizeSlice(...) == null 이면 중단 후 97 에서 호출

### 35. CVE-2024-0037 오탐(fp)

- ID: `CVE-2024-0037:cdae0b8cce65`
- 규칙: CVE-2024-0037-perm_guard (perm_guard)
- 위치: `services/autofill/java/com/android/server/autofill/ui/RemoteInlineSuggestionUi.java:150` RemoteInlineSuggestionUi.handleRequestSurfacePackage()
- 탐지 API: `renderSuggestion`
- 누락으로 본 검사: URI_USER_BOUNDARY
- 판단 근거: missing_guard_before_sink

```java
mRemoteInlineSuggestionViewConnector.renderSuggestion(mWidth, mHeight, mInlineSuggestionUiCallback)
```

- 도달성: unknown (판단 못 함 (콜백·Handler·탐색 상한 등))
- 오탐 이유: INTERPROCEDURAL_GUARD - [android17 확인] 호출 대상 RemoteInlineSuggestionViewConnector.renderSuggestion 안 91 에서 sanitizeSlice 검사 (CVE-2024-0037 수정 위치)

## 한계

- 정적 분석 결과입니다. 동적 재현으로 확인하지 않았습니다.
- 도달성은 근사 판정입니다. 콜백·Handler·메서드 참조를 거치면 `unknown` 으로 남깁니다.
- 판정(tp·fp·hold)은 사람이 코드를 확인해 붙였습니다 (`labels.json`).
