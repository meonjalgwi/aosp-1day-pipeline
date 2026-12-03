# sources/ - READY CVE 패치 전·후 원본 소스

1주차 A 작업(#37)의 산출물, 2주차 A(#40)에서 CVE-2025-0086 추가. B 추출기(`aosp1day extract <CVE>`)의 기본 입력 경로입니다.
`dataset/cve_inventory.json` 에서 `READY` 인 CVE 는 모두 여기에 전·후 소스가 있습니다.

## 구조

```
sources/<CVE>/
  before/<저장소 상대 경로>   # 부모 커밋(parent_commit) 시점의 원본 파일 전체
  after/<저장소 상대 경로>    # 패치 커밋(commit) 시점의 원본 파일 전체
  patch.diff                 # git diff <parent> <commit>
  source.json                # 커밋·출처·파일 sha256 메타데이터
```

- 패치가 바꾼 파일만 넣었고, 발췌하지 않은 **원본 전체**라서 줄 번호가 Gitiles 원본과 같습니다.
- 원본은 AOSP GitHub 미러(`aosp-mirror/platform_frameworks_base`)에서 같은 커밋 해시로 받았습니다.

## 목록

| CVE | 패치 유형 | 패치 커밋 | 부모 커밋 | 변경 파일 | 공지 |
| --- | --- | --- | --- | --- | --- |
| CVE-2023-40105 (기준선) | GUARD_ADDITION | `935eb5ed6be3` | `08f9c3837384` | ActivityManagerService.java | ASB 2023-11 |
| CVE-2024-0037 (기준선) | GUARD_ADDITION | `55fc00a0788e` | `3e88d987235f` | autofill Helper.java · RemoteInlineSuggestionViewConnector.java · SaveUi.java | ASB 2024-02 |
| CVE-2023-40094 | GUARD_ADDITION | `1120bc7e5117` | `d21ffbe8a2ee` | ActivityTaskManagerService.java · IActivityTaskManager.aidl | ASB 2023-12 |
| CVE-2023-40111 | PRECONDITION_ADDITION | `55d3d57cbffc` | `7ac1135a7f85` | MediaSessionRecord.java · MediaSession.java | ASB 2023-11 |
| CVE-2023-40109 | API_REPLACEMENT | `387d258cf10a` | `935eb5ed6be3` | UsbConfiguration.java | ASB 2023-11 |
| CVE-2025-0086 (2주차 추가) | PRECONDITION_ADDITION | `c1aa9e662464` | `7ba8c8f63f1b` | AccountManagerService.java | ASB 2025-03 |

## 해시와 줄바꿈 (Windows)

- `source.json` 의 `*_sha256` 은 **Git 에 저장된 원본(LF 줄바꿈) 바이트** 기준입니다.
- 리포 루트 `.gitattributes` 가 `sources/**` 를 LF 로 고정하므로, Windows 에서 `core.autocrlf` 가 켜져 있어도 LF 로 체크아웃됩니다.
- 해시 확인 (리포 루트에서):

```bash
python sources/verify_sources.py              # 전체
python sources/verify_sources.py CVE-2023-40105
```

- `.gitattributes` 가 생기기 전에 Windows 에서 받아 둔 폴더는 이미 CRLF 로 바뀌어 있고, pull 해도 저절로 바뀌지 않습니다. 검증이 "CRLF 로 바뀜" 으로 실패하면 Git Bash 또는 WSL 에서 리포 루트 기준으로 아래를 실행하세요. `sources/CVE-*` 폴더만 지웠다가 Git 원본으로 다시 받으므로 다른 작업 파일에는 영향이 없습니다.

```bash
rm -rf sources/CVE-*
git checkout -- sources
python sources/verify_sources.py
```

## 재생성

```bash
git init aosp-fb && cd aosp-fb
git remote add origin https://github.com/aosp-mirror/platform_frameworks_base.git
git fetch --depth=2 --filter=blob:none origin <commit>
git show <parent>:<path> > before/<path>; git show <commit>:<path> > after/<path>
git diff <parent> <commit> > patch.diff
```
