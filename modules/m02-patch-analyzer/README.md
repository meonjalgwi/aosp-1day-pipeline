# M2. Patch Analyzer - 패치 분석

- 주차: 3주
- 담당: 현아 ([@gusdkcjs4](https://github.com/gusdkcjs4))
- 기능명세: [docs/feature-spec.md](../../docs/feature-spec.md) F-201~F-204

## 입력 / 출력

- 입력: `cve.json`
- 출력: `patch_analysis.json`

## 진행 상태

- [ ] 기준선 CVE 수동 분석 정답 데이터 작성
- [ ] Tree-sitter로 변경 클래스·메서드 추출
- [ ] 변경 유형 분류 (권한 검사/입력 검증/조건문/예외 처리)
- [ ] 권한 검사 API 인식
- [ ] 정답 데이터와 비교

## 설계 뼈대 (코드)

- 구현 위치: [`aosp1day/stages/m02_patch_analyzer.py`](../../aosp1day/stages/m02_patch_analyzer.py)
- 클래스: `PatchAnalyzer`
- CLI: `aosp1day analyze <CVE-ID>`

## 1주차(11/24~30) B - 수정 유형 분석·패턴 추출 (나연)

| 산출물 | 위치 | 설명 |
| --- | --- | --- |
| 정답 데이터 (**초안, 셋 합의 필요**) | [`baselines/ground_truth.json`](../../baselines/ground_truth.json) | 기준선 2건(CVE-2023-40105, CVE-2024-0037). 공통 형식(`patch`/`vuln_pattern`/`rule`) + 합의용 `manual`(변경 메서드, 패치 전 문제 조건, 복구된 보안 조건, 탐지 위치) |
| Guard 사전 초안 | [`config/guard_dictionary.json`](../../config/guard_dictionary.json) | `PERMISSION` · `CALLER_UID` · `UID_PACKAGE_BINDING` · `APP_OPS` · `CROSS_USER` · `URI_USER_BOUNDARY` · `BINDER_IDENTITY` |
| 추출기 | [`aosp1day/analysis/`](../../aosp1day/analysis/) | Tree-sitter 로 변경 클래스·메서드, 추가·삭제 조건문, 호출 API, 추가된 보안 검사 추출 + `pattern_type` 분류 |
| 패턴 | [`patterns/<CVE>.json`](../../patterns/) | 추출기 출력. 공통 형식 그대로라 C 가 `ground_truth.json` 대신 바로 읽을 수 있다. `rule` 은 비워 두고 C 가 채움. 세부 추출 결과는 `analysis` |

```bash
pip install -e ".[analysis,dev]"
aosp1day extract CVE-2023-40105                       # sources/CVE-2023-40105 -> patterns/CVE-2023-40105.json
pytest tests/test_extractor.py                                                                   # 정답 데이터와 비교
```

- 입력 폴더 구조는 A 산출물과 같다: `sources/<CVE>/{before,after}/<저장소 상대 경로>`, 있으면 `sources/<CVE>/patch.diff` (없으면 before/after 를 직접 비교).
- `patch` 블록 (#46): 커밋·부모·저장소는 `sources/<CVE>/source.json`, `support_status`·`exclude_reason` 은 **A 의 `dataset/cve_inventory.json` 이 기준**이라 거기서 읽는다. `source.json` 의 CVE 와 요청 CVE 가 다르면 `SOURCE_CVE_MISMATCH`.
- `vuln_pattern` 의 Guard·Sink·Target API·unsafe/safe API 에는 `receiver`·`args` 가 구조화된 필드로 들어간다 (C 가 `snippet` 문자열을 다시 파싱하지 않도록, #49 리뷰).
- **`pattern_type` 규칙** (메서드 단위, 위에서부터): `GUARD_ADDITION`(사전 Guard 호출 지점이 늘어남, 같은 커밋의 헬퍼는 2단계까지 따라감) → `PRECONDITION_ADDITION`(사전엔 없지만 return/throw/continue 로 끝나는 if 추가) → `API_REPLACEMENT`(같은 이름 호출의 인자 수만 바뀜) → `OTHER`. **분류가 안 되면 추측하지 않고 `OTHER`.** `BINDER_IDENTITY` 만 늘어난 것은 Guard 추가로 보지 않는다.
- 템플릿 대응(`analysis.suggested_template`): `GUARD_ADDITION`→`perm_guard`, `PRECONDITION_ADDITION`→`api_guard`, `API_REPLACEMENT`→`api_usage` (T1 템플릿 3종. T1·T2·T3 는 규칙 생성 단계 이름).
- `vuln_pattern` 의 `sink` · `precondition` · `target_api` · `unsafe_api` · `safe_api` 는 위치가 여러 곳일 수 있어 **리스트**다. `source` 는 정적으로 확정하지 않고 변경 메서드 파라미터를 후보(`status: candidate`)로만 남긴다 - 확정값은 `ground_truth.json`.
- 헬퍼는 receiver 가 없거나 `this`·헬퍼의 클래스 이름일 때만 따라간다 (`pm.getPackageUid(..)` 처럼 다른 객체 호출은 이름이 같아도 안 따라감). 익명 클래스 메서드는 `<바깥 메서드>.new <타입>#<순번>` 으로 구분한다 (#45).
- Guard 비교는 유형 집합이 아니라 **(유형, 호출 이름) 개수**로 한다. CVE-2024-0037 `SaveUi` 처럼 같은 메서드에 같은 Guard 가 이미 있고 다른 경로에만 빠져 있던 경우를 놓치지 않기 위해서다.
- 테스트는 A 의 전체 소스(`sources/`, READY 5건)로 돈다 (#47). `tests/fixtures/sources/` 에는 기준선 밖 회귀 사례(CVE-2025-0086)의 발췌본만 남겼다.
- 공식 패턴: `patterns/` 의 READY 5건 (CVE-2023-40105 · CVE-2024-0037 · CVE-2023-40094 `perm_guard`, CVE-2023-40111 `api_guard`, CVE-2023-40109 `api_usage`).

### 지원 범위와 한계 (#35 리뷰 반영)

| 패치 형태 | 지원 | 결과 |
| --- | --- | --- |
| 같은 API 의 인자 수가 바뀜 (예: `readParcelableArray(loader)` → `readParcelableArray(loader, Foo.class)`, CVE-2023-40109) | ✅ | `API_REPLACEMENT` |
| **이름이 다른 API 로 교체** (예: `unsafeX(a)` → `safeX(a)`) | ❌ | `OTHER` |
| **오버라이드 메서드 교체** (예: `onShellCommand` 를 덮어쓰던 것을 `handleShellCommand` 로, CVE-2024-31318) | ❌ | `OTHER` |
| 인자 **타입만** 바뀌고 개수는 같음 | ❌ (인자 타입은 추정하지만 교체 판정에는 아직 안 씀, #50) | `OTHER` |

- 미지원 형태는 추측하지 않고 `OTHER` 로 두며, 수동 분류(`cve_inventory.json`)와의 불일치로 기록된다.
- 확장(이름이 바뀐 교체·오버라이드 교체·타입만 바뀐 교체)은 #50 에서 다룬다. 오버라이드 교체는 "아직 옛 메서드를 덮어쓰는 서비스" 를 찾는 규칙이 필요해, C 의 `api_usage` 템플릿 모양도 함께 바뀐다.

### 호출 형태 (오버로드 구분용)

Guard·Sink·Target API·unsafe/safe API 항목에는 C 가 "같은 API 의 같은 오버로드" 만 후보로 보도록 아래 값을 함께 넣는다 (`aosp1day/analysis/javatypes.py`).

| 필드 | 내용 | 모르면 |
| --- | --- | --- |
| `receiver_type` | receiver 식의 타입 (정적 호출이면 클래스 이름) | `""` |
| `arg_types` | 인자별 타입 추정: 리터럴, `new T`, 캐스트, 파라미터, 지역 변수, 같은 파일 필드, 같은 클래스 메서드 반환 타입 | 그 자리 `""` |
| `overloads` | 피호출 클래스의 같은 이름 메서드 파라미터 타입 목록. 가변 인자는 `T...` | `null` |
| `overloads_from` | 선언을 찾은 곳: `patch_sources` 또는 `decl_root:<경로>` | `null` |
| `params` | 그중 이 호출이 고른 오버로드 (적합도 최고가 하나일 때) | `null` |
| `varargs` | `params` 가 가변 인자로 끝나는가 | `null` |

- 패치 소스에는 바뀐 파일만 있어서, 피호출 클래스가 다른 파일에 있으면 선언을 못 찾는다. 이때는 `--decl-root aosp/frameworks/base` (scripts/fetch_aosp_target.sh 로 받은 트리) 로 찾게 한다. 이 트리는 패치 시점이 아니라 고정 스캔 revision 이라, 그 사이 오버로드가 바뀌었으면 결과가 다를 수 있다.
- 오버로드 선택은 Java 규칙을 단순화했다: 인자별 적합도(같은 타입 > 박싱 > 원시 확대 변환 > 하위 타입(가까울수록 높음) > Object)를 더해 최고 점수를 고르고, 동점이면 `params` 를 `null` 로 둔다 (놓치지 않는 쪽).
- 상속 관계는 `TypeHierarchy` 가 패치 소스와 `--decl-root` 트리의 `extends`·`implements` 를 모아 확인한다. 자주 쓰는 표준 라이브러리 타입(`String`, `List`, `Map`, 예외 등)은 표로 넣어 두었다. 상위 체인이 트리에 없는 타입은 "모름" 으로 두고 후보에서 빼지 않는다.
- 남는 한계: 제네릭 타입 인자(`List<A>` vs `List<B>`)는 구분하지 않고, 람다·메서드 참조·대부분의 메서드 반환값 타입은 추정하지 않는다.

## 2주차 B - Guard 사전 v0.2: "어떻게 막는지"

Guard 사전은 v0.1 까지 "어떤 경계를 지키는지"(유형 7개)만 있었다. v0.2 는 API 마다 **어떻게 막는지**를 더한다. C 가 "Guard 와 Sink 가 같은 변수를 쓰는지" 를 Guard 종류별로 다르게 판정할 수 있게 하려는 것이다 (#40 B 할 일).

| 축 | 값 | 뜻 |
| --- | --- | --- |
| `mode` | `caller` | 호출자 자체(권한·UID)를 검사. 검사 뒤의 Sink 전부를 보호 |
| | `value_check` | 특정 인자 값(uid·패키지·userId·URI 등)을 검사. 그 값을 그대로 쓰는 Sink 만 보호 |
| | `sanitizer` | 검사한 안전한 값을 돌려줌. 반환값(과 단순 대입·별칭)을 쓰는 Sink 만 보호 |
| | `identity` | Binder 신원 구간 전환(`clearCallingIdentity`). 보호가 아니라 경계 기록 |
| | `identity_source` | 신원 값을 가져옴(`getCallingUid` 등 condition_apis). 호출만으로는 Guard 아님 |
| | `unknown` | 오버로드를 하나로 못 고르고 동작도 서로 다름. 섞어서 만들지 않음 |
| `effect` | `throws` | 실패하면 예외. 호출만으로 막힘 (`enforce*`) |
| | `returns_result` | 결과만 돌려줌. 조건문에서 보고 조기 종료해야 막힘 (`check*`, `is*`) |
| | `returns_value` | 검사한 값을 돌려줌 (sanitizer) |
| `subject` | 인자 번호 또는 `receiver` | `value_check`·`sanitizer` 가 검사하는 인자 |

> **⚠ `config/guard_semantics.json` 은 다시 만들어야 하는 파일입니다.** 손으로 고치지 말고 아래 경우에 스크립트를 다시 실행하세요.
> - `config/guard_dictionary.json` 의 API 를 추가·삭제·수정했을 때
> - 스캔 대상 AOSP revision 이 바뀌었을 때 (예: #53 에서 `android17-qpr2-release` 로 고정되면 그 트리로 다시 생성)
>
> ```bash
> python scripts/build_guard_semantics.py --aosp-root aosp/frameworks/base --revision <브랜치@커밋>
> ```
> 사전과 어긋나면 `tests/test_guard_semantics.py` 가 실패해서 알려 줍니다.

- **사람이 손으로 정하지 않는다.** [`scripts/build_guard_semantics.py`](../../scripts/build_guard_semantics.py) 가 AOSP 소스에서 사전 API 의 실제 선언(파라미터 이름·타입, 반환 타입)을 모아 [`config/guard_semantics.json`](../../config/guard_semantics.json) 을 만든다.
  - 현재 파일: #53 고정 revision `android17-qpr2-release`@`008444ab` frameworks/base 기준, API 77개·선언 217개 (테스트·목 코드 제외). android17 에서 선언·호출이 사라진 `checkCrossUserPermission` 은 사전의 `removed` 로 옮겼다. revision 이 바뀌면 `scripts/fetch_aosp_target.sh` 로 받은 트리에서 아래 명령으로 다시 만든다.
  - 규칙: 파라미터 이름이 신원·대상(uid, pid, user, package, uri, attributionSource ...)이면 `subject`. `sanitizers` 에 적힌 API 는 `sanitizer`, `condition_apis` 는 `identity_source`
  - `throws` 는 근거가 있을 때만: `void` 이면서 본문에 `throw` 가 있거나, `throws` 로 확인된 사전 API 또는 같은 파일의 `throw` 하는 메서드를 부를 때. 근거가 없으면 `unknown` (보호로 인정 안 함). 같은 파라미터 타입의 추상 선언은 구현체 근거를 따른다
  - 같은 선언은 파라미터 **타입**으로 합친다 (이름만 다른 선언이 두 번 들어가지 않음). 소스에서 선언을 찾은 API 는 `extra_signatures` 를 쓰지 않는다
  - 외부 `grep` 없이 Python 으로 파일을 찾는다 (Windows 에서도 같은 결과)
  - 다시 만들기: `python scripts/build_guard_semantics.py --aosp-root aosp/frameworks/base --revision <브랜치@커밋>`
- 고정 revision 에 아직 없는(나중 보안 패치로 생긴) API 는 사전의 `extra_signatures` 에 출처와 함께 적었다 (`validateIconUserBoundary`, `checkGrantUriPermission_ignoreNonSystem`).
- frameworks/base 에서 선언·호출을 찾지 못한 `checkCallingPackage`, `isUidOwnedByPackage`(android14-release), `checkCrossUserPermission`(android17-qpr2-release) 은 v0.2 에서 뺐다 (`removed` 에 근거와 함께 기록).

패턴의 `guard.locations` 에 아래 값이 들어간다.

| 필드 | 내용 |
| --- | --- |
| `mode` · `effect` | 위 표. 호출 인자 수·타입으로 선언(오버로드)을 고른다 |
| `subject_args` | 검사 대상 인자의 실제 식 (예: 40105 `["agentPackageName", "callingUid"]`) |
| `used_as` | 반환값 쓰임: `statement`(버림) · `condition`(조건식) · `value`(대입·인자) |
| `effective` | `true` 보호 인정 / `false` 보호 아님 / `null` 흐름 확인 전 (C 가 판정). 아래 표 |

| 동작 방식 | 결과 쓰임 | `effective` |
| --- | --- | --- |
| `throws` | 상관없음 | `true` |
| `returns_result` | 조건식 / 버림 / 값으로 씀 | `true` / `false` / `null` |
| `sanitizer` (`returns_value`) | 버림 / 그 밖 | `false` / `null` (반환값이 Sink 까지 가는지 C 가 확인) |
| `identity_source` | 조기 종료하는 if 조건 / 그 밖 | `true` / `null` |
| `identity` | - | `false` |
| `unknown` | - | `null` |

- 헬퍼 안에서 Guard 를 찾은 경우(`via_helper`)는 헬퍼 선언으로 정한다: 결과를 조건문에서 보면 `value_check`, 결과 값을 쓰면 `sanitizer`, `void` 헬퍼는 안쪽 Guard 가 `throws` 이거나 본문에 `throw` 가 있을 때만 `throws`. 예: CVE-2024-0037 `sanitizeSlice(...) == null` → `value_check`, `template = sanitizeRemoteView(...)` → `sanitizer`.
- 판정 로직(Guard 추가 여부, 패턴 유형)은 바꾸지 않았다. 대표 5건의 `pattern_type`·Sink·Target API 는 그대로이고, Guard 항목에 필드만 추가된다.

### 같은 목적 API 정규화 (사전 `normalization`)

사전에 없던 "같은 보안 목적의 다른 이름 API" 를 찾아 같은 Guard 유형으로 넣었다 (#40 B 할 일).

- 찾는 방법: android14-release frameworks/base(테스트 제외, 정규화 당시 기준)에서 이름이 검사 함수 모양(`enforce*`·`check*`·`verify*`·`assert*`·`is*Allowed` 등)이고 본문이 사전 Guard 를 호출하는 메서드 344개를 모았다.
- 넣는 기준: (1) `android.*` 공용 API 이거나 (2) 여러 곳에서 쓰는 서비스 공용 래퍼(대략 호출 15곳 이상). 유형은 본문 안쪽 Guard 의 유형을 따른다. 서비스 한 곳에서만 쓰는 래퍼는 추출기의 헬퍼 추적(깊이 2)이 잡으므로 넣지 않는다.
- 추가 19개 (유형별): PERMISSION 7 (`checkPermissionForPreflight`·`checkDumpPermission`·`enforceTaskPermission` 등), CALLER_UID 3 (`enforceNotIsolatedCaller`·`checkCallerIsSystem`, 조건식 `getCallingPid`), UID_PACKAGE_BINDING 3 (`checkCallerIsSameApp`·`assertPackageMatchesCallingUid`·`enforceCallFromPackage`), URI_USER_BOUNDARY 5 (`enforceUriPermission`·`enforceReadPermissionInner` 등), CROSS_USER 1 (조건식 `getCallingUserHandle`). API 마다 선언 위치·호출 수·안쪽 Guard 를 `normalization.added` 에 기록했다.
- 제외 4개와 이유는 `normalization.excluded` 에 기록했다: `hasPermission`(서비스마다 뜻이 다른 같은 이름 17개), `checkSelfPermission`(호출자가 아니라 시스템 자신 검사), `getUserId`(일반 getter), `checkSignatures`(호출자 경계가 아님).
- 대표 5건의 패턴·검증 결과는 바뀌지 않았다.
