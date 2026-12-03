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
