# M5. Pattern / Rule Generator — 취약 패턴·탐지 규칙

- 주차: 1주차 C / M5
- 담당: @gusdkcjs4
- 기능명세: [docs/feature-spec.md](../../docs/feature-spec.md) F-501~F-505

## 입력 / 출력

- 입력: `patterns/<CVE>.json` + `sources/<CVE>/source.json` 및 전·후 전체 소스
- 출력: `output/<CVE>/pattern.json` + `rules/*.{json,scm}` + `validation_result.json`

## 진행 상태

- [x] `perm_guard`: Guard보다 먼저 실행되는 Sink 탐지
- [x] `api_guard`: 조기 종료 조건 없이 실행되는 Target API 탐지
- [x] `api_usage`: 위험 API 이름·인자 형태 탐지
- [x] `source.json`의 before/after 파일 쌍을 이용한 차분 검증
- [x] Guard 유형을 사전의 동등 API로 확장해 다른 위치의 기존 검사 인식
- [x] `PASS` / `WARN` / `FAIL` 판정 및 다른 위치 탐지 건수 기록
- [x] Java 외 변경 파일(AIDL 등) 제외 내역 기록
- [x] hit 코드 조각과 before/after 커밋 메타데이터 기록
- [x] `ground_truth.json`의 기준선 탐지 위치 회귀 테스트
- [ ] M5 Pipeline Stage와 통합
- [ ] 전체 AOSP 인덱스에 적용하는 M6 모드

## 설계 뼈대 (코드)

- 규칙 엔진: [`aosp1day/ruleengine/`](../../aosp1day/ruleengine/)
- M5 Stage 뼈대: [`aosp1day/stages/m05_pattern_generator.py`](../../aosp1day/stages/m05_pattern_generator.py)
- 독립 CLI: `aosp1day validate-rule <CVE-ID>`

## 독립 실행

```powershell
python -m aosp1day validate-rule CVE-2023-40105
```

`patterns/<CVE>.json`이 아직 없지만 READY 소스가 있으면 M2 추출기를 호출해
`output/<CVE>/extracted_pattern.json`을 만든 후 검증한다.

다른 위치 탐지의 WARN 기준을 적용하려면 다음 옵션을 사용한다.

```powershell
python -m aosp1day validate-rule CVE-2023-40094 --max-other-hits 0
```

판정 기준:

- `PASS`: 패치 전의 모든 수정 지점 탐지 + 패치 후 수정 지점 미탐지
- `WARN`: PASS 조건 충족 + 패치 후 다른 위치 탐지가 설정값 초과
- `FAIL`: 패치 전 수정 지점 미탐지 또는 패치 후에도 수정 지점 탐지

P0 matcher는 같은 메서드 안의 호출 순서만 분석한다. 분기별 도달 가능성,
상위 caller의 Guard, Binder 경로는 아직 판정하지 않으며 결과 JSON에 이 한계를 기록한다.
