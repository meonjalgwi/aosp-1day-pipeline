# M7 프롬프트 v2 (2026-12-12)

M7 rank-candidates 의 LLM 프롬프트에 정적 분석 문맥을 추가했다. 기본값은 v2, 이전 결과 재현은 `--prompt-version v1`.

## 바뀐 점 (aosp1day/prioritize.py)

기존 프롬프트(v1)의 "## 질문" 앞에 "## 추가 문맥 (정적 분석)" 블록을 넣는다.

- 클래스 선언 줄 (extends·implements 로 Binder 구현·내부 클래스인지 판단)
- M3 가 찾은 Binder 진입점 (도달성 resolved·guarded·restricted 일 때)
- 경로의 메서드마다 그 안의 권한 검사 (M3 call_path 의 guards)
- 진입점(호출자) 메서드 코드 (경로가 2단계 이상일 때)

판정(tp·fp·hold)은 여전히 사람이 한다 (docs/design.md R5). 결과의 provenance 와 최상위에 `prompt_version` 을 기록한다.

## 근거: 블라인드 변종 심기 실험 (3차)

- Android 17 소스에 이름·주석을 지운 가짜 서비스 + AIDL 을 심어 후보 24건(취약 16, 안전 8, 정답 사전 등록)을 만들고 M3 를 실제로 돌림
- Claude CLI 대신 manual provider 로 프롬프트를 만들고, 대화 맥락이 없는 모델(Sonnet)이 후보당 1회 답함
- 결과

| 지표 | v1 | v2 |
|---|---|---|
| AI 점수만 AUC | 0.78 | **0.87** |
| 최종 점수 AUC | 0.73 | 0.79 |
| 상위 10~12 중 취약 | 10 중 9 | 12 중 11 |
| 검사 빠짐 yes (취약 16건 중) | 7 | 14 |

- 남은 문제: 도달성 가중치(x3) 때문에 Binder 진입점이 없는 Parcelable 계열 취약 코드가 하위로 밀림, 점수 동률이 많음

## 해야 할 일
- 실제 Android 17 후보 35건의 M7 순위를 v2 로 다시 재야 함 (claude CLI 로그인된 PC 에서 `rank-candidates --send-to-llm`). 결과·프롬프트는 커밋하지 않음 (L5)
