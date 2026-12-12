"""M8 자동 동적 확인 (AVD).

plan.py  : 후보 -> Binder 호출 계획(probes.json) + 시험 앱 소스 + PC 실행 스크립트
judge.py : PC 에서 모은 logcat -> 후보별 판정 (확인된 후보 / fp / 판단 보류)

산출물(probes.json, 생성 앱 소스, logcat)에는 후보 위치가 들어가므로 저장소 밖에 둔다 (L5).
"""
