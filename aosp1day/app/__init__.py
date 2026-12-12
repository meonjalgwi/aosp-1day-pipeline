"""데스크톱 앱 "내 코드 검사" (M10 확장).

사용자가 가진 frameworks/base 폴더를 검증된 규칙(PASS)으로 스캔하고, 도달성 분석·LLM 우선순위(선택)를 거쳐
결과를 같은 웹 UI 로 보여준다. 모든 처리는 사용자 PC 에서 하고, LLM 단계만 사용자가 동의했을 때
그 사용자의 Claude Code 계정으로 후보 위치·코드를 보낸다.

    aosp1day app            # 개발: 브라우저로 http://127.0.0.1:<port> 를 연다
    AOSP1DAY-Scanner.exe    # 배포: PyInstaller 로 만든 Windows 실행 파일 (.github/workflows/app-release.yml)
"""
