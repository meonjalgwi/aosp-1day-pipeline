"""실행 환경: 데이터 폴더(규칙·패턴·원본 소스), 앱 저장 폴더, CLI 하위 프로세스 명령."""

from __future__ import annotations

import os
import sys
from pathlib import Path

FROZEN = bool(getattr(sys, "frozen", False))


def data_root() -> Path:
    """patterns/ sources/ dataset/ 가 있는 폴더. exe 면 PyInstaller 압축 해제 폴더, 아니면 리포 루트."""
    if FROZEN:
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parents[2]


def app_dir() -> Path:
    """설정·스캔 결과 저장 위치. 사용자 PC 밖으로 나가지 않는다.

    Windows: %LOCALAPPDATA%\\aosp1day   그 외: ~/.aosp1day   (AOSP1DAY_APP_DIR 로 바꿀 수 있음, 테스트용)
    """
    override = os.environ.get("AOSP1DAY_APP_DIR")
    if override:
        d = Path(override)
    elif os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        d = Path(os.environ["LOCALAPPDATA"]) / "aosp1day"
    else:
        d = Path.home() / ".aosp1day"
    d.mkdir(parents=True, exist_ok=True)
    return d


def cli_cmd(*args: str) -> list[str]:
    """aosp1day CLI 를 하위 프로세스로 부르는 명령. exe 는 인자가 있으면 CLI 로 동작한다 (app/main.py)."""
    if FROZEN:
        return [sys.executable, *args]
    return [sys.executable, "-m", "aosp1day", *args]
