"""probes.json + 시험 앱 소스 + PC 실행 스크립트 묶음을 만든다 (저장소 밖 폴더에, L5)."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path

from .plan import Probe, Skipped

_BAT_ELEVATE = (
    '@echo off\r\ncd /d "%~dp0"\r\n'
    'net session >nul 2>&1 || (powershell -NoProfile -Command "Start-Process -FilePath \\"%~f0\\" -Verb RunAs" & exit /b)\r\n'
    'powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0{script}"\r\npause\r\n'
)

_README = """M8 동적 확인 묶음 (aosp1day verify-avd plan 이 생성, 비공개 L5: 후보 위치가 들어 있음)

1. 이 폴더를 Windows PC 로 옮긴다 (가상화 켜진 PC, 한 드라이브에 여유 14GB 이상)
2. run.bat 더블클릭 (관리자 권한 창이 뜨면 예). 처음에는 설치 때문에 30분~1시간
3. 끝나면 out\\logcat.txt 를 가져와서:
   python -m aosp1day verify-avd judge --plan probes.json --logcat out/logcat.txt --out avd_results.json
4. 공용 PC 면 cleanup.bat 로 정리

조건: Z 잘못된 토큰 / N 후보 자리에 null / B 후보 자리에 android.graphics.Rect / A 앱 안 타입 지정 읽기
판정 기준: docs/avd-verify.md (결과를 보기 전에 정함)
"""


def _probe_row(p: Probe) -> str:
    vals = [p.id, p.service, p.descriptor, str(p.code), "1" if p.oneway else "0",
            " ".join(p.args_before), " ".join(p.prefix), p.target_b, p.target_n, p.expected_fqcn]
    esc = [v.replace("\\", "\\\\").replace('"', '\\"') for v in vals]
    return "        {" + ", ".join(f'"{v}"' for v in esc) + "},"


def _template(name: str) -> str:
    # Windows 에서 체크아웃·빌드하면 템플릿이 CRLF 일 수 있다. 줄 끝을 LF 로 맞춘 뒤 필요한 곳에서 CRLF 로 바꾼다
    # (안 그러면 \r\r\n 이 되어 PowerShell 줄 이음표 ` 가 깨짐)
    text = resources.files("aosp1day.verify").joinpath("templates", name).read_text(encoding="utf-8")
    return text.replace("\r\n", "\n")


def _crlf_bom(text: str) -> bytes:
    """Windows PowerShell 5.1 용: 줄 끝 CRLF 한 번만 + UTF-8 BOM."""
    return b"\xef\xbb\xbf" + text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")


def write_bundle(out: Path, probes: list[Probe], skipped: list[Skipped], meta: dict,
                 api: str = "37", image_kind: str = "aosp_atd") -> Path:
    out = Path(out)
    (out / "app/java/kr/meonjalgwi/m8probe").mkdir(parents=True, exist_ok=True)
    doc = {"meta": dict(meta, api=api, image_kind=image_kind),
           "probes": [p.to_dict() for p in probes],
           "skipped": [{"candidate_id": s.candidate_id, "reason": s.reason} for s in skipped]}
    (out / "probes.json").write_bytes((json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    java = _template("MainActivity.java.tmpl").replace("/*PROBES*/", "\n".join(_probe_row(p) for p in probes))
    (out / "app/java/kr/meonjalgwi/m8probe/MainActivity.java").write_bytes(java.encode("utf-8"))
    (out / "app/AndroidManifest.xml").write_bytes(_template("AndroidManifest.xml").encode("utf-8"))
    run = _template("run.ps1").replace("__API__", api).replace("__IMAGE_KIND__", image_kind)
    # Windows PowerShell 5.1 은 BOM 없는 UTF-8 을 시스템 코드 페이지로 읽는다
    # write_text 는 Windows 에서 \n 을 \r\n 으로 또 바꾸므로 바이트로 쓴다 (\r\r\n 이 되면 줄 이음표 ` 가 깨짐)
    (out / "run.ps1").write_bytes(_crlf_bom(run))
    (out / "cleanup.ps1").write_bytes(_crlf_bom(_template("cleanup.ps1")))
    (out / "run.bat").write_bytes(_BAT_ELEVATE.format(script="run.ps1").encode("ascii"))
    (out / "cleanup.bat").write_bytes(_BAT_ELEVATE.format(script="cleanup.ps1").encode("ascii"))
    (out / "README.txt").write_bytes(_crlf_bom(_README))
    return out
