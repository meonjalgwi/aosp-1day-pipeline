#!/usr/bin/env python3
"""M10 웹 대시보드 정적 판 만들기 — 서버 없이 열리는 폴더 (GitHub Pages 배포용).

    python scripts/build_static_web.py                 # _site/ 에 만든다
    python scripts/build_static_web.py --out site      # 다른 폴더

- /api/* 응답을 aosp1day/web/api.py 로 미리 계산해 data/*.json 으로 쓴다 (서버 판과 같은 값, 같은 L5 처리).
- 프론트(index.html·app.css·app.js)는 그대로 복사하고, 경로만 상대 경로로 바꾼 뒤 window.AOSP1DAY_STATIC 을 켠다.
- 저장소에 커밋된 데이터만 읽는다 (로컬 output/ 은 읽지 않음). 마스킹 확인은 배포 전에
  `python scripts/mask_l5.py --check` 로 따로 한다 (.github/workflows/pages.yml).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aosp1day.dashboard import data  # noqa: E402
from aosp1day.web import api  # noqa: E402

STATIC = ROOT / "aosp1day" / "web" / "static"
FONTS = ROOT / "aosp1day" / "dashboard" / "static"
FONT_FILES = ("Pretendard-Regular.woff2", "Pretendard-SemiBold.woff2", "Pretendard-Bold.woff2", "OFL.txt")
PAGES = ("overview", "patterns", "rules", "candidates")


def _dump(path: Path, obj: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")


def build(out: Path) -> int:
    os.environ.pop(data.LOCAL_OUTPUT_ENV, None)   # 커밋된 examples/output 만
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    meta = api.meta()
    _dump(out / "data" / "meta.json", meta)
    for c in meta["cves"]:
        cve = c["id"]
        for page in PAGES:
            _dump(out / "data" / "cve" / cve / f"{page}.json", getattr(api, page)(cve))
        rep = api.report(cve)
        _dump(out / "data" / "report" / f"{cve}.json", rep)
        for name in rep["cve_report"]["files"]:
            _, body, _ = api.report_file(name, cve)
            (out / "data" / "files" / cve).mkdir(parents=True, exist_ok=True)
            (out / "data" / "files" / cve / name).write_bytes(body)
    for name in api.report()["public_report"]["files"]:   # summary.public 이 true 일 때만 들어 있음
        _, body, _ = api.report_file(name)
        (out / "data" / "files").mkdir(parents=True, exist_ok=True)
        (out / "data" / "files" / name).write_bytes(body)

    (out / "fonts").mkdir()
    for f in FONT_FILES:
        shutil.copy(FONTS / f, out / "fonts" / f)
    css = (STATIC / "app.css").read_text(encoding="utf-8").replace('url("/static/fonts/', 'url("fonts/')
    (out / "app.css").write_text(css, encoding="utf-8")
    shutil.copy(STATIC / "app.js", out / "app.js")
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    html = html.replace('href="/static/app.css"', 'href="app.css"')
    html = html.replace('<script src="/static/app.js"></script>',
                        '<script>window.AOSP1DAY_STATIC = true;</script>\n<script src="app.js"></script>')
    if 'window.AOSP1DAY_STATIC' not in html or "/static/" in html:
        raise SystemExit("[build_static_web] index.html 경로 바꾸기 실패 (static/index.html 이 바뀌었는지 확인)")
    (out / "index.html").write_text(html, encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")   # GitHub Pages 가 파일을 그대로 서빙하게
    n = sum(1 for p in out.rglob("*") if p.is_file())
    print(f"[build_static_web] {out} — CVE {len(meta['cves'])}개, 파일 {n}개")
    return n


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(ROOT / "_site"), help="만들 폴더 (기본: _site/, 있으면 지우고 새로)")
    args = ap.parse_args(argv)
    build(Path(args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
