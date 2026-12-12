# -*- mode: python ; coding: utf-8 -*-
# 먼잘귀 AOSP 1-Day Scanner (Windows exe). 리포 루트에서:  pyinstaller packaging/aosp1day-app.spec
# 공개 데이터(마스킹된 리포 내용)만 넣는다. output/ 은 넣지 않는다 (L5).
from pathlib import Path
from PyInstaller.utils.hooks import collect_all

ROOT = Path(SPECPATH).parent
datas = [
    (str(ROOT / "aosp1day" / "web" / "static"), "aosp1day/web/static"),
    (str(ROOT / "aosp1day" / "dashboard" / "static"), "aosp1day/dashboard/static"),
    (str(ROOT / "aosp1day" / "ruleengine" / "templates"), "aosp1day/ruleengine/templates"),
    (str(ROOT / "aosp1day" / "verify" / "templates"), "aosp1day/verify/templates"),
]
for d in ("config", "dataset", "patterns", "sources", "baselines", "evaluation", "examples"):
    datas.append((str(ROOT / d), d))
binaries, hiddenimports = [], ["aosp1day.app.main", "aosp1day.web.server", "aosp1day.analysis.reach",
                                 "aosp1day.filter", "aosp1day.verify.runner", "aosp1day.verify.plan",
                                 "aosp1day.verify.judge", "aosp1day.verify.bundle", "aosp1day.verify.aidl"]
for pkg in ("tree_sitter", "tree_sitter_java"):
    d, b, h = collect_all(pkg)
    datas += d; binaries += b; hiddenimports += h

a = Analysis([str(ROOT / "packaging" / "app_entry.py")], pathex=[str(ROOT)], binaries=binaries, datas=datas,
             hiddenimports=hiddenimports, excludes=["streamlit", "pytest", "matplotlib", "numpy", "pandas"],
             noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [("X utf8_mode=1", None, "OPTION")], name="AOSP1DAY-Scanner", console=True, upx=False,
          icon=None)
