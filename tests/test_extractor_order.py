"""추출 결과가 실행(PYTHONHASHSEED)마다 같은지 (#91 리뷰: Guard 목록 순서가 실행마다 바뀌던 문제)."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_java")  # analysis 선택 의존성 (pip install -e ".[analysis]")

ROOT = Path(__file__).resolve().parents[1]
F = "services/core/java/com/android/server/FooService.java"
BEFORE = """package com.android.server;
class FooService {
    void api(int userId) {
        sink(userId);
    }
    void sink(int u) {}
}
"""
# 헬퍼 하나가 서로 다른 유형의 Guard 4개를 부르면, 호출 지점 하나에 유형이 여러 개 붙는다
AFTER = """package com.android.server;
class FooService {
    void api(int userId) {
        check(userId);
        sink(userId);
    }
    private void check(int u) {
        mContext.enforceCallingPermission("android.permission.X", "m");
        mAm.handleIncomingUser(0, 0, u, false, 0, "s", null);
        mAppOps.noteOp(0, 0, "p");
        Binder.clearCallingIdentity();
    }
    void sink(int u) {}
}
"""
CODE = """
import contextlib, io, json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[2])
from aosp1day.analysis.extractor import Extractor
with contextlib.redirect_stdout(io.StringIO()):
    out = Extractor(follow_depth=2).extract(Path(sys.argv[1]), cve_id="CVE-0000-0001")
print(json.dumps(out, ensure_ascii=False))
"""


def test_extract_is_same_for_every_hash_seed(tmp_path: Path):
    for side, text in (("before", BEFORE), ("after", AFTER)):
        p = tmp_path / side / F
        p.parent.mkdir(parents=True)
        p.write_text(text, encoding="utf-8")
    outs = set()
    for seed in ("1", "2", "3", "4", "5", "6"):
        r = subprocess.run([sys.executable, "-c", CODE, str(tmp_path), str(ROOT)], capture_output=True,
                           text=True, env={**os.environ, "PYTHONHASHSEED": seed}, check=True)
        outs.add(r.stdout)
    types = [g["type"] for c in json.loads(next(iter(outs)))["analysis"]["changes"] for g in c.get("added_guards", [])]
    assert len(types) >= 3, types   # 여러 유형이 실제로 붙는 상황인지
    assert len(outs) == 1
