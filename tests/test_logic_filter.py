"""논리 필터 (aosp1day/filter.py): 근거가 있을 때만 뺀다."""

from __future__ import annotations

from pathlib import Path

from aosp1day.filter import RouteChecker, apply

SRC = """
class Svc {
    void cameraOnly(int x) {
        if (Binder.getCallingUid() != Process.CAMERASERVER_UID) {
            Slog.e(TAG, "no");
            return;
        }
        sink(x);
    }
    void selfOnly(int x) {
        final int callingUid = Binder.getCallingUid();
        if (callingUid != Process.SYSTEM_UID && callingUid != Process.ROOT_UID) {
            throw new SecurityException();
        }
        sink(x);
    }
    void privileged(int x) {
        mContext.enforceCallingOrSelfPermission(android.Manifest.permission.MANAGE_USERS, "x");
        sink(x);
    }
    void normalPerm(int x) {
        mContext.enforceCallingOrSelfPermission(android.Manifest.permission.INTERNET, "x");
        sink(x);
    }
    void systemName(int x) {
        enforceCallerIsSystemOrRoot();
        sink(x);
    }
    void open(int x) {
        sink(x);
    }
    void afterSink(int x) {
        sink(x);
        if (Binder.getCallingUid() != Process.SYSTEM_UID) {
            return;
        }
    }
}
"""

PROT = {"MANAGE_USERS": "signature|privileged", "INTERNET": "normal"}


def _checker(tmp_path: Path) -> RouteChecker:
    (tmp_path / "Svc.java").write_text(SRC, encoding="utf-8")
    return RouteChecker(tmp_path, PROT)


def _line(name: str) -> int:
    lines = SRC.splitlines()
    start = next(i for i, l in enumerate(lines) if f"void {name}(" in l)
    return next(i for i in range(start, len(lines)) if "sink(" in lines[i]) + 1


def test_route_restrictions(tmp_path: Path) -> None:
    ck = _checker(tmp_path)
    got = {n: ck.restriction("Svc.java", f"{n}(int)", _line(n)) for n in
           ("cameraOnly", "selfOnly", "privileged", "normalPerm", "systemName", "open", "afterSink")}
    assert got["cameraOnly"] and got["selfOnly"] and got["privileged"] and got["systemName"]
    assert got["normalPerm"] is None and got["open"] is None and got["afterSink"] is None


def test_apply_keeps_unknown_and_drops_only_with_evidence(tmp_path: Path) -> None:
    _checker(tmp_path)
    (tmp_path / "core/res").mkdir(parents=True)
    (tmp_path / "core/res/AndroidManifest.xml").write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<permission android:name="android.permission.MANAGE_USERS" android:protectionLevel="signature|privileged"/>'
        '</manifest>', encoding="utf-8")

    def route(name):
        return [{"file": "Svc.java", "cls": "Svc", "method": f"{name}(int)", "line": _line(name)}]

    cands = [
        {"rule_id": "R", "file": "Svc.java", "method": "a()", "line": 1, "reachability": "unknown"},
        {"rule_id": "R", "file": "Svc.java", "method": "a()", "line": 5, "reachability": "unknown"},
        {"rule_id": "R", "file": "Svc.java", "method": "b()", "line": 1, "reachability": "resolved",
         "filters": {"reach": {"open_routes": [route("cameraOnly"), route("privileged")], "restricted_routes": []}}},
        {"rule_id": "R", "file": "Svc.java", "method": "c()", "line": 1, "reachability": "resolved",
         "filters": {"reach": {"open_routes": [route("cameraOnly"), route("open")], "restricted_routes": []}}},
        {"rule_id": "R", "file": "Svc.java", "method": "d()", "line": 1, "reachability": "none"},
    ]
    out, _ = apply(cands, tmp_path)
    reasons = [c["filters"]["logic"]["reasons"] for c in out]
    assert reasons[0] == []                       # unknown 은 남김
    assert reasons[1] == ["DUPLICATE"]
    assert reasons[2] == ["ENTRY_SYSTEM_ONLY"]    # 열린 경로가 모두 막힘
    assert reasons[3] == []                       # 하나라도 열려 있으면 남김
    assert reasons[4] == ["REACH_NONE"]


def test_extended_scope_is_opt_in() -> None:
    import os
    import subprocess
    import sys
    code = "from aosp1day import config; print('apex' in ' '.join(config.DEFAULT_PATHS_BY_TEMPLATE['api_usage']))"
    base = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                          env={k: v for k, v in os.environ.items() if k != "AOSP1DAY_SCOPE"}).stdout.strip()
    ext = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         env={**os.environ, "AOSP1DAY_SCOPE": "extended"}).stdout.strip()
    assert base == "False" and ext == "True"


def test_role_and_known_signer_are_not_privileged():
    from aosp1day.filter import _privileged
    assert _privileged("signature|privileged")
    assert not _privileged("signature|role")
    assert not _privileged("signature|knownSigner")


def test_system_name_ignores_branch_specific_checks():
    from aosp1day.filter import _SYSTEM_NAME
    assert _SYSTEM_NAME.search("enforceCallerIsSystem(")
    assert _SYSTEM_NAME.search("enforceSystemOrRoot(")
    assert not _SYSTEM_NAME.search("checkCanCloseSystemDialogs(")
