"""M8 verify-avd: AIDL 해석, Parcel 앞부분 계산, 서비스 이름, 판정, 묶음 생성 (가짜 코드만, L5)."""

import json
import os
import textwrap
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_java")

from aosp1day.verify.aidl import parse_aidl, methods_taking  # noqa: E402
from aosp1day.verify.plan import build_plan, parcel_prefix, service_names, expected_type  # noqa: E402
from aosp1day.verify.judge import judge, merge_into_candidates  # noqa: E402
from aosp1day.verify.bundle import write_bundle  # noqa: E402

AIDL = """
package com.example.svc;
import com.example.data.Widget;
/** doc */
interface IWidgetService {
    const int VERSION = 3;
    int submit(String tag, in Widget w);
    oneway void ping(in IBinder token, long when, @nullable String note, in Widget w);
    List<Widget> list(int userId);
    void out(out int[] a, inout Bundle b);
}
"""

WIDGET = """
package com.example.data;

import android.content.ComponentName;
import android.os.Parcel;
import com.example.flags.Flags;

public class Widget implements Parcelable {
    private ComponentName owner;
    private Parcelable extra;
    private Widget(Parcel in) {
        id = in.readInt();
        extras = in.readPersistableBundle();
        if (in.readInt() != 0) {
            clip = in.readString();
            more = in.readLong();
        }
        if (Flags.newField()) {
            added = in.readInt();
        }
        label = TextUtils.CHAR_SEQUENCE_CREATOR.createFromParcel(in);
        readRest(this, in);
        owner = in.readParcelable(null);
    }
    private static void readRest(Widget w, Parcel p) {
        w.a = p.readLong();
        w.b = p.readStrongBinder();
    }
    public static final Creator<Widget> CREATOR = new Creator<Widget>() {
        public Widget createFromParcel(Parcel in) { return new Widget(in); }
    };
}
"""

GATED = """
package com.example.data;
import android.os.Parcel;
public class Gated {
    public Gated(Parcel in) {
        name = in.readString();
        if (in.readByte() == 1) {
            addr = in.readParcelable(null);
        }
    }
}
"""

REGISTRY = """
package com.example.reg;
class Registry {
    static void init() {
        registerService(Context.WIDGET_SERVICE, WidgetManager.class, (ctx, b) -> {
            IBinder b2 = ServiceManager.getServiceOrThrow(Context.WIDGET_SERVICE);
            return new WidgetManager(IWidgetService.Stub.asInterface(b2));
        });
    }
}
"""

CONTEXT = 'package android.content; public abstract class Context { public static final String WIDGET_SERVICE = "widget"; }'


def _line_of(text: str, needle: str) -> int:
    return next(i for i, ln in enumerate(text.splitlines(), 1) if needle in ln)


@pytest.fixture()
def tree(tmp_path: Path) -> Path:
    (tmp_path / "core/java/com/example/svc").mkdir(parents=True)
    (tmp_path / "core/java/com/example/data").mkdir(parents=True)
    (tmp_path / "core/java/com/example/reg").mkdir(parents=True)
    (tmp_path / "core/java/android/content").mkdir(parents=True)
    (tmp_path / "core/java/com/example/svc/IWidgetService.aidl").write_text(AIDL)
    (tmp_path / "core/java/com/example/data/Widget.java").write_text(WIDGET)
    (tmp_path / "core/java/com/example/data/Gated.java").write_text(GATED)
    (tmp_path / "core/java/com/example/reg/Registry.java").write_text(REGISTRY)
    (tmp_path / "core/java/android/content/Context.java").write_text(CONTEXT)
    return tmp_path


def test_parse_aidl_codes_and_params():
    it = parse_aidl(AIDL)
    assert it.descriptor == "com.example.svc.IWidgetService"
    names = [m.name for m in it.methods]
    assert names == ["submit", "ping", "list", "out"]
    assert [m.code for m in it.methods] == [1, 2, 3, 4]
    assert it.methods[1].oneway and not it.methods[0].oneway
    assert [(p.direction, p.type) for p in it.methods[1].params][2] == ("in", "String")
    hits = methods_taking([it], "Widget")
    assert [(m.name, pos) for _, m, pos in hits] == [("submit", 1), ("ping", 3)]


def test_parse_aidl_explicit_codes():
    it = parse_aidl("package a; interface IX { void a() = 5; void b(int x) = 7; }")
    assert [m.code for m in it.methods] == [6, 8]


def test_parcel_prefix_follows_zero_branches_flags_and_helpers(tree: Path):
    f = tree / "core/java/com/example/data/Widget.java"
    line = _line_of(WIDGET, "owner = in.readParcelable")
    ops, warns, recv, m = parcel_prefix(f, "Widget", "Widget(Parcel)", line, "readParcelable")
    assert recv == "in"
    assert ops == ["i:0", "i:-1", "i:0",                      # id, extras(null), clip 없음(0 -> 건너뜀)
                   "if:com.example.flags.Flags#newField", "i:0", "endif",
                   "i:1", "s",                                 # CharSequence null
                   "l:0", "b"]                                 # readRest 안쪽
    assert warns == []


def test_parcel_prefix_sets_condition_true_when_target_inside(tree: Path):
    f = tree / "core/java/com/example/data/Gated.java"
    line = _line_of(GATED, "addr = in.readParcelable")
    ops, warns, _, _ = parcel_prefix(f, "Gated", "Gated(Parcel)", line, "readParcelable")
    assert ops == ["s", "i:1"]
    assert warns == []


def test_expected_type_from_field(tree: Path):
    f = tree / "core/java/com/example/data/Widget.java"
    assert expected_type(f, _line_of(WIDGET, "owner = in.readParcelable")) == "ComponentName"


def test_service_name_from_registry(tree: Path):
    assert service_names(tree, {"IWidgetService"}, ["core/java"]) == {"IWidgetService": "widget"}


def test_build_plan_and_bundle(tree: Path, tmp_path: Path):
    cand = {"id": "c1", "cve_id": "CVE-2099-0001", "api": "readParcelable", "file": "core/java/com/example/data/Widget.java",
            "cls": "Widget", "method": "Widget(Parcel)", "line": _line_of(WIDGET, "owner = in.readParcelable")}
    other = {"id": "c2", "api": "sendIntent", "file": "x.java", "line": 1}
    probes, skipped = build_plan([cand, other], tree, aidl_dirs=["core/java"])
    assert len(probes) == 1 and [s.candidate_id for s in skipped] == ["c2"]
    p = probes[0]
    assert (p.service, p.aidl_method, p.code, p.oneway) == ("widget", "submit", 1, False)
    assert p.args_before == ["s"]
    assert p.expected_fqcn == "android.content.ComponentName"
    out = write_bundle(tmp_path / "bundle", probes, skipped, {"x": 1})
    java = (out / "app/java/kr/meonjalgwi/m8probe/MainActivity.java").read_text(encoding="utf-8")
    assert '{"p1", "widget", "com.example.svc.IWidgetService", "1", "0", "s",' in java
    assert (out / "run.ps1").read_bytes()[:3] == b"\xef\xbb\xbf"          # PS 5.1 용 BOM
    assert "__API__" not in (out / "run.ps1").read_text(encoding="utf-8-sig")
    assert json.loads((out / "probes.json").read_text(encoding="utf-8"))["probes"][0]["candidate_id"] == "c1"


def _log(*rows):
    return [f"12-13 02:39:{i // 10:02d}.{i % 10:03d}  {pid:>4} {pid:>4} {lvl} {tag}: {msg}"
            for i, (pid, lvl, tag, msg) in enumerate(rows)]


SS = 650
APP = 2233
PLAN = {"probes": [
    {"id": "p1", "candidate_id": "c1", "oneway": False, "warnings": []},
    {"id": "p2", "candidate_id": "c2", "oneway": False, "warnings": []},
    {"id": "p3", "candidate_id": "c3", "oneway": False, "warnings": []},
    {"id": "p4", "candidate_id": "c4", "oneway": False, "warnings": []},
]}


def test_judge_verdicts():
    rows = [(SS, "I", "ActivityManager", f"proc {i}") for i in range(5)]
    rows += [(APP, "I", "M8PROBE", "DEVICE|17|37|2026-08-05|userdebug|fp|uid=10106")]
    # p1: 확인된 후보
    rows += [(APP, "I", "M8PROBE", "p1|Z|START"), (APP, "I", "M8PROBE", "p1|Z|RESULT|java.lang.SecurityException: Binder invocation to an incorrect interface"), (APP, "I", "M8PROBE", "p1|Z|END"),
             (APP, "I", "M8PROBE", "p1|N|START"), (APP, "I", "M8PROBE", "p1|N|RESULT|NO_EXCEPTION avail=4"), (APP, "I", "M8PROBE", "p1|N|END"),
             (APP, "I", "M8PROBE", "p1|B|START"),
             (SS, "E", "JavaBinder", "*** Uncaught remote exception! Exceptions are not yet supported across processes."),
             (SS, "E", "JavaBinder", "java.lang.ClassCastException: android.graphics.Rect cannot be cast to android.content.ComponentName"),
             (APP, "I", "M8PROBE", "p1|B|RESULT|NO_EXCEPTION avail=0"), (APP, "I", "M8PROBE", "p1|B|END")]
    # p2: 서버가 타입 검사 -> fp
    rows += [(APP, "I", "M8PROBE", "p2|Z|START"), (APP, "I", "M8PROBE", "p2|Z|RESULT|java.lang.SecurityException: x"), (APP, "I", "M8PROBE", "p2|Z|END"),
             (APP, "I", "M8PROBE", "p2|B|START"), (APP, "I", "M8PROBE", "p2|B|RESULT|android.os.BadParcelableException: not a subclass"), (APP, "I", "M8PROBE", "p2|B|END")]
    # p3: 서비스 없음 -> hold
    rows += [(APP, "I", "M8PROBE", "p3|ALL|RESULT|NO_SERVICE foo")]
    # p4: Z 가 이상 -> hold (B 에 흔적이 있어도)
    rows += [(APP, "I", "M8PROBE", "p4|Z|START"), (APP, "I", "M8PROBE", "p4|Z|RESULT|NO_EXCEPTION avail=0"), (APP, "I", "M8PROBE", "p4|Z|END"),
             (APP, "I", "M8PROBE", "p4|B|START"),
             (SS, "E", "JavaBinder", "java.lang.ClassCastException: android.graphics.Rect cannot be cast to android.app.PendingIntent"),
             (APP, "I", "M8PROBE", "p4|B|RESULT|NO_EXCEPTION avail=0"), (APP, "I", "M8PROBE", "p4|B|END")]
    rows += [(APP, "I", "M8PROBE", "ALL|DONE")]
    verdicts, meta = judge(PLAN, _log(*rows))
    got = {v.probe_id: (v.verdict, v.cast_to) for v in verdicts}
    assert got == {"p1": ("confirmed", "android.content.ComponentName"), "p2": ("fp", ""),
                   "p3": ("hold", ""), "p4": ("hold", "android.app.PendingIntent")}
    assert meta["finished"] and meta["app_uid"] == "10106" and meta["system_server_pids"] == [SS]
    cands = [{"id": "c1"}, {"id": "c9"}]
    assert merge_into_candidates(cands, verdicts) == 1
    assert cands[0]["filters"]["avd"]["verdict"] == "confirmed"


def test_judge_ignores_rect_from_other_processes():
    rows = [(SS, "I", "ActivityManager", "a") for _ in range(5)]
    rows += [(APP, "I", "M8PROBE", "p1|Z|START"), (APP, "I", "M8PROBE", "p1|Z|RESULT|java.lang.SecurityException: x"), (APP, "I", "M8PROBE", "p1|Z|END"),
             (APP, "I", "M8PROBE", "p1|B|START"),
             (999, "E", "AndroidRuntime", "java.lang.ClassCastException: android.graphics.Rect cannot be cast to Foo"),
             (APP, "I", "M8PROBE", "p1|B|RESULT|NO_EXCEPTION avail=0"), (APP, "I", "M8PROBE", "p1|B|END"),
             (APP, "I", "M8PROBE", "ALL|DONE")]
    verdicts, _ = judge({"probes": [PLAN["probes"][0]]}, _log(*rows))
    assert verdicts[0].verdict == "hold"


def test_bundle_normalizes_crlf_templates(tmp_path: Path, monkeypatch):
    """Windows 체크아웃(CRLF) 템플릿이어도 run.ps1 에 \\r\\r\\n 이 생기면 안 된다 (줄 이음표 ` 가 깨짐)."""
    from aosp1day.verify import bundle
    real = bundle.resources.files

    class _CRLF:
        def __init__(self, p):
            self.p = p

        def joinpath(self, *a):
            return _CRLF(self.p.joinpath(*a))

        def read_text(self, encoding="utf-8"):
            return self.p.read_text(encoding=encoding).replace("\n", "\r\n")

    monkeypatch.setattr(bundle.resources, "files", lambda pkg: _CRLF(real(pkg)))
    out = write_bundle(tmp_path / "b", [], [], {})
    raw = (out / "run.ps1").read_bytes()
    assert b"\r\r\n" not in raw and b"`\r\n" in raw


@pytest.mark.skipif(os.name == "nt", reason="POSIX 셸로 확인")
def test_run_logged_does_not_wait_for_inherited_handles(tmp_path: Path):
    """자식이 띄운 백그라운드 프로세스(adb 서버처럼)가 출력 핸들을 물려받아도 본 프로세스가 끝나면 돌아온다."""
    import time
    from aosp1day.verify.runner import _run_logged
    t0 = time.time()
    rc = _run_logged(["sh", "-c", "echo hi; (sleep 20 &); exit 3"], tmp_path, 15)
    assert rc == 3 and time.time() - t0 < 10


def test_bundle_has_single_crlf_even_with_windows_text_mode(tmp_path: Path, monkeypatch):
    """Windows 의 write_text 는 \\n 을 \\r\\n 으로 바꾼다. 묶음 파일은 그 영향을 받지 않아야 한다."""
    orig = Path.write_text

    def win_write_text(self, data, encoding=None, errors=None, newline=None):
        return orig(self, data.replace("\n", "\r\n") if newline is None else data, encoding=encoding, errors=errors,
                    newline=newline)

    monkeypatch.setattr(Path, "write_text", win_write_text)
    out = write_bundle(tmp_path / "b", [], [], {})
    for name in ("run.ps1", "cleanup.ps1", "README.txt"):
        raw = (out / name).read_bytes()
        assert raw.startswith(b"\xef\xbb\xbf") and b"\r\r" not in raw, name
