"""인자 타입 추정·오버로드 선택 (같은 이름·같은 인자 수 오버로드, 가변 인자, 제네릭 쉼표)."""

from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_java")

from aosp1day.analysis.java_ast import parse_methods  # noqa: E402
from aosp1day.analysis.javatypes import (  # noqa: E402
    arity_ok, calls_in_snippet, same_overload, select_overload,
)

ROOT = Path(__file__).resolve().parents[1]
CREATE = [["int", "PendingIntent", "String"], ["int", "ComponentName", "String"], ["int", "ComponentName"]]
LOG = [["String", "Object..."]]


@pytest.fixture(scope="module")
def calls():
    ms = parse_methods(ROOT / "tests" / "fixtures" / "java" / "Overloads.java")
    return {c.text: c for m in ms for c in m.calls()}


def test_arg_types(calls):
    assert calls["Holder.create(mUserId, mPi, mPkg)"].arg_types == ["int", "PendingIntent", "String"]  # 필드
    assert calls['Holder.create(mUserId, cn, "x")'].arg_types == ["int", "ComponentName", "String"]   # 파라미터·리터럴
    assert calls["Holder.create(1, null, mPkg)"].arg_types == ["int", "", "String"]                    # null 은 모름
    assert calls["Holder.create(mUserId, (PendingIntent)o, mPkg + 1)"].arg_types == ["int", "PendingIntent", "String"]
    assert calls["Holder.create((int)n, mPi, getName())"].arg_types == ["int", "PendingIntent", "String"]  # 같은 클래스 반환 타입
    assert calls['Holder.log("a %s", s, 3L, this)'].arg_types == ["String", "String", "long", "S"]       # for-each 변수
    assert calls["Holder.create(mUserId, mPi, mPkg)"].receiver_type == "Holder"                          # 정적 호출


def test_same_arity_overload_is_told_apart(calls):
    """인자 수가 같아도 타입이 다르면 다른 오버로드 (PendingIntent vs ComponentName)."""
    target = CREATE[0]
    assert same_overload(calls["Holder.create(mUserId, mPi, mPkg)"].arg_types, target, CREATE)
    assert not same_overload(calls['Holder.create(mUserId, cn, "x")'].arg_types, target, CREATE)
    assert not same_overload(calls["Holder.create(mUserId, cn)"].arg_types, target, CREATE)
    # 타입을 모르면(null) 놓치지 않도록 같은 것으로 본다
    assert same_overload(calls["Holder.create(1, null, mPkg)"].arg_types, target, CREATE)


def test_varargs_any_count(calls):
    assert same_overload(calls['Holder.log("a %s", s, 3L, this)'].arg_types, LOG[0], LOG)
    assert same_overload(calls['Holder.log("only")'].arg_types, LOG[0], LOG)
    assert arity_ok(0, ["Object..."]) and arity_ok(3, ["String", "Object..."])
    assert not arity_ok(0, ["String", "Object..."])
    assert same_overload(["String", "Object[]"], LOG[0], LOG)            # 배열을 그대로 넘김


def test_overload_choice_without_declarations():
    """선언 목록이 없으면 인자 수만 (가변 인자 고려)."""
    assert same_overload(["", "", ""], ["int", "PendingIntent", "String"], None)
    assert not same_overload(["", ""], ["int", "PendingIntent", "String"], None)
    assert same_overload(["", "", "", ""], ["String", "Object..."], None)


def test_primitive_widening_and_boxing():
    ovs = [["int"], ["long"], ["String"]]
    assert select_overload(["int"], ovs) == [0]
    assert select_overload(["Integer"], ovs) == [0]
    assert select_overload(["long"], ovs) == [1]
    assert select_overload(["String"], ovs) == [2]
    assert select_overload(["boolean"], ovs) == []


@pytest.mark.parametrize("snippet,argc", [
    ("create(a, new Pair<A, B>(x, y))", 2),     # 제네릭 안 쉼표
    ("create(a, (x, y) -> x + y)", 2),          # 람다
    ('create(a, "x,y")', 2),                    # 문자열 안 쉼표
    ("create(a, m.<K, V>of(k, v))", 2),          # 명시적 타입 인자
    ("create()", 0),
])
def test_calls_in_snippet_counts_top_level_args(snippet, argc):
    c = next(c for c in calls_in_snippet(snippet) if c.name == "create")
    assert len(c.args) == argc


def test_fixed_arity_overload_wins_over_varargs():
    ovs = [["String", "String..."], ["String"]]
    assert select_overload(["String"], ovs) == [1]
    assert select_overload(["String", "String", "String"], ovs) == [0]


# --- 상속 지도 ----------------------------------------------------------------

from aosp1day.analysis.javatypes import TypeHierarchy, call_shape_matches  # noqa: E402


@pytest.fixture(scope="module")
def hier():
    return TypeHierarchy([ROOT / "tests" / "fixtures" / "hier"])


def test_hierarchy_ancestors(hier):
    assert hier.is_subtype("Mid", "Base") == (True, 1)
    assert hier.is_subtype("Inner", "Base") == (True, 2)          # 다른 파일 안 중첩 클래스도
    assert hier.is_subtype("Mid", "Parcelable")[0] is True
    assert hier.is_subtype("Mid", "Collection")[0] is True        # 표준 라이브러리 체인 (List → Collection)
    assert hier.is_subtype("Other", "Base") == (False, 0)         # 체인을 끝까지 알고 없음
    assert hier.is_subtype("Loose", "Base") == (None, 0)          # 상위가 트리에 없어 모름


def test_overload_choice_with_hierarchy(hier):
    ovs = [["Base"], ["Other"]]
    assert select_overload(["Mid"], ovs, hier) == [0]
    assert select_overload(["Inner"], ovs, hier) == [0]
    assert select_overload(["Other"], ovs, hier) == [1]
    assert select_overload(["Loose"], ovs, hier) == [0, 1]       # 모르면 동점 (놓치지 않음)
    # 더 가까운 상위 타입 오버로드가 이긴다 (Java 의 가장 구체적인 메서드)
    assert select_overload(["Inner"], [["Base"], ["Mid"]], hier) == [1]
    # 상속 지도 없이는 구분 못 함
    assert select_overload(["Mid"], ovs) == [0, 1]


def test_shape_without_declarations_uses_hierarchy(hier):
    """오버로드 선언을 못 찾았을 때도 상속 지도로 확실히 다른 타입이면 제외."""
    assert not call_shape_matches(["Other"], argc=1, arg_types=["Base"], hier=hier)
    assert call_shape_matches(["Mid"], argc=1, arg_types=["Base"], hier=hier)
    assert call_shape_matches(["Loose"], argc=1, arg_types=["Base"], hier=hier)
    assert call_shape_matches(["Other"], argc=1, arg_types=["Base"])   # 지도 없으면 남김
    assert call_shape_matches(["Mid"], argc=1, arg_types=["T"], hier=hier)  # 타입 변수


def test_comment_between_args_is_not_an_argument(tmp_path):
    # `applyAnimationLocked(TRANSIT_EXIT, false /* isEntrance */)` 를 3인자로 세던 버그 (CVE-2024-31324 오분류)
    f = tmp_path / "A.java"
    f.write_text("class A { void m() { a.f(X, false /* isEntrance */); a.g(Y, // c\n 1); } }")
    cs = {c.name: c for m in parse_methods(f) for c in m.calls()}
    assert cs["f"].args == ["X", "false"] and len(cs["f"].arg_types) == 2
    assert cs["g"].args == ["Y", "1"]
