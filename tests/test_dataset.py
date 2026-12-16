"""dataset/ 인벤토리가 상태 기준(#44)과 2주차 정리(#40 A) 규칙을 지키는지 확인."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "dataset" / "cve_inventory.json").read_text(encoding="utf-8"))
EXC = json.loads((ROOT / "dataset" / "excluded_cases.json").read_text(encoding="utf-8"))
CASES = {c["patch"]["cve"]: c for c in INV["cases"]}


def by_status(status: str) -> list[str]:
    return sorted(cve for cve, c in CASES.items() if c["patch"]["support_status"] == status)


def test_status_values_are_known():
    allowed = set(INV["status_values"]) - {"EXCLUDED"}   # EXCLUDED 는 excluded_cases.json
    assert {c["patch"]["support_status"] for c in CASES.values()} <= allowed


@pytest.mark.parametrize("cve", by_status("READY"))
def test_ready_meets_status_rule(cve):
    c = CASES[cve]
    assert c["pattern_type_agrees"] is True                       # ① 수동·분류기 일치
    assert c["classifier_pattern_type"] == c["pattern_type"]
    src = ROOT / "sources" / cve                                  # ② 전·후 소스 있음
    meta = json.loads((src / "source.json").read_text(encoding="utf-8"))
    assert c["sources"] == f"sources/{cve}/"
    assert meta["commit"] == c["patch"]["commit"]
    assert meta["parent_commit"] == c["patch"]["parent_commit"]
    for f in meta["changed_files"]:
        assert (src / f["before"]).is_file() and (src / f["after"]).is_file()
    assert not c.get("hold_reasons")


@pytest.mark.parametrize("cve", by_status("READY"))
def test_ready_has_advisory(cve):
    a = CASES[cve]["advisory"]
    for key in ("bulletin", "bulletin_url", "component", "type", "severity", "affected_versions", "bug_id", "sources"):
        assert a.get(key), key
    assert a["bulletin_url"].endswith(a["bulletin"])


@pytest.mark.parametrize("cve", by_status("NEEDS_WORK") + by_status("HISTORICAL"))
def test_hold_reasons_are_defined(cve):
    reasons = CASES[cve].get("hold_reasons")
    assert reasons, "NEEDS_WORK·HISTORICAL 은 보류 사유가 있어야 함"
    assert set(reasons) <= set(INV["hold_reason_codes"])


@pytest.mark.parametrize("cve", by_status("HISTORICAL"))
def test_historical_is_out_of_range(cve):
    assert "OUT_OF_RANGE" in CASES[cve]["hold_reasons"]


def test_excluded_reasons_are_defined():
    for c in EXC["cases"]:
        assert c["support_status"] == "EXCLUDED"
        assert c["exclude_reason"] in EXC["reason_codes"]


def test_mismatch_means_not_ready():
    for cve, c in CASES.items():
        if not c["pattern_type_agrees"] and c["patch"]["support_status"] != "HISTORICAL":
            assert c["patch"]["support_status"] == "NEEDS_WORK", cve
            # 팀 확정 대기(CLASSIFICATION_MISMATCH) 또는 분류기 미지원 형태(UNSUPPORTED_FORM, #57 ③)
            assert {"CLASSIFICATION_MISMATCH", "UNSUPPORTED_FORM", "RULE_NOT_READY"} & set(c["hold_reasons"]), cve


# --- 수동 정답 위치 (#40 A "READY 메타데이터 보완: 파일·메서드·줄") -------------------

GROUND_TRUTH = json.loads(
    (ROOT / "baselines" / "ground_truth.json").read_text(encoding="utf-8")
)
GT_CASES = {c["patch"]["cve"]: c["manual"] for c in GROUND_TRUTH["cases"]}


def manual_answer(cve: str) -> dict:
    m = CASES[cve]["manual_answer"]
    if m.get("source") == "baselines/ground_truth.json":
        return GT_CASES[cve]
    return m


def source_line(cve: str, side: str, file: str, line: int) -> str:
    text = (ROOT / "sources" / cve / side / file).read_text(encoding="utf-8")
    return text.split("\n")[line - 1]


@pytest.mark.parametrize("cve", by_status("READY"))
def test_ready_has_manual_answer(cve):
    m = manual_answer(cve)
    assert m["changed_methods"]
    changed = {f["path"] for f in json.loads(
        (ROOT / "sources" / cve / "source.json").read_text(encoding="utf-8"))["changed_files"]}
    for cm in m["changed_methods"]:
        assert cm["file"] in changed
        for side in ("before", "after"):
            span = cm[side]
            if span is None:
                continue
            assert span["start_line"] <= span["end_line"]
            # 메서드 범위 끝 줄은 닫는 중괄호이고, 범위 안 중괄호 짝이 맞음
            assert source_line(cve, side, cm["file"], span["end_line"]).strip().startswith("}")
            lines = (ROOT / "sources" / cve / side / cm["file"]).read_text(
                encoding="utf-8").split("\n")[span["start_line"] - 1:span["end_line"]]
            code = "\n".join(l.split("//")[0] for l in lines)
            assert code.count("{") == code.count("}")
        name = cm["signature"].split("(")[0]
        body = (ROOT / "sources" / cve / "after" / cm["file"]).read_text(encoding="utf-8").split("\n")
        start, end = cm["after"]["start_line"], cm["after"]["end_line"]
        assert any(f" {name}(" in l for l in body[start - 1:end])


def test_new_manual_answers_point_at_patched_lines():
    """ground_truth 밖 4건: 추가된 Guard·조건, 교체된 API, 탐지 줄이 원본의 해당 코드를 가리키는지."""
    f = "services/core/java/com/android/server/wm/ActivityTaskManagerService.java"
    assert "enforceCallingPermission(CONTROL_KEYGUARD" in source_line("CVE-2023-40094", "after", f, 3398)
    assert "mRootWindowContainer.forAllDisplays(" in source_line("CVE-2023-40094", "before", f, 3406)
    assert "mRootWindowContainer.forAllDisplays(" in source_line("CVE-2023-40094", "after", f, 3408)

    f = "services/core/java/com/android/server/media/MediaSessionRecord.java"
    assert "pi != null && pi.isActivity()" in source_line("CVE-2023-40111", "after", f, 1066)
    assert "MediaButtonReceiverHolder.create(mUserId, pi, mPackageName)" in source_line("CVE-2023-40111", "before", f, 1066)
    assert "MediaButtonReceiverHolder.create(mUserId, pi, mPackageName)" in source_line("CVE-2023-40111", "after", f, 1074)

    f = "core/java/android/hardware/usb/UsbConfiguration.java"
    assert "in.readParcelableArray(UsbInterface.class.getClassLoader());" in source_line("CVE-2023-40109", "before", f, 175)
    assert "UsbInterface.class.getClassLoader(), UsbInterface.class);" in source_line("CVE-2023-40109", "after", f, 176)

    f = "services/core/java/com/android/server/accounts/AccountManagerService.java"
    assert "if (!type.equals(mAccountType))" in source_line("CVE-2025-0086", "after", f, 3193)


REGRESSION_SET = ["CVE-2023-40105", "CVE-2024-0037", "CVE-2023-40094", "CVE-2023-40111", "CVE-2023-40109"]


def _has_tree_sitter() -> bool:
    try:
        import tree_sitter_java  # noqa: F401
    except ImportError:
        return False
    return True


@pytest.mark.skipif(not _has_tree_sitter(),
                    reason='analysis 선택 의존성 필요 (pip install -e ".[analysis]")')
@pytest.mark.parametrize("cve", REGRESSION_SET)
def test_regression_set_matches_manual_answer(cve, tmp_path):
    """2주차 최소 완료선 '5건 모두 수동 정답 위치와 비교': C 검증기 탐지 위치 == 수동 정답."""
    from aosp1day.ruleengine import validate_cve

    result = validate_cve(
        cve,
        pattern_path=ROOT / "patterns" / f"{cve}.json",
        sources_root=ROOT / "sources" / cve,
        output_root=tmp_path / "output",
    )
    loc = manual_answer(cve)["detection_locations"]
    expected = {(e["file"], e["method"], e["sink_line"]) for e in loc["before_hits"]}
    actual = {(h.file, h.method, h.line) for h in result.before.hits if h.target_id}
    assert actual == expected
    assert result.after.target_hits == 0


# --- #57 논의 반영 ------------------------------------------------------------

def test_needs_fetch_means_agreed_but_no_sources():
    """NEEDS_FETCH: 분류는 확정(일치)됐지만 sources/ 에 전·후 소스가 없는 건."""
    found = [cve for cve, c in CASES.items() if "NEEDS_FETCH" in (c.get("hold_reasons") or [])]
    assert found
    for cve in found:
        c = CASES[cve]
        assert c["patch"]["support_status"] == "NEEDS_WORK"
        assert c["pattern_type_agrees"] is True
        assert not (ROOT / "sources" / cve).exists()


def test_retro_cutoff_is_commit_date_of_source():
    """CVE-2024-0037 회고 기준 = sources/ 커밋의 반영일(committed_at), 작성일이 아님 (#57 Q4)."""
    a = CASES["CVE-2024-0037"]["advisory"]
    src = json.loads((ROOT / "sources" / "CVE-2024-0037" / "source.json").read_text(encoding="utf-8"))
    assert a["retro_cutoff_at"] == src["committed_at"]
    assert a["retro_cutoff_at"] != src["authored_at"]
    assert a["bulletin"] == "2025-02-01" and a["nvd_bulletin"] == "2024-02-01"   # 공지 날짜는 그대로


def test_unsupported_form_records_detail():
    """UNSUPPORTED_FORM: 수동 분류 유지 + 미지원 형태·추적 이슈 기록, manual_pattern_type == pattern_type (#57 ③)."""
    found = [cve for cve, c in CASES.items() if "UNSUPPORTED_FORM" in (c.get("hold_reasons") or [])]
    assert found == ["CVE-2024-31318"]
    for cve in found:
        c = CASES[cve]
        assert c["manual_pattern_type"] == c["pattern_type"] == "API_REPLACEMENT"
        assert c["classifier_pattern_type"] == "OTHER"
        assert c["patch"]["support_status"] == "NEEDS_WORK"
        assert c["unsupported_form"] == "OVERRIDE_METHOD_REPLACEMENT"
        assert c["tracking_issue"] == "#50"


def test_manual_pattern_type_matches_pattern_type():
    """manual_pattern_type 이 있으면 pattern_type(수동 분류)과 같아야 함."""
    for cve, c in CASES.items():
        if "manual_pattern_type" in c:
            assert c["manual_pattern_type"] == c["pattern_type"], cve
