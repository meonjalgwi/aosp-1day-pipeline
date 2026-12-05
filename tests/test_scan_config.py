"""ScanConfig 로드·기본값·scan_snapshot (PR #53 리뷰 반영)."""

from __future__ import annotations

from pathlib import Path

import pytest

from aosp1day.config import (
    DEFAULT_AIDL_PATHS,
    DEFAULT_PATHS_BY_TEMPLATE,
    FRAMEWORK_JAVA,
    SERVICES_JAVA,
    Config,
    ScanConfig,
)

ROOT = Path(__file__).resolve().parents[1]
PINNED = "008444ab4b0b846a884dcbe6de97d8d5cd4e7451"

pytest.importorskip("yaml")


def write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "config.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def test_example_yaml_matches_defaults():
    cfg = Config.load(ROOT / "config.example.yaml")
    assert cfg.scan == ScanConfig()
    assert cfg.scan.aosp_revision == PINNED
    assert cfg.scan.source_ref == "android-latest-release"
    assert cfg.scan.aosp_branch == "android17-qpr2-release"


def test_paths_by_template_team_decision():
    scan = ScanConfig()
    assert scan.paths_for("perm_guard") == [SERVICES_JAVA]
    assert scan.paths_for("api_guard") == [SERVICES_JAVA]
    assert scan.paths_for("api_usage") == [SERVICES_JAVA, FRAMEWORK_JAVA]
    assert scan.paths_for("llm_synth_rule") == [SERVICES_JAVA]      # 등록 안 된 템플릿 → default
    assert scan.aidl_paths == list(DEFAULT_AIDL_PATHS)
    for paths in scan.paths_by_template.values():                   # .aidl 은 M6 범위에 없음
        assert not any(p.endswith(".aidl") for p in paths)


def test_empty_scan_section_uses_defaults(tmp_path):
    cfg = Config.load(write(tmp_path, "scan:\n"))
    assert cfg.scan == ScanConfig()


def test_empty_file_uses_defaults(tmp_path):
    assert Config.load(write(tmp_path, "")) == Config()


def test_partial_paths_by_template_keeps_other_defaults(tmp_path):
    smoke = ["services/core/java/com/android/server/**/*.java",
             "services/autofill/java/com/android/server/**/*.java"]
    yaml_text = "scan:\n  paths_by_template:\n    perm_guard:\n" + "".join(f'      - "{p}"\n' for p in smoke)
    cfg = Config.load(write(tmp_path, yaml_text))
    assert cfg.scan.paths_for("perm_guard") == smoke
    assert cfg.scan.paths_for("api_usage") == list(DEFAULT_PATHS_BY_TEMPLATE["api_usage"])
    assert cfg.scan.aosp_revision == PINNED


def test_legacy_scan_paths_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="scan.paths_by_template"):
        Config.load(write(tmp_path, 'scan_paths:\n  - "services/**/*.java"\n'))


def test_scan_section_must_be_mapping(tmp_path):
    with pytest.raises(ValueError, match="key: value"):
        Config.load(write(tmp_path, "scan: services\n"))


def test_utf8_comments(tmp_path):
    cfg = Config.load(write(tmp_path, "# 한글 주석\nscan:\n  apply_bulletins_since: \"2026-12\"  # 보안 공지\n"))
    assert cfg.scan.apply_bulletins_since == "2026-12"


def test_scan_snapshot_default():
    assert ScanConfig().scan_snapshot == "android-latest-release(android17-qpr2-release)@008444ab"


def test_scan_snapshot_follows_config():
    # 다른 브랜치로 바꾸면 'android-latest-release' 문구가 따라 붙지 않음
    scan = ScanConfig(source_ref="", aosp_branch="android16-qpr2-release", aosp_revision="abcdef1234567890")
    assert scan.scan_snapshot == "android16-qpr2-release@abcdef12"
    scan = ScanConfig(source_ref="android16-qpr2-release", aosp_branch="android16-qpr2-release",
                      aosp_revision="abcdef1234567890")
    assert scan.scan_snapshot == "android16-qpr2-release@abcdef12"


def test_scan_snapshot_with_bulletins():
    assert ScanConfig(apply_bulletins_since="2026-12").scan_snapshot.endswith(" + ASB 2026-12~")
