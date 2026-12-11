#!/usr/bin/env python3
"""L5 책임 있는 공개: 저장소에 커밋하는 후보 파일에서 tp·hold(·미검토) 후보의 위치·코드·원본 ID 를 지운다.

    python scripts/mask_l5.py                 # examples/output 를 제자리에서 마스킹
    python scripts/mask_l5.py --check         # 마스킹이 안 된 후보가 있으면 실패 (커밋 전 확인용)
                                              # evaluation/** JSON 에 후보가 없고 result.json 이 집계만인지도 확인

- 판정은 labels.json 을 따른다. fp 로 확인된 후보만 위치를 남긴다 (reporting --public 과 같은 기준).
- 원본 ID 는 `<CVE>:masked-<n>` 으로 바꾸고 labels.json 의 키도 같이 바꾼다. 원본 대응표는 저장소 밖에 둔다
  (--map 으로 지정한 파일. 기본은 output/l5_id_map.json, .gitignore 대상).
- 지우는 값: file·class·cls·method·snippet·줄 번호·receiver·api·call_path·note·legacy_id 등 위치를 알 수 있는 값.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MASK = "(비공개: L5)"
LOCATION_KEYS = {"file", "class", "cls", "method", "snippet", "start_line", "end_line", "line", "receiver", "api",
                 "call_path", "present_guards", "note", "legacy_id", "patch_commit", "verified", "args", "arg_types",
                 "receiver_type", "text"}


def scrub(o):
    if isinstance(o, dict):
        return {k: (None if k in LOCATION_KEYS and isinstance(v, (int, float)) and not isinstance(v, bool) else
                    MASK if k in LOCATION_KEYS and not isinstance(v, (dict, list)) else
                    [] if k in LOCATION_KEYS and isinstance(v, list) else scrub(v)) for k, v in o.items()}
    if isinstance(o, list):
        return [scrub(x) for x in o]
    return o


def leaked_keys(o, prefix: str = "") -> list[str]:
    """마스킹돼야 할 위치 값(LOCATION_KEYS)이 원문으로 남은 경로 목록. 마스킹 값은 MASK·None·빈 목록 (#79 리뷰)."""
    out = []
    if isinstance(o, dict):
        for k, v in o.items():
            path = f"{prefix}.{k}" if prefix else k
            if k in LOCATION_KEYS:
                if isinstance(v, dict):
                    out += leaked_keys(v, path)
                elif v not in (MASK, None, []):
                    out.append(path)
            else:
                out += leaked_keys(v, path)
    elif isinstance(o, list):
        for i, x in enumerate(o):
            out += leaked_keys(x, f"{prefix}[{i}]")
    return out


def sensitive_ids(labels: dict) -> set[str]:
    return {k for k, v in labels.items() if v.get("label") != "fp"}


def walk_candidates(doc):
    """후보 객체(id 와 cve_id 가 있는 dict)를 모두 돌려준다."""
    if isinstance(doc, dict):
        if "id" in doc and "cve_id" in doc:
            yield doc
        for v in doc.values():
            yield from walk_candidates(v)
    elif isinstance(doc, list):
        for x in doc:
            yield from walk_candidates(x)


def _write_like(path: Path, obj, original: bytes) -> None:
    """원래 파일의 줄바꿈(CRLF/LF)과 마지막 줄바꿈 여부를 그대로 둔다 (diff 를 마스킹한 줄로만 한정)."""
    text = json.dumps(obj, ensure_ascii=False, indent=2)
    if original.endswith(b"\n"):
        text += "\n"
    if b"\r\n" in original:
        text = text.replace("\n", "\r\n")
    path.write_bytes(text.encode("utf-8"))


def result_violations(eval_dir: Path) -> list[str]:
    """evaluation/** 의 커밋 대상 JSON 확인 (L5, #79 리뷰).

    - 모든 JSON: 마스킹 안 된 후보 객체(id·cve_id 가 있는 dict)나 후보별 rows 가 있으면 위반
    - result.json: 집계만 담아야 하므로 위치 값(file·call_path·snippet)도 위반
      (patterns·sources 의 패치 위치는 공개 패치 정보라 검사하지 않음)
    """
    bad = []
    for f in sorted(eval_dir.glob("**/*.json")):
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        rel = f.relative_to(ROOT) if f.is_relative_to(ROOT) else f
        if isinstance(doc, dict) and isinstance(doc.get("rows"), list) and doc["rows"]:
            bad.append(f"{rel}: 후보별 rows {len(doc['rows'])}건 (output/ 로 옮기기)")
        n = sum(1 for c in walk_candidates(doc) if ":masked-" not in str(c.get("id", "")))
        if n:
            bad.append(f"{rel}: 마스킹 안 된 후보 {n}건")
        if f.name != "result.json":
            continue
        stack = [doc]
        while stack:
            o = stack.pop()
            if isinstance(o, dict):
                for k, v in o.items():
                    if k in ("file", "call_path", "snippet") and v and v != MASK:
                        bad.append(f"{rel}: 위치 값 '{k}'")
                    stack.append(v)
            elif isinstance(o, list):
                stack.extend(o)
    return sorted(set(bad))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", default=str(ROOT / "examples/output"))
    ap.add_argument("--map", default=str(ROOT / "output/l5_id_map.json"))
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--eval-dir", default=str(ROOT / "evaluation"), help="--check 때 result.json 을 확인할 폴더")
    a = ap.parse_args(argv)

    d = Path(a.dir)
    lab_path = d / "labels.json"
    labels_doc = json.loads(lab_path.read_text(encoding="utf-8"))
    labels = labels_doc["labels"]
    files = (sorted(d.glob("candidates.json")) + sorted(d.glob("CVE-*/candidates.json"))
             + sorted(d.glob("report/*.json")))                     # 공개용 보고서도 후보를 담음 (#84)

    # 미검토 후보도 공개하지 않는다: 후보 파일에 있는데 라벨이 없으면 민감으로 본다
    all_ids = {c["id"] for f in files for c in walk_candidates(json.loads(f.read_text(encoding="utf-8")))}
    secret = sensitive_ids(labels) | {i for i in all_ids if i not in labels}
    secret = {i for i in secret if ":masked-" not in i}

    if a.check:
        bad = []
        for f in files:
            for c in walk_candidates(json.loads(f.read_text(encoding="utf-8"))):
                lab = labels.get(c["id"], {}).get("label")
                if lab == "fp":
                    continue
                rel = f.relative_to(ROOT) if f.is_relative_to(ROOT) else f
                if ":masked-" not in c["id"]:
                    bad.append(f"{rel}: {c['id']} ({lab or '미검토'}) 원본 ID")
                # LOCATION_KEYS 전체를 재귀로 확인 (file 만 지우고 method·snippet·call_path 등이 남는 부분 마스킹 방지)
                for k in leaked_keys(c):
                    bad.append(f"{rel}: {c['id']} ({lab or '미검토'}) {k}")
        for k, v in labels.items():
            if v.get("label") != "fp":
                if ":masked-" not in k:
                    bad.append(f"labels.json: {k} 원본 ID")
                for p in leaked_keys(v):
                    bad.append(f"labels.json: {k} {p}")
        bad += result_violations(Path(a.eval_dir))
        if bad:
            print("[mask_l5] L5 위반 (마스킹 안 된 비공개 후보·집계가 아닌 결과 파일):", *bad, sep="\n  ", file=sys.stderr)
            return 1
        print(f"[mask_l5] 확인: 비공개 후보 위치 노출 없음 ({len(files)}개 파일), evaluation/** 에 후보 없음·result.json 은 집계만")
        return 0

    if not secret:
        print("[mask_l5] 마스킹할 후보 없음")
        return 0
    idmap = {old: f"{old.split(':')[0]}:masked-{i}" for i, old in enumerate(sorted(secret), 1)}

    def rewrite(o):
        if isinstance(o, dict):
            if o.get("id") in idmap and "cve_id" in o:
                o = scrub(o)
                o["id"] = idmap[o["id"]] if o["id"] in idmap else o["id"]
                o["masked"] = True
                return o
            return {k: rewrite(v) for k, v in o.items()}
        if isinstance(o, list):
            return [rewrite(x) for x in o]
        if isinstance(o, str) and o in idmap:
            return idmap[o]
        return o

    for f in files:
        doc = json.loads(f.read_text(encoding="utf-8"))
        _write_like(f, rewrite(doc), f.read_bytes())
    new_labels = {}
    for k, v in labels.items():
        if k in idmap:
            v = scrub(v)
            new_labels[idmap[k]] = v
        else:
            new_labels[k] = v
    labels_doc["labels"] = new_labels
    labels_doc["l5_masked"] = f"tp·hold·미검토 후보 {len(idmap)}건의 위치·코드·원본 ID 를 지움 (scripts/mask_l5.py)"
    _write_like(lab_path, labels_doc, lab_path.read_bytes())

    mp = Path(a.map)
    mp.parent.mkdir(parents=True, exist_ok=True)
    mp.write_text(json.dumps(idmap, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[mask_l5] {len(idmap)}건 마스킹 ({len(files)}개 파일). 원본 ID 대응표: {mp} (커밋 금지)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
