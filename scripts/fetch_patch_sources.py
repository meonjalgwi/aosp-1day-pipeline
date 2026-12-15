"""보안 공지 목록의 패치 전·후 소스를 gitiles 로 받아 sources/<CVE>/ 를 만든다 (add_cve.py 와 같은 구조).

usage: python scripts/fetch_patch_sources.py [jobs.txt] [sources_dir]
  jobs.txt 한 줄: <CVE> <commit> <공지 월 YYYY-MM> <같은 커밋의 CVE 목록, 쉼표>
  기본: dataset/bulletin_framework_2023_2025.txt -> sources/
git fetch 로 여러 커밋을 한 번에 받으면 HTTP 400 이 나서 gitiles ?format=JSON/TEXT 를 쓴다. 약 5분.
"""
import base64, hashlib, json, subprocess, sys, tempfile, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from datetime import date
G = "https://android.googlesource.com/platform/frameworks/base/+/"
REPO = Path(__file__).resolve().parents[1]
JOBS = Path(sys.argv[1]) if len(sys.argv) > 1 else REPO / "dataset/bulletin_framework_2023_2025.txt"
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else REPO / "sources"
EXT = (".java", ".kt", ".aidl")

def get(url, tries=3):
    for i in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=60) as r:
                return r.read()
        except Exception as e:
            err = e
    raise err

def text(rev, path):
    return base64.b64decode(get(f"{G}{rev}/{path}?format=TEXT"))

def build(line):
    cve, commit, mon, allcves = line.split()
    out = OUT / cve
    if (out / "source.json").exists():
        return cve, "exists"
    try:
        meta = json.loads(get(f"{G}{commit}?format=JSON").decode()[5:])
        parent = meta["parents"][0]
        diff = meta.get("tree_diff", [])
        mod = [d["new_path"] for d in diff if d["type"] in ("modify", "rename")]
        one = {d["new_path"] if d["type"] == "add" else d["old_path"]: d["type"] for d in diff if d["type"] in ("add", "delete")}
        files = [p for p in mod if p.endswith(EXT)]
        if not files:
            return cve, "no_code_files"
        entries = []
        for p in files:
            b, a = text(parent, p), text(commit, p)
            for side, data in (("before", b), ("after", a)):
                dst = out / side / p; dst.parent.mkdir(parents=True, exist_ok=True); dst.write_bytes(data)
            entries.append({"path": p, "before": f"before/{p}", "before_sha256": hashlib.sha256(b).hexdigest(),
                            "after": f"after/{p}", "after_sha256": hashlib.sha256(a).hexdigest()})
        chunks = []
        for p in files:
            r = subprocess.run(["git", "diff", "--no-index", "--", f"before/{p}", f"after/{p}"], cwd=out, capture_output=True)
            chunks.append(r.stdout.replace(f"a/before/{p}".encode(), f"a/{p}".encode()).replace(f"b/after/{p}".encode(), f"b/{p}".encode()))
        (out / "patch.diff").write_bytes(b"".join(chunks))
        msg = meta.get("message", "")
        doc = {"cve": cve, "repository": "platform/frameworks/base", "commit": commit, "parent_commit": parent,
               "commit_url": G + commit, "subject": msg.splitlines()[0] if msg else "",
               "bulletin": f"https://source.android.com/docs/security/bulletin/{mon}-01", "also_cves": allcves.split(","),
               "changed_files": entries, "diff": "patch.diff", "fetched_from": "gitiles", "fetched_at": date.today().isoformat(),
               "fetched_by": "scripts/fetch_patch_sources.py",
               "skipped_files": [{"path": p, "reason": "코드 파일 아님"} for p in mod if p not in files] + [{"path": p, "reason": t} for p, t in one.items()]}
        (out / "source.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
        return cve, f"ok {len(files)}"
    except Exception as e:
        return cve, f"error {type(e).__name__}: {str(e)[:80]}"

jobs = [l for l in JOBS.read_text().splitlines() if l.strip()]
with ThreadPoolExecutor(8) as ex:
    res = list(ex.map(build, jobs))
print(json.dumps(dict(res), ensure_ascii=False, indent=1))
from collections import Counter
print(Counter(v.split()[0] for _, v in res))
