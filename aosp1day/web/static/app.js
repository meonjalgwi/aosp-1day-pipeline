/* M10 웹 대시보드 — 빌드 없는 단일 파일 프론트.
 * 데이터는 /api/* 에서만 받는다 (파일 값 그대로). 문구 번역(EN/KO)은 여기서.
 * 디자인: Figma "먼잘귀 변종 탐지 대시보드" (Screens 페이지, 기능 메모 포함).
 */
"use strict";

/* ------------------------------------------------------------------ utils */
const $ = (sel, el = document) => el.querySelector(sel);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const blank = (v) => v === null || v === undefined || v === "";
const dash = (v) => (blank(v) ? "–" : v);
const base = (p) => String(p || "").split("/").pop();
const dir = (p) => { const a = String(p || "").split("/"); a.pop(); return a.join("/"); };
const pct = (x) => (typeof x === "number" ? `${(x * 100).toFixed(1)}%` : "–");
const plain = (md) => String(md || "").replace(/\*\*/g, "").replace(/`/g, "");   // 툴팁용: markdown 표시 제거
const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* 저장 불가 환경 */ } },
};

/* ------------------------------------------------------------------ icons (lucide, ISC) */
const PATHS = {
  overview: '<rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/>',
  patterns: '<rect width="8" height="8" x="3" y="3" rx="2"/><path d="M7 11v4a2 2 0 0 0 2 2h4"/><rect width="8" height="8" x="13" y="13" rx="2"/>',
  rules: '<path d="m3 17 2 2 4-4"/><path d="m3 7 2 2 4-4"/><path d="M13 6h8"/><path d="M13 12h8"/><path d="M13 18h8"/>',
  candidates: '<path d="M3 7V5a2 2 0 0 1 2-2h2"/><path d="M17 3h2a2 2 0 0 1 2 2v2"/><path d="M21 17v2a2 2 0 0 1-2 2h-2"/><path d="M7 21H5a2 2 0 0 1-2-2v-2"/><circle cx="12" cy="12" r="3"/><path d="m16 16-1.9-1.9"/>',
  report: '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10 9H8"/><path d="M16 13H8"/><path d="M16 17H8"/>',
  refresh: '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
  languages: '<path d="m5 8 6 6"/><path d="m4 14 6-6 2-3"/><path d="M2 5h12"/><path d="M7 2h1"/><path d="m22 22-5-10-5 10"/><path d="M14 18h6"/>',
  chevron: '<path d="m6 9 6 6 6-6"/>',
  ext: '<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
  file: '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/>',
  code: '<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>',
  list: '<path d="M3 12h.01"/><path d="M3 18h.01"/><path d="M3 6h.01"/><path d="M8 12h13"/><path d="M8 18h13"/><path d="M8 6h13"/>',
  hash: '<line x1="4" x2="20" y1="9" y2="9"/><line x1="4" x2="20" y1="15" y2="15"/><line x1="10" x2="8" y1="3" y2="21"/><line x1="16" x2="14" y1="3" y2="21"/>',
  zap: '<path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/>',
  sliders: '<path d="M20 7h-9"/><path d="M14 17H5"/><circle cx="17" cy="17" r="3"/><circle cx="7" cy="7" r="3"/>',
  route: '<circle cx="6" cy="19" r="3"/><path d="M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15"/><circle cx="18" cy="5" r="3"/>',
  alert: '<circle cx="12" cy="12" r="10"/><line x1="12" x2="12" y1="8" y2="12"/><line x1="12" x2="12.01" y1="16" y2="16"/>',
  shieldx: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m14.5 9.5-5 5"/><path d="m9.5 9.5 5 5"/>',
  check: '<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>',
  note: '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
  lock: '<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  db: '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5V19A9 3 0 0 0 21 19V5"/><path d="M3 12A9 3 0 0 0 21 12"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/>',
  arrow: '<path d="M5 12h14"/><path d="m12 5 7 7-7 7"/>',
  pointer: '<path d="M22 14a8 8 0 0 1-8 8"/><path d="M18 11v-1a2 2 0 0 0-2-2a2 2 0 0 0-2 2"/><path d="M14 10V9a2 2 0 0 0-2-2a2 2 0 0 0-2 2v1"/><path d="M10 9.5V4a2 2 0 0 0-2-2a2 2 0 0 0-2 2v10"/><path d="M18 11a2 2 0 1 1 4 0v3a8 8 0 0 1-8 8h-2c-2.8 0-4.5-.86-5.99-2.34l-3.6-3.6a2 2 0 0 1 2.83-2.82L7 15"/>',
  minus: '<path d="M3 7V5a2 2 0 0 1 2-2h2"/><path d="M17 3h2a2 2 0 0 1 2 2v2"/><path d="M21 17v2a2 2 0 0 1-2 2h-2"/><path d="M7 21H5a2 2 0 0 1-2-2v-2"/><path d="M8 12h8"/>',
};
const icon = (k, size = 18, color = "currentColor", sw = 1.8) =>
  `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="${color}" stroke-width="${sw}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${PATHS[k] || ""}</svg>`;
const LOGO = '<svg width="26" height="26" viewBox="0 0 26 26" fill="none" aria-hidden="true"><path d="M4.5 21.5V5.5L13 14.5L21.5 5.5V21.5" stroke="#ecc8e1" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/></svg>';

/* ------------------------------------------------------------------ i18n */
const T = {
  en: {
    brand: "Meonjalgwi", brandSub: "AOSP 1-Day Dashboard",
    overview: "Overview", patterns: "Patterns", rules: "Rules", candidates: "Candidates", report: "Report",
    scanTarget: "SCAN TARGET", dataset: "DATASET", cves: "CVEs", all: "All", reload: "Reload files",
    language: "Language", bulletin: "Bulletin", conflict: "Status conflict", conflictHelp: "The two files record different statuses; both are shown.",
    mask: "L5 masking on", maskHelp: "Locations, code and evidence of tp, hold and unlabeled candidates are not shown (docs/limitations.md L5).",
    nCves: (n) => `${n} CVEs`, pickCve: "Select CVE",
    // overview
    fixType: "Fix type", ruleVerdict: "Rule verdict", variantCands: "Variant candidates", labelProgress: "Labeling progress",
    ruleVerdictHelp: "Differential check result (validation_result.json). Note below: baseline match (baselines/ground_truth.json).",
    progressHelp: "Candidates with a label (tp · fp · hold) / all candidates (examples/output/labels.json).",
    noRule: "No rule", notScanned: "Not scanned", matchesBaseline: "Matches baseline", draft: "draft",
    hiddenN: (n) => `${n} location${n === 1 ? "" : "s"} hidden (L5)`,
    patchInfo: "Patch info", diff: "diff", component: "Component", type: "Type", checkClass: "Check class", affected: "Affected versions",
    vulnType: "Vulnerability type", severity: "Severity", vulnMethods: "Vulnerable methods", noAdvisory: "No advisory",
    patchedIn: (n) => `Patched in ${n}`, evidence: "Evidence", delegated: "found in a delegated method",
    notChecked: (n, r) => `${n} (${r}): not checked (representative 5 only)`, suspect: (n) => `${n}: possibly unpatched (L5, team checking)`, suspectFp: (n, k) => `${n}: original patch code not found · all ${k} candidates fp (blocked by another check)`,
    excluded: "Excluded", exclReason: "Exclusion reason", scope: "Scope",
    originalPatch: (d, v) => `Original patch (${d}, affects ${v})`, commit: "Commit", parent: "Parent", changedFiles: "Changed files",
    noDiff: (c) => `diff is available only for CVEs with sources/${c}/patch.diff`,
    retro: "Retrospective summary", retroSub: "Whether candidates from an older snapshot match later bulletin fixes (M11)",
    methodMatches: "method matches", fileMatches: "file matches", acrossRules: (n) => `across all ${n} rules`, matches: "matches",
    noRetroMatch: (c) => `No matches for the ${c} rule`, retroNone: "No retrospective result (merge #81)",
    cveStatus: "CVE status", conflictCount: (c, n) => `${c} has conflicting statuses and is counted twice (sum ${n})`,
    // patterns
    pattern: "Pattern", evidenceTab: "Evidence", changedMethods: "Changed methods", patternType: "Pattern type",
    itemsOf: (n) => `${n}`, files: (n) => `${n} file${n === 1 ? "" : "s"}`, addedByPatch: "Added by patch", guardType: "Guard type",
    lineBefore: "Line numbers: pre-patch code", lineAfter: "Line numbers: patched code", lineScan: (s, r) => `Line numbers: scanned code (side ${s}, revision ${r})`,
    unsupported: (t) => `Pattern type not supported: ${t}`, notFound: (w) => `${w} not found`,
    role: { Source: "Source", Guard: "Guard", Sink: "Sink", "추가된 조건": "Added condition", "대상 API": "Target API", "위험 API": "Unsafe API", "안전 API": "Safe API" },
    // rules
    ruleSource: "Rule source", hits: "Hits", rawJson: "Raw JSON", verdict: "Verdict", template: "Template", targets: "Targets", scopeK: "Analysis scope",
    diffPassed: "Differential check passed", diffFailed: "Differential check failed",
    hitBefore: "Target hit before patch", clearAfter: "Target clear after patch", otherAfter: "Other hits after patch",
    allowed: (l) => (l === null || l === undefined ? "Allowed limit: TBD" : `Allowed limit: ${l}`), nHelp: "The WARN threshold N is not decided yet (docs/design.md).",
    limits: "Analysis limits", beforeHits: "Before patch (before.hits)", afterHits: "After patch (after.hits)", none0: "None (0)",
    matched: "matched",
    // candidates
    candList: "Candidates", nCands: (n) => `${n} candidate${n === 1 ? "" : "s"}`, hidden: "Hidden (L5)", candDetail: "Candidate detail",
    pickRow: "Select a row in the table to see the candidate here", privateDetail: "Location, code and evidence hidden (L5)",
    privateSub: "tp, hold and unlabeled candidates are not shown, under the responsible disclosure rule",
    location: "Location", missingGuard: "missing_guard", reason: "reason", verified: "verified", reach: "Reachability", note: "Label note",
    reachNone: "Per-candidate result not in repo (L5)", reachNoneSub: "Reachability · totals in Report > Reachability", snippet: "snippet",
    notScannedT: "Not scanned yet", notScannedS: "ranked_candidates.json / candidates.json not found",
    notTargetT: "Not a scan target", noCands: "No candidates", seeOverview: "See the reason in Overview",
    col: { service: "Service", method: "Method", sink: "Sink", missing_guard: "Missing guard", score: "Score", review: "Review", label: "Label", fp_reason: "FP reason", retro: "Retro" },
    // report
    evaluation: "Evaluation", preview: "Preview", download: "Download", allCves: "All CVEs (not tied to the selected CVE)",
    evalTitle: "Evaluation (evaluation.json)", precision: "Precision", fpRate: "FP rate", primary: "Track A+B primary", kappa: "κ",
    kappaSub: "Label agreement (#83)", kappaTab: "label agreement tab (#83)", notEvaluated: "Not evaluated yet (M11)",
    inner: ["Android 17 status", "Rule validity", "Variant scan", "Accuracy", "FP reasons", "Retrospective", "Reachability", "grep baseline", "Label agreement"],
    exclReasons: "Exclusion reasons", exclSub: "Records in excluded_cases.json · count", holdReasons: "Hold reasons", holdSub: "hold_reasons records in cve_inventory.json · count",
    noHold: "No hold reason recorded", publicReport: "Public report", publicCap: (n, f) => `M9 public report · all ${n} representative rules · ${f} (not tied to the selected CVE)`,
    notPublic: "Not a public report (L5)", reportPending: "Report not generated yet (M9)", existingOnly: (c) => `${c} · existing files only`,
    cveReport: (c) => `${c} report`, noCveReport: "None yet", fpReasons: "FP reasons", openDoc: "Open document",
    rulesPassed: "Rules scanned (differential PASS)", inventoryCves: "Inventory CVEs", adoptReady: "Adoption (PASS / READY)", adoptTarget: "Adoption (PASS / all but HISTORICAL)",
    target: "target", resultNone: (n) => `No result yet (merge ${n})`, metricsTitle: "metrics (grep · scan · reach)", perRule: "Per rule",
  },
  ko: {
    brand: "먼잘귀", brandSub: "AOSP 1-Day Dashboard",
    overview: "개요", patterns: "취약 패턴", rules: "탐지 규칙", candidates: "변종 후보", report: "보고서",
    scanTarget: "스캔 대상", dataset: "데이터셋", cves: "CVE", all: "전체", reload: "파일 다시 읽기",
    language: "언어", bulletin: "공지", conflict: "상태 충돌", conflictHelp: "두 파일에 상태가 다르게 적혀 있어 둘 다 표시합니다.",
    mask: "공개 기준 마스킹 적용 중 (L5)", maskHelp: "tp·hold·미라벨 후보의 위치·코드·근거는 표시하지 않음 (docs/limitations.md L5)",
    nCves: (n) => `CVE ${n}개`, pickCve: "CVE 선택",
    fixType: "수정 유형", ruleVerdict: "규칙 판정", variantCands: "변종 후보 수", labelProgress: "판정 진행률",
    ruleVerdictHelp: "차분 검증 결과 (validation_result.json). 아래 문구는 기준선 정답 일치 (baselines/ground_truth.json)",
    progressHelp: "라벨(tp·fp·hold)이 있는 후보 / 전체 후보 (examples/output/labels.json)",
    noRule: "규칙 없음", notScanned: "스캔 전", matchesBaseline: "기준선 정답 일치", draft: "정답 초안",
    hiddenN: (n) => `위치 비공개 (L5) ${n}개`,
    patchInfo: "패치 정보", diff: "diff", component: "컴포넌트", type: "유형", checkClass: "검사 분류", affected: "영향 버전",
    vulnType: "취약점 종류", severity: "심각도", vulnMethods: "취약 메서드", noAdvisory: "advisory 없음",
    patchedIn: (n) => `${n} 반영됨`, evidence: "근거", delegated: "위임된 메서드에서 확인",
    notChecked: (n, r) => `${n} (${r}): 확인 안 함 (대표 결과 5건만)`, suspect: (n) => `${n}: 미반영 의심 (L5, 팀 확인 중)`, suspectFp: (n, k) => `${n}: 원래 패치 코드 없음 · 후보 ${k}건 모두 fp (다른 검사로 막힘)`,
    excluded: "제외", exclReason: "제외 사유", scope: "범위",
    originalPatch: (d, v) => `원래 패치 (${d}, 영향 버전 ${v})`, commit: "커밋", parent: "부모 커밋", changedFiles: "바뀐 파일",
    noDiff: (c) => `diff 는 sources/${c}/patch.diff 가 있는 CVE 만 제공`,
    retro: "회고 평가 요약", retroSub: "과거 스냅샷 후보가 이후 공지 패치와 일치하는지 (M11)",
    methodMatches: "method 일치", fileMatches: "file 일치", acrossRules: (n) => `규칙 ${n}개 전체`, matches: "matches",
    noRetroMatch: (c) => `${c} 규칙의 일치 없음`, retroNone: "회고 검증 결과 없음 (#81 병합 후 연결)",
    cveStatus: "CVE 상태", conflictCount: (c, n) => `${c} 는 두 파일의 상태가 달라 두 번 셈 (합계 ${n})`,
    pattern: "패턴", evidenceTab: "근거 코드", changedMethods: "변경 메서드", patternType: "패턴 유형",
    itemsOf: (n) => `${n}`, files: (n) => `파일 ${n}개`, addedByPatch: "패치에서 추가", guardType: "Guard 유형",
    lineBefore: "줄 번호: 패치 전 코드 기준", lineAfter: "줄 번호: 패치 후 코드 기준", lineScan: (s, r) => `줄 번호: 스캔 대상 코드 기준 (side ${s}, revision ${r})`,
    unsupported: (t) => `지원하지 않는 패턴 유형: ${t}`, notFound: (w) => `${w} 없음`,
    role: {},
    ruleSource: "규칙 원문", hits: "탐지 위치", rawJson: "원본 JSON", verdict: "판정", template: "템플릿", targets: "대상", scopeK: "분석 범위",
    diffPassed: "차분 검증 통과", diffFailed: "차분 검증 실패",
    hitBefore: "패치 전 대상 탐지", clearAfter: "패치 후 대상 미탐지", otherAfter: "패치 후 다른 위치",
    allowed: (l) => (l === null || l === undefined ? "허용 상한: 미정" : `허용 상한: ${l}건`), nHelp: "WARN 기준 N값은 아직 정하지 않음 (docs/design.md 차분 검증 N값)",
    limits: "분석 한계", beforeHits: "패치 전 탐지 (before.hits)", afterHits: "패치 후 탐지 (after.hits)", none0: "없음 (0건)",
    matched: "matched",
    candList: "후보 목록", nCands: (n) => `후보 ${n}개`, hidden: "비공개 (L5)", candDetail: "후보 상세",
    pickRow: "표에서 후보 행을 고르면 상세가 여기에 표시됩니다", privateDetail: "위치·코드·근거 비공개 (L5)",
    privateSub: "tp·hold·라벨 없음 후보는 책임 있는 공개 기준에 따라 위치와 코드를 표시하지 않음",
    location: "위치", missingGuard: "missing_guard", reason: "reason", verified: "verified", reach: "도달성", note: "라벨 note",
    reachNone: "후보별 결과는 저장소에 없음 (L5)", reachNoneSub: "도달성 · 집계는 보고서 > 도달성", snippet: "snippet",
    notScannedT: "아직 스캔하지 않았습니다", notScannedS: "ranked_candidates.json / candidates.json 없음",
    notTargetT: "스캔 대상 아님", noCands: "후보 0개", seeOverview: "개요에서 사유 보기",
    col: { service: "서비스", method: "메서드", sink: "Sink", missing_guard: "누락 Guard", score: "점수", review: "검토", label: "라벨", fp_reason: "fp 사유", retro: "회고" },
    evaluation: "평가 결과", preview: "보고서 미리보기", download: "다운로드", allCves: "전체 CVE 기준 (상단 CVE 선택과 무관)",
    evalTitle: "평가 (evaluation.json)", precision: "Precision", fpRate: "오탐률", primary: "Track A+B 주 지표", kappa: "κ",
    kappaSub: "라벨 일치도 (#83)", kappaTab: "라벨 일치도 탭 (#83)", notEvaluated: "평가 전 (M11)",
    inner: ["Android 17 반영", "규칙 유효성", "유사 결함 탐지", "후보 정확성", "fp 사유", "회고 검증", "도달성", "grep 비교", "라벨 일치도"],
    exclReasons: "제외 사유", exclSub: "excluded_cases.json 기록 수", holdReasons: "보류 사유", holdSub: "cve_inventory.json hold_reasons 기록 수",
    noHold: "보류 사유 기록 없음", publicReport: "공개용 보고서", publicCap: (n, f) => `M9 공개용 보고서 · 대표 ${n}건 전체 · ${f} (선택한 CVE 와 무관)`,
    notPublic: "공개용 보고서 아님 (L5)", reportPending: "보고서 생성 전 (M9)", existingOnly: (c) => `${c} · 있는 파일만 표시`,
    cveReport: (c) => `${c} 보고서`, noCveReport: "아직 없음", fpReasons: "fp 사유", openDoc: "문서 보기",
    rulesPassed: "스캔한 규칙 (차분 검증 PASS)", inventoryCves: "인벤토리 CVE", adoptReady: "규칙 채택률 (PASS / READY)", adoptTarget: "규칙 채택률 (PASS / HISTORICAL 제외 전체)",
    target: "대상", resultNone: (n) => `결과 없음 (${n} 병합 후 연결)`, metricsTitle: "metrics (grep · scan · reach)", perRule: "규칙별 (rules)",
  },
};
/* 파일·data.py 에서 온 한국어 값 → EN 모드 표시 (원문 파일은 그대로) */
const DATA_EN = {
  "구분": "Group", "후보": "Candidates", "미검토": "Unreviewed", "오탐률": "FP rate", "템플릿": "Template", "파싱": "Parsed", "범위": "In scope",
  "사유": "Reason", "전체": "All", "설명": "Description", "항목": "Item", "값": "Value", "규칙 CVE": "Rule CVE", "이후 CVE": "Later CVE",
  "수준": "Level", "상태": "Status", "판정": "Verdict", "확인 위치": "Checked in", "원래 위치 재탐지": "Re-hits at original", "지표": "Metric",
  "3분류 (tp·hold·fp)": "3-class (tp·hold·fp)", "2분류 (tp·hold vs fp)": "2-class (tp·hold vs fp)", "Track A+B (주 지표)": "Track A+B (primary)",
  "독립 라벨 대상 수": "Independently labeled", "일치 수": "Agreements", "Pₒ (관측 일치도)": "Pₒ (observed)", "Pₑ (우연 일치도)": "Pₑ (chance)",
  "라벨러 A (독립 라벨 대상)": "Labeler A (independent set)", "라벨러 B (독립 라벨 대상)": "Labeler B (independent set)",
  "규칙 시점 revision": "Rule-time revision", "LLM 사용": "LLM used", "이후 공지 CVE 수": "Later bulletin CVEs", "이후 공지 상태별": "Later status",
  "후보 수": "Candidates", "규칙별 후보 수": "Candidates per rule", "일치 (method)": "Matches (method)", "일치 (file)": "Matches (file)",
  "분석 / 전체 후보": "Analyzed / all", "status 분포": "Status split", "fp 분석 · 제외": "fp analyzed · dropped", "tp·hold 분석 · 제외": "tp·hold analyzed · dropped",
  "fp 제외 사유별": "fp dropped by reason", "grep 결과": "grep hits", "스캔 후보": "Scan candidates", "도달성 뒤": "After reachability",
  "도달성 뒤 tp · tp+hold": "After reach tp · tp+hold", "검토량 감소 (스캔 / grep)": "Review cut (scan / grep)", "검토량 감소 (도달성 뒤 / grep)": "Review cut (reach / grep)",
  "반영됨": "Patched", "미반영 의심": "Possibly unpatched", "확인 불가": "Can't verify", "불일치": "Mismatch",
  "같은 메서드": "Same method", "위임된 메서드 (1단계)": "Delegated method (1 hop)",
};
const CODE_EN = {
  OUT_OF_RANGE: "Outside ASB 2023–2025 (reference only)", MULTI_REPO: "Fix spans several repositories; remaining commits need checking",
  NEEDS_FETCH: "Before/after sources not fetched", EXTRA_COMMIT_UNCHECKED: "Related extra commit unchecked", UNSUPPORTED_FORM: "Patch form not yet supported",
  NATIVE_CODE: "Native C/C++ fix", NO_PUBLIC_COMMIT: "No public AOSP commit",
  INTERNAL_ONLY: "No entry point a normal app can reach", INTERPROCEDURAL_GUARD: "Check exists in a caller or callee",
  NO_SECURITY_EFFECT: "Sink does not affect other apps or users", DUPLICATE: "Another line of the same method is already a candidate",
  GUARD_NOT_IN_DICT: "Guard not in the guard dictionary", SOURCE_NOT_APP: "Source is not app-controlled",
};
const PROC_EN = [["대표 결과 세트 밖", "Outside the representative set"], ["대표 결과", "Representative result"], ["보류 — ", "Hold — "], ["제외 — ", "Excluded — "],
  ["범위(2023~2025) 밖 참고용", "Outside 2023–2025 (reference)"], ["보류 사유 기록 없음", "no hold reason recorded"], ["hold_reasons 비어 있음", "hold_reasons empty"], ["안전 API: ", "Safe API: "], ["위험 API: ", "Unsafe API: "]];

const S = { lang: store.get("aosp1day.lang") === "ko" ? "ko" : "en", page: "overview", cve: null, status: "ALL", tab: 0, inner: 3, sel: null };
const t = (k, ...a) => { const v = T[S.lang][k] ?? T.en[k]; return typeof v === "function" ? v(...a) : v; };
const L = (s) => (S.lang === "en" && typeof s === "string" && DATA_EN[s]) || s;
const codeText = (code, ko) => (S.lang === "en" && CODE_EN[code]) || ko || "";
const procText = (s) => { if (S.lang !== "en" || !s) return s; let out = s; for (const [k, v] of PROC_EN) out = out.split(k).join(v); return out; };

/* ------------------------------------------------------------------ data */
/* 정적 판 (scripts/build_static_web.py, GitHub Pages): /api/* 대신 미리 뽑아 둔 data/*.json 을 읽는다 */
const STATIC = !!window.AOSP1DAY_STATIC;
function apiPath(u) {
  if (!STATIC) return u;
  let m;
  if (u === "/api/meta") return "data/meta.json";
  if ((m = u.match(/^\/api\/cve\/(CVE-[\d-]+)\/(\w+)$/))) return `data/cve/${m[1]}/${m[2]}.json`;
  if ((m = u.match(/^\/api\/report\?cve=([\w-]+)$/))) return `data/report/${decodeURIComponent(m[1])}.json`;
  if ((m = u.match(/^\/api\/report\/file\/([\w.\-]+)(?:\?cve=([\w-]+))?$/))) return m[2] ? `data/files/${m[2]}/${m[1]}` : `data/files/${m[1]}`;
  return u;
}
let CACHE = {};
async function get(url) {
  if (!CACHE[url]) CACHE[url] = fetch(apiPath(url)).then((r) => { if (!r.ok) throw new Error(`${r.status} ${url}`); return r.json(); });
  return CACHE[url];
}

/* ------------------------------------------------------------------ small UI parts */
const tip = (text) => (text ? `<i class="tip" tabindex="0" data-tip="${esc(plain(text))}">i</i>` : "");
const COLOR = { READY: "green", PASS: "green", NEEDS_WORK: "orange", WARN: "orange", HISTORICAL: "accent", EXCLUDED: "red", FAIL: "red",
  tp: "green", fp: "red", hold: "orange", added: "green", modified: "orange", removed: "red", added_guard: "green" };
const st = (code, label) => `<span class="st"><i class="dot sm c-${COLOR[code] || "muted"}"></i>${esc(label ?? code)}</span>`;
const tag = (text, title) => `<span class="tag"${title ? ` data-tip="${esc(title)}"` : ""}>${esc(text)}</span>`;
const kpi = (k, v, o = {}) => `<div class="kpi${o.glow ? " glow" : ""}"><div class="k">${esc(k)}${tip(o.help)}</div>
  <div class="v${o.word ? " word" : ""}">${o.dot ? `<i class="dot c-${o.dot}"></i>` : ""}${esc(dash(v))}</div>${o.note ? `<div class="n${o.ok ? " ok" : ""}">${o.ok ? '<i class="dot sm c-green"></i>' : ""}${esc(o.note)}</div>` : ""}</div>`;
const tabs = (labels, active, attr, small) => `<div class="tabs${small ? " sm" : ""}" role="tablist">${labels.map((l, i) =>
  `<button class="tab" role="tab" aria-selected="${i === active}" data-${attr}="${i}">${esc(l)}</button>`).join("")}</div>`;
const item = (ic, color, title, sub, o = {}) => `<div class="item${o.sm ? " sm" : ""}${o.top ? " top" : ""}">
  <span class="ic">${icon(ic, o.sm ? 15 : 18, color)}</span><span class="tx"><span class="t${o.mono ? " mono" : ""}${o.one ? " one" : ""}"${o.one ? ` title="${esc(title)}"` : ""}>${esc(title)}</span>
  ${sub ? `<span class="s${o.subOne ? " one" : ""}"${o.subOne ? ` title="${esc(sub)}"` : ""}>${esc(sub)}</span>` : ""}</span>${o.right || ""}</div>`;
const empty = (ic, color, title, sub, go) => `<div class="empty"><span class="ic">${icon(ic, 24, color)}</span><h4>${esc(title)}</h4>${sub ? `<p>${esc(sub)}</p>` : ""}${go ? `<button class="go" data-go="${go}">${esc(t("seeOverview"))}</button>` : ""}</div>`;
function table(cols, rows, o = {}) {
  if (!rows.length) return `<p class="caption">–</p>`;
  return `<table><thead><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead><tbody>${rows.map((r, i) =>
    `<tr${o.click ? ` class="click${o.sel === i ? " sel" : ""}${o.priv && o.priv[i] ? " private" : ""}" data-row="${i}"` : ""}>${r.map((v, j) => {
      const cls = [o.mono && o.mono.includes(j) ? "mono" : "", o.trunc && o.trunc.includes(j) ? "trunc" : ""].join(" ").trim();
      const html = o.cell ? o.cell(v, j, i) : esc(dash(v));
      return `<td${cls ? ` class="${cls}"` : ""}${o.trunc && o.trunc.includes(j) ? ` title="${esc(v)}"` : ""}>${html}</td>`;
    }).join("")}</tr>`).join("")}</tbody></table>`;
}
const dataTable = (obj, o) => (obj ? table(obj.columns.map(L), obj.rows.map((r) => r.map((v) => (typeof v === "string" ? L(v) : v))), o) : "");
function codeHtml(text, kind) {
  const lines = String(text ?? "").split("\n");
  if (kind === "diff") return lines.map((l) => {
    const c = l.startsWith("+") && !l.startsWith("+++") ? "add" : l.startsWith("-") && !l.startsWith("---") ? "del" : l.startsWith("@@") ? "hunk" : "";
    return c ? `<span class="${c}">${esc(l)}</span>` : esc(l);
  }).join("\n");
  return esc(text);
}
function jsonHtml(v) {
  const s = JSON.stringify(v, null, 2) ?? "";
  return esc(s).replace(/(&quot;(?:[^&]|&(?!quot;))*?&quot;)(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?)/g, (m, str, colon, b, n) =>
    str ? (colon ? `<span class="k">${str}</span>${colon}` : `<span class="s">${str}</span>`) : b ? `<span class="b">${b}</span>` : `<span class="n">${n}</span>`);
}
function donut(parts, total, size = 64) {
  const r = size / 2 - 6, c = 2 * Math.PI * r; let off = 0;
  const segs = parts.filter((p) => p.n > 0).map((p) => {
    const len = (p.n / total) * c, gap = parts.filter((x) => x.n > 0).length > 1 ? 3 : 0;
    const s = `<circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="var(--${p.color})" stroke-width="9" stroke-dasharray="${Math.max(0, len - gap)} ${c}" stroke-dashoffset="${-off}" transform="rotate(-90 ${size / 2} ${size / 2})"/>`;
    off += len; return s;
  }).join("");
  return `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" aria-hidden="true"><circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="var(--card)" stroke-width="9"/>${segs}
    <text x="50%" y="50%" text-anchor="middle" dominant-baseline="central" fill="var(--text)" font-size="15" font-weight="600" font-family="Poppins, sans-serif">${total}</text></svg>`;
}
/* 아주 작은 markdown 렌더러 (보고서 미리보기 · 라벨 일치도 문서). 입력은 먼저 escape. */
function md(src) {
  const inline = (s) => esc(s).replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")
    .replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
  const out = []; const lines = String(src || "").split("\n"); let i = 0;
  while (i < lines.length) {
    const l = lines[i];
    if (/^#{1,3} /.test(l)) { const n = l.match(/^#+/)[0].length; out.push(`<h${n}>${inline(l.slice(n + 1))}</h${n}>`); i++; continue; }
    if (/^\s*[-*] /.test(l)) { const items = []; while (i < lines.length && /^\s*[-*] /.test(lines[i])) items.push(`<li>${inline(lines[i].replace(/^\s*[-*] /, ""))}</li>`), i++; out.push(`<ul>${items.join("")}</ul>`); continue; }
    if (/^\|/.test(l)) {
      const rows = []; while (i < lines.length && /^\|/.test(lines[i])) rows.push(lines[i]), i++;
      const cells = (r) => r.replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      const head = cells(rows[0]); const body = rows.slice(2).map(cells);
      out.push(`<table><thead><tr>${head.map((h) => `<th>${inline(h)}</th>`).join("")}</tr></thead><tbody>${body.map((r) => `<tr>${r.map((c) => `<td>${inline(c)}</td>`).join("")}</tr>`).join("")}</tbody></table>`); continue;
    }
    if (/^```/.test(l)) { const buf = []; i++; while (i < lines.length && !/^```/.test(lines[i])) buf.push(lines[i]), i++; i++; out.push(`<pre class="code">${esc(buf.join("\n"))}</pre>`); continue; }
    if (l.trim()) out.push(`<p>${inline(l)}</p>`);
    i++;
  }
  return out.join("");
}

/* ------------------------------------------------------------------ routing */
const PAGES = ["overview", "patterns", "rules", "candidates", "report"];
const NAV_ICON = { overview: "overview", patterns: "patterns", rules: "rules", candidates: "candidates", report: "report" };
function readHash() {
  const m = location.hash.match(/^#\/(\w+)(?:\?(.*))?$/);
  const q = new URLSearchParams(m ? m[2] || "" : "");
  S.page = m && PAGES.includes(m[1]) ? m[1] : "overview";
  if (q.get("cve")) S.cve = q.get("cve");
  S.tab = +(q.get("tab") || 0);
  S.inner = q.has("inner") ? +q.get("inner") : 3;
  S.sel = q.has("row") ? +q.get("row") : null;
}
function go(o = {}) {
  const n = { page: S.page, cve: S.cve, tab: 0, inner: S.inner, row: null, ...o };
  const q = new URLSearchParams({ cve: n.cve });
  if (n.tab) q.set("tab", n.tab);
  if (n.page === "report" && n.inner !== 3) q.set("inner", n.inner);
  if (n.row !== null && n.row !== undefined) q.set("row", n.row);
  location.hash = `#/${n.page}?${q}`;
}

/* ------------------------------------------------------------------ shell */
let META = null;
function renderSidebar() {
  const st = META.scan_target || {};
  const repo = "https://android.googlesource.com/platform/frameworks/base/+/";
  const gh = "https://github.com/meonjalgwi/aosp-1day-pipeline/blob/main/dataset/";
  $("#sidebar").innerHTML = `
    <div class="brand">${LOGO}<div><b>${esc(t("brand"))}</b><small>${esc(t("brandSub"))}</small></div></div>
    <nav aria-label="pages">${PAGES.map((p) => `<a class="nav" href="#/${p}?cve=${esc(S.cve)}" ${S.page === p ? 'aria-current="page"' : ""}>${icon(NAV_ICON[p], 18)}<span>${esc(t(p))}</span></a>`).join("")}</nav>
    <div class="side-spacer"></div>
    <div class="source-card">
      <div style="display:flex;flex-direction:column;gap:6px">
        <span class="lbl">${esc(t("scanTarget"))}</span>
        <span class="big"><i class="dot c-green"></i>${esc(st.name || "–")}</span>
        ${st.branch ? `<a class="branch" href="${repo}refs/heads/${esc(st.branch)}" target="_blank" rel="noopener">${esc(st.branch)}</a>` : ""}
        ${st.commit ? `<a class="chip-link mono" href="${repo}${esc(st.commit)}" target="_blank" rel="noopener">AOSP @ ${esc(st.commit.slice(0, 8))} ${icon("ext", 12, "#d3a2c6", 2.2)}</a>` : ""}
      </div>
      <hr>
      <div style="display:flex;flex-direction:column;gap:6px">
        <span class="lbl">${esc(t("dataset"))}</span>
        <span><span class="num">${META.total}</span> <small class="t-muted">${esc(t("cves"))}</small></span>
        <div class="links"><a class="chip-link" href="${gh}cve_inventory.json" target="_blank" rel="noopener">cve_inventory ${icon("ext", 12, "#d3a2c6", 2.2)}</a>
          <a class="chip-link" href="${gh}excluded_cases.json" target="_blank" rel="noopener">excluded_cases ${icon("ext", 12, "#d3a2c6", 2.2)}</a></div>
      </div>
    </div>`;
}
function cveById(id) { return META.cves.find((c) => c.id === id); }
function renderHeader() {
  const c = cveById(S.cve) || {};
  const meta = [c.status_label, c.pattern_type, c.bulletin ? `${t("bulletin")} ${c.bulletin}` : ""].filter(Boolean).join(" · ");
  const counts = META.status_counts || {};
  const pills = [["ALL", t("all"), META.total], ...META.status_order.map((s) => [s, s, counts[s] || 0])];
  let right = "";
  if (c.conflict) {
    const detail = c.conflict_detail.map((s) => `- ${s.source_file}: ${s.status}${s.reason ? ` · ${s.reason}` : ""}${s.scope ? ` — ${s.scope}` : ""}${s.detail ? ` — ${s.detail}` : ""}`).join("\n");
    right = `<span class="notice warn">${icon("alert", 14, "#f0b37a")}${esc(t("conflict"))}${tip(`${t("conflictHelp")}\n${detail}`)}</span>`;
  } else if (S.page === "candidates" || S.page === "report") {
    right = `<span class="notice">${icon("lock", 14, "#a3999f", 2)}${esc(t("mask"))}${tip(t("maskHelp"))}</span>`;
  }
  const lead = c.statuses && c.statuses[0];
  $("#header").innerHTML = `
    <div class="title-row">
      <div class="title-block"><h1>${esc(t(S.page))}</h1><div class="sum"><b>${esc(S.cve || "–")}</b><span>${esc(meta)}</span></div></div>
      <button class="round-btn" id="reload" title="${esc(t("reload"))}" aria-label="${esc(t("reload"))}">${icon("refresh", 18)}</button>
      <button class="round-btn wide" id="lang" aria-haspopup="menu" aria-label="${esc(t("language"))}">${icon("languages", 18)}${S.lang.toUpperCase()}</button>
      <button class="round-btn wide" id="picker" aria-haspopup="menu"><i class="dot c-${COLOR[lead] || "muted"}"></i>${esc(S.cve || t("pickCve"))} · ${esc(c.status_label || "")} ${icon("chevron", 16, "#a3999f")}</button>
    </div>
    <div class="filter-row">${pills.map(([k, label, n]) => `<button class="pill" aria-pressed="${S.status === k}" data-status="${k}">${esc(label)} <small>${n}</small></button>`).join("")}
      <span class="spacer"></span>${right}</div>`;
}

/* ------------------------------------------------------------------ menus / tooltips */
function closeMenus() { document.querySelectorAll(".menu").forEach((m) => m.remove()); }
function openMenu(anchor, html, width) {
  closeMenus();
  const r = anchor.getBoundingClientRect();
  const m = document.createElement("div");
  m.className = "menu"; m.setAttribute("role", "menu"); m.style.width = `${width}px`;
  m.style.top = `${r.bottom + 8}px`; m.style.left = `${Math.max(12, Math.min(r.right - width, innerWidth - width - 12))}px`;
  m.innerHTML = html; document.body.appendChild(m); return m;
}
function cveMenu(anchor) {
  const list = META.cves.filter((c) => S.status === "ALL" || c.statuses.includes(S.status));
  const html = `<div class="cap">${esc(t("nCves", list.length))}${S.status === "ALL" ? "" : ` · ${esc(S.status)}`}</div><div class="list">${list.map((c) => {
    const reasons = c.reasons.map((r) => (r.text ? `${r.code} (${codeText(r.code, r.text)})` : r.code));
    return `<button class="opt" role="menuitemradio" aria-checked="${c.id === S.cve}" data-cve="${esc(c.id)}"><span class="radio"></span><span>
      <span class="o-t">${esc(c.id)} ${c.statuses.map((s) => st(s)).join(" ")}${c.conflict ? icon("alert", 13, "#f0b37a") : ""}</span>
      <span class="o-s">${esc([c.pattern_type, ...reasons].filter(Boolean).join(" · "))}</span></span></button>`;
  }).join("")}</div>`;
  const m = openMenu(anchor, html, 400);
  m.addEventListener("click", (e) => { const b = e.target.closest("[data-cve]"); if (b) { closeMenus(); go({ cve: b.dataset.cve }); } });
}
function langMenu(anchor) {
  const m = openMenu(anchor, ["en", "ko"].map((l) => `<button class="opt" role="menuitemradio" aria-checked="${S.lang === l}" data-lang="${l}">
    <span style="flex:1">${l === "en" ? "English" : "한국어"}</span><span class="o-s">${l.toUpperCase()}</span></button>`).join(""), 200);
  m.addEventListener("click", (e) => { const b = e.target.closest("[data-lang]"); if (b) { closeMenus(); S.lang = b.dataset.lang; store.set("aosp1day.lang", S.lang); render(); } });
}
function showTip(el) {
  const pop = $("#pop"); const text = el.getAttribute("data-tip"); if (!text) return;
  pop.textContent = text; pop.hidden = false;
  const r = el.getBoundingClientRect(); const w = Math.min(420, pop.offsetWidth);
  pop.style.left = `${Math.max(12, Math.min(r.left, innerWidth - w - 12))}px`;
  const top = r.bottom + 8; pop.style.top = `${top + pop.offsetHeight > innerHeight ? r.top - pop.offsetHeight - 8 : top}px`;
}
document.addEventListener("mouseover", (e) => { const el = e.target.closest("[data-tip]"); if (el) showTip(el); });
document.addEventListener("mouseout", (e) => { if (e.target.closest("[data-tip]")) $("#pop").hidden = true; });
document.addEventListener("focusin", (e) => { const el = e.target.closest("[data-tip]"); if (el) showTip(el); });
document.addEventListener("focusout", () => { $("#pop").hidden = true; });
document.addEventListener("click", (e) => {
  if (!e.target.closest(".menu") && !e.target.closest("#picker") && !e.target.closest("#lang")) closeMenus();
  const b = e.target.closest("button, tr[data-row]"); if (!b) return;
  if (b.id === "picker") return cveMenu(b);
  if (b.id === "lang") return langMenu(b);
  if (b.id === "reload") { CACHE = {}; return boot(); }
  if (b.dataset.status) { S.status = b.dataset.status; renderHeader(); return cveMenu($("#picker")); }
  if (b.dataset.tab !== undefined) return go({ tab: +b.dataset.tab });
  if (b.dataset.inner !== undefined) return go({ tab: S.tab, inner: +b.dataset.inner });
  if (b.dataset.go) return go({ page: b.dataset.go });
  if (b.dataset.row !== undefined) return go({ tab: S.tab, row: +b.dataset.row });
});
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeMenus(); });

/* ------------------------------------------------------------------ pages */
const lineSide = (side) => (side === "before" ? t("lineBefore") : side === "after" ? t("lineAfter") : "");

async function pageOverview() {
  const d = await get(`/api/cve/${S.cve}/overview`);
  const k = d.kpi;
  const baseNote = k.baseline ? `${t("matchesBaseline")} ${k.baseline.matched}/${k.baseline.total}${k.baseline.draft ? ` · ${t("draft")}` : ""}` : null;
  const cands = k.candidates !== null ? String(k.candidates) : k.scan_state === "not_scanned" ? t("notScanned") : "–";
  const lc = k.label_counts;
  const kpis = `<div class="kpis">
    ${kpi(t("fixType"), k.pattern_type, { word: true })}
    ${kpi(t("ruleVerdict"), k.rule_status || t("noRule"), { glow: !!k.rule_status, help: t("ruleVerdictHelp"), note: baseNote, ok: !!baseNote })}
    ${kpi(t("variantCands"), cands, { note: k.private ? t("hiddenN", k.private) : null })}
    ${kpi(t("labelProgress"), k.candidates ? `${k.labeled} / ${k.candidates}` : "–", { help: t("progressHelp"), note: lc ? `tp ${lc.tp} · fp ${lc.fp} · hold ${lc.hold}` : null })}
  </div>`;

  let panel = "";
  if (S.tab === 0) {
    const p = d.processing, l = d.latest, info = d.info;
    let latest;
    if (l.state === "not_checked") latest = `<span class="caption">${esc(t("notChecked", l.name || "Android", l.revision || "–"))}</span>`;
    else if (l.state === "suspect") latest = l.all_fp ? `${st("READY", t("suspectFp", `${l.name} (${l.revision})`, l.all_fp))}${tip(l.help)}` : `${st("WARN", t("suspect", `${l.name} (${l.revision})`))}${tip(l.help)}`;
    else latest = `${st(l.verdict === "반영됨" ? "READY" : "WARN", l.verdict === "반영됨" ? t("patchedIn", l.name) : `${l.name}: ${L(l.verdict)}`)}
      ${l.evidence && l.evidence.length ? `<span class="caption">${esc(t("evidence"))} ${esc(l.evidence.join(", "))}${l.delegate ? ` · ${esc(t("delegated"))}` : ""}</span>` : ""}${tip(l.help)}`;
    const status = p.short ? `${st(p.representative ? "READY" : (d.cve.statuses.find((s) => s !== "EXCLUDED") || d.cve.statuses[0]), procText(p.short))}${tip(procText(p.help))}` : "";
    const excl = d.exclusions.map((s) => `<div class="card inner" style="border-color:var(--red);background:var(--red-soft);gap:4px">
      <div class="caption" style="color:var(--text)">${st("EXCLUDED", t("excluded"))} <b>${esc(t("exclReason"))}</b> ${esc(s.reason)}${s.reason_text ? ` (${esc(codeText(s.reason, s.reason_text))})` : ""}${s.scope ? ` · ${esc(t("scope"))} ${esc(s.scope)}` : ""}</div>
      <div class="caption">${esc(dash(s.detail))}</div></div>`).join("");
    const cell = (k2, v, o = {}) => `<div class="cell${o.wide ? " wide" : ""}"><span class="k">${esc(k2)}${tip(o.help)}</span><span class="v">${o.html || esc(dash(v))}</span></div>`;
    panel = `<div class="caption" style="gap:14px">${status}${!d.advisory ? st("muted", t("noAdvisory")) : ""}<span style="display:inline-flex;gap:8px;align-items:center">${latest}</span></div>
      ${excl}
      <div class="cells c3">${cell(t("component"), info.component)}${cell(t("type"), info.pattern_type)}${cell(t("checkClass"), info.guard_type)}</div>
      <div class="cells c4">${cell(t("affected"), info.affected_versions.join(", "))}${cell(t("bulletin"), info.bulletin, { help: info.bulletin_note })}${cell(t("vulnType"), info.advisory_type)}${cell(t("severity"), info.severity)}</div>
      <div class="cells">${cell(t("vulnMethods"), "", { wide: true, html: info.changed_methods.length ? info.changed_methods.map(esc).join("<br>") : "–" })}</div>`;
  } else {
    const df = d.diff;
    if (!df.text) panel = `${df.commit ? `<p class="caption">${esc(t("commit"))} ${esc(df.commit)}</p>` : ""}${empty("file", "#a3999f", t("noDiff", S.cve), "")}`;
    else panel = `<h3 style="font-size:15px">${esc(t("originalPatch", df.committed || "–", df.affected_versions.join(", ") || "–"))}</h3>
      <p class="caption mono">${esc(t("commit"))} ${esc(df.commit)}${df.parent_commit ? ` · ${esc(t("parent"))} ${esc(df.parent_commit)}` : ""}</p>
      <div class="caption">${esc(t("changedFiles"))} ${df.changed_files.map((f) => tag(base(f), f)).join(" ")}</div>
      <pre class="code fill">${codeHtml(df.text, "diff")}</pre>`;
  }

  const r = d.retro;
  const retro = r ? `<div class="card"><h3>${esc(t("retro"))}</h3><p class="sub hide-sm">${esc(t("retroSub"))}</p>
      <div class="stats"><div class="stat"><span class="v">${dash(r.method_matches)}</span><span class="k">${esc(t("methodMatches"))}</span><span class="n">${esc(t("acrossRules", r.rules))}</span></div>
      <div class="stat"><span class="v">${dash(r.file_matches)}</span><span class="k">${esc(t("fileMatches"))}</span><span class="n">${esc(t("acrossRules", r.rules))}</span></div></div>
      <div class="caption">${esc(t("matches"))}${tip(`${r.source[0]} (${r.source[1]})`)}</div>
      ${r.matches.length ? table(["Rule CVE", "Later CVE", "Level", "Status"].map((x, i) => (S.lang === "ko" ? ["규칙 CVE", "이후 CVE", "수준", "상태"][i] : x)),
        r.matches.map((m) => [m["규칙 CVE"], m["이후 CVE"], m["수준"], m["상태"]]), { mono: [0, 1] }) : `<p class="caption">${esc(t("noRetroMatch", S.cve))}</p>`}
    </div>` : `<div class="card"><h3>${esc(t("retro"))}</h3>${empty("route", "#a3999f", t("retroNone"), "")}</div>`;
  const sc = d.status_counts; const sum = Object.values(sc).reduce((a, b) => a + b, 0);
  const conflictIds = META.cves.filter((c) => c.conflict).map((c) => c.id);
  const statusCard = `<div class="card fill"><h3>${esc(t("cveStatus"))}<span class="spacer"></span><small class="t-muted" style="font-size:12px;font-weight:400;display:inline-flex;gap:6px;align-items:center">${esc(t("nCves", d.total))}${sum !== d.total && conflictIds.length ? `<span class="t-orange" data-tip="${esc(t("conflictCount", conflictIds.join(", "), sum))}">${icon("alert", 14, "#f0b37a")}</span>` : ""}</small></h3>
    <div class="stack">${META.status_order.map((s) => `<i class="c-${COLOR[s]}" style="flex:${sc[s] || 0}"></i>`).join("")}</div>
    <div>${META.status_order.map((s) => `<div class="legend"><i class="dot c-${COLOR[s]}"></i><span class="l">${esc(s)}</span><b>${sc[s] || 0}</b><small class="hide-sm">${sum ? Math.round(((sc[s] || 0) / sum) * 100) : 0}%</small></div>`).join("")}</div>
    </div>`;

  return `${kpis}<div class="row fill split">
    <div class="card grow" style="gap:16px">${tabs([t("patchInfo"), t("diff")], S.tab, "tab")}<div class="col fill scroll">${panel}</div></div>
    <div class="col" style="width:380px;flex:none">${retro}${statusCard}</div></div>`;
}

const KEY_ICON = { file: "file", method: "code", params: "list", line: "hash", api: "zap", call: "zap", name: "zap", argc: "hash", "mode · effect": "sliders", via_helper: "route", reason: "alert", text: "code", exit: "arrow" };
async function pagePatterns() {
  const d = await get(`/api/cve/${S.cve}/patterns`);
  if (d.missing) return `<div class="card fill">${empty("patterns", "#a3999f", t("notFound", t("patterns")), procText(d.processing.text))}</div>`;
  const roles = d.roles || [];
  const kp = [kpi(t("patternType"), d.pattern_type, { word: true })];
  for (const r of roles.filter((x) => x.key !== "source").slice(0, 2)) {
    const names = [...new Set(r.items.map((it) => (it.find((f) => ["api", "call", "name"].includes(f.key)) || {}).value).filter(Boolean))];
    kp.push(kpi(t("role")[r.name] || r.name, String(r.items.length), { note: names.join(" · ") }));
  }
  kp.push(kpi(t("changedMethods"), String(d.changes.length), { note: t("files", d.changed_files) }));
  let panel = "";
  if (S.tab === 0) {
    if (!d.supported) panel = empty("patterns", "#a3999f", t("unsupported", d.pattern_type || "–"), "");
    else {
      const cards = roles.map((r) => {
        const color = { source: "accent", guard: "green", sink: "red", precondition: "green", target_api: "red", unsafe_api: "red", safe_api: "green" }[r.key] || "accent";
        const sub = r.subtitle.status ? `status: ${r.subtitle.status}` : r.subtitle.guard_types ? `${t("guardType")}: ${r.subtitle.guard_types.join(", ")}` : "";
        const items = r.items.map((fields, i) => `${r.items.length > 1 ? `<span class="idx">${i + 1} / ${r.items.length}</span>` : ""}<div class="items">${fields.map((f) => {
          if (f.code) return `<pre class="code wrap" style="margin:4px 0">${esc(f.value)}</pre>`;
          const title = f.key === "file" ? base(f.value) : f.value;
          const subt = f.key === "file" ? `file · ${dir(f.value)}` : f.key;
          return item(KEY_ICON[f.key] || "code", "#d3a2c6", title, subt, { sm: true, mono: !["reason", "mode · effect"].includes(f.key), one: true, subOne: true });
        }).join("")}</div>`).join("");
        return `<div class="role"><span class="bar c-${color}"></span><h4>${esc(t("role")[r.name] || r.name)}${r.added_by_patch ? st("added_guard", t("addedByPatch")) : ""}</h4>
          ${sub ? `<span class="caption">${esc(sub)}</span>` : ""}${r.line_side ? `<span class="basis">${esc(lineSide(r.line_side))}</span>` : ""}
          ${r.items.length ? items : '<span class="caption">–</span>'}</div>`;
      });
      panel = d.pattern_type === "API_REPLACEMENT" ? `<div class="roles arrow">${cards[0]}<div style="display:grid;place-items:center">${icon("arrow", 20, "#a3999f")}</div>${cards[1]}</div>`
        : `<div class="roles">${cards.join("")}</div>`;
    }
  } else if (S.tab === 1) {
    panel = d.evidence.length ? `<div class="col scroll fill">${d.evidence.map((ev) => `<div class="card inner">
      <div class="caption" style="color:var(--text);font-size:14px"><span class="mono">${esc(base(ev.file))}:${esc(dash(ev.line))}</span>${tag(`side ${dash(ev.side)}`)}${st(ev.what === "added_guard" ? "added_guard" : "muted", dash(ev.what))}</div>
      ${ev.method ? `<span class="caption mono">${esc(ev.method)}</span>` : ""}${lineSide(ev.side) ? `<span class="basis">${esc(lineSide(ev.side))}</span>` : ""}
      <pre class="code wrap">${esc(ev.snippet || "")}</pre></div>`).join("")}</div>` : `<p class="caption">–</p>`;
  } else {
    panel = `<div class="scroll fill">${table(["id", "file", "class", "signature", "status", "pattern_type", "role", "formatting_only"],
      d.changes.map((c) => [c.id, c.file, c.class, c.signature, c.status, c.pattern_type, c.role, String(c.formatting_only)]),
      { mono: [0, 1, 3], trunc: [1, 3], cell: (v, j) => (j === 4 ? st(v) : j === 1 ? esc(`…/${String(v).split("/").slice(-2).join("/")}`) : esc(dash(v))) })}</div>`;
  }
  return `<div class="kpis">${kp.join("")}</div><div class="card fill" style="gap:14px">${tabs([t("pattern"), t("evidenceTab"), t("changedMethods")], S.tab, "tab")}<div class="col fill">${panel}</div></div>`;
}

async function pageRules() {
  const d = await get(`/api/cve/${S.cve}/rules`);
  if (d.missing) return `<div class="kpis">${kpi(t("verdict"), t("noRule"))}${kpi(t("template"), "–")}${kpi(t("targets"), "–")}${kpi(t("scopeK"), "–")}</div>
    <div class="card fill">${empty("rules", "#a3999f", t("notFound", t("rules")), procText(d.processing.text))}</div>`;
  const c = d.checks;
  const kp = `<div class="kpis">${kpi(t("verdict"), d.status || "–", { dot: COLOR[d.status] || "muted", note: d.status === "PASS" ? t("diffPassed") : d.reason || (d.status ? t("diffFailed") : null) })}
    ${kpi(t("template"), d.template_id, { word: true })}${kpi(t("targets"), String(d.target_ids.length), { note: d.target_ids.join(" · ") })}${kpi(t("scopeK"), d.limits.analysis_scope, { word: true })}</div>`;
  let panel = "";
  if (S.tab === 0) {
    panel = `<div class="caption"><span class="tag mono">rule_id ${esc(d.rule_id)}</span><span class="tag mono">template_id ${esc(d.template_id)}</span>${t("verdict")} ${st(d.status, d.status)}</div>
      ${d.status !== "PASS" ? `<p class="caption">reason: ${esc(dash(d.reason))}</p>` : ""}
      ${d.scm.length ? d.scm.map((f) => `<span class="caption accent mono">rules/${esc(f.name)}</span><pre class="code fill">${esc(f.text)}</pre>`).join("") : '<p class="caption">–</p>'}`;
  } else if (S.tab === 1) {
    const hitTable = (rows) => (rows.length ? table(["file", "method", "line", "api", "snippet", "reason", "target_id"], rows.map((h) => [h.file, h.method, h.line, h.api, h.snippet, h.reason, h.target_id]),
      { mono: [0, 1, 2, 3, 4], trunc: [0, 1, 4], cell: (v, j) => (j === 6 && v ? tag(v) : j === 0 ? esc(`…/${String(v).split("/").slice(-2).join("/")}`) : esc(dash(v))) }) : `<p class="caption">${esc(t("none0"))}</p>`);
    panel = `<div class="stats">
      <div class="stat check"><span class="k">${esc(t("hitBefore"))}</span><span class="v">${c.before_target_hits} / ${c.expected}</span><span class="k">${esc(t("matched"))} ${esc(c.before_matched.join(", ") || "–")}</span></div>
      <div class="stat check"><span class="k">${esc(t("clearAfter"))}</span><span class="v">${c.after_target_hits}</span><span class="k">target_hits ${c.after_target_hits} · ${esc(t("matched"))} ${esc(c.after_matched.join(", ") || "–")}</span></div>
      <div class="stat check"><span class="k">${esc(t("otherAfter"))}</span><span class="v">${c.other_count}</span><span class="k">${esc(t("allowed", c.other_limit))} ${tip(t("nHelp"))}</span></div></div>
      <p class="caption">${esc(t("limits"))} · analysis_scope ${esc(dash(d.limits.analysis_scope))} · path_sensitive ${esc(String(d.limits.path_sensitive))} · caller_guard_checked ${esc(String(d.limits.caller_guard_checked))}</p>
      <div class="caption" style="color:var(--text);font-size:14px;font-weight:500">${esc(t("beforeHits"))}<span class="basis" style="font-weight:400">${esc(t("lineBefore"))}</span></div>${hitTable(d.before_hits)}
      <div class="caption" style="color:var(--text);font-size:14px;font-weight:500">${esc(t("afterHits"))}<span class="basis" style="font-weight:400">${esc(t("lineAfter"))}</span></div>${hitTable(d.after_hits)}`;
  } else {
    panel = `<div class="row fill">
      <div class="col grow">${d.rule_json.map((f) => `<span class="caption accent mono">rules/${esc(f.name)}</span><pre class="code fill">${jsonHtml(f.data)}</pre>`).join("") || '<p class="caption">–</p>'}</div>
      <div class="col grow"><span class="caption accent mono">validation_result.json</span><pre class="code fill">${jsonHtml(d.validation)}</pre></div></div>`;
  }
  return `${kp}<div class="card fill" style="gap:14px">${tabs([t("ruleSource"), t("hits"), t("rawJson")], S.tab, "tab")}<div class="col fill scroll">${panel}</div></div>`;
}

const scanLine = (b) => `<div class="caption">${tag(S.lang === "en" ? "Scan target" : "스캔 기준")} ${esc(b.name || "–")} (${esc(b.branch || "–")}@${esc(b.revision || "–")})</div>${b.warnings.map((w) => `<p class="warn-line">⚠ ${esc(w)}</p>`).join("")}`;

async function pageCandidates() {
  const d = await get(`/api/cve/${S.cve}/candidates`);
  const n = d.counts;
  const kp = `<div class="kpis">${kpi(t("candList"), n ? String(n.total) : "–")}${kpi("FP", n ? String(n.fp) : "–", { dot: n ? "red" : null })}${kpi("TP", n ? String(n.tp) : "–", { dot: n ? "green" : null })}${kpi(t("hidden"), n ? String(n.private) : "–")}</div>`;
  const colKeys = ["service", "method", "sink", "missing_guard", "score", "review", "label", "fp_reason", "retro"];
  const fpHelp = Object.entries(d.fp_reasons).map(([k, v]) => `- ${k}: ${codeText(k, v)}`).join("\n");
  const head = colKeys.map((k) => t("col")[k]);
  const disclosure = [d.disclosure, Object.entries(d.labelers || {}).map(([k, v]) => `${k}: ${v}`).join(" · ")].filter(Boolean).join("\n");
  let bodyHtml;
  if (d.state !== "ok") {
    const e = d.state === "not_scanned" ? empty("candidates", "#f0b37a", t("notScannedT"), t("notScannedS"))
      : d.state === "empty" ? empty("candidates", "#a3999f", t("noCands"), "")
      : empty("minus", "#f0b37a", t("notTargetT"), procText(d.processing.text), "overview");
    bodyHtml = `<table><thead><tr>${head.map((h, i) => `<th>${esc(h)}${i === 7 ? tip(fpHelp) : ""}</th>`).join("")}</tr></thead></table><div class="card inner fill">${e}</div>`;
  } else {
    const rows = d.rows.map((r) => colKeys.map((k) => (k === "service" || k === "method" || k === "sink") && r.private ? t("hidden") : r[k]));
    const sel = S.sel !== null && S.sel < d.rows.length ? S.sel : null;
    const tbl = table(head, rows, { click: true, sel, priv: d.rows.map((r) => r.private), mono: [1, 2], trunc: [1, 2],
      cell: (v, j, i) => (j === 6 && v ? st(v) : j === 3 ? esc(dash(procText(v))) : (j === 1 || j === 2) && !d.rows[i].private && v ? esc(j === 2 ? `…/${String(v).split("/").slice(-2).join("/")}` : v) : esc(dash(v))) })
      .replace(`<th>${esc(head[7])}</th>`, `<th>${esc(head[7])}${tip(fpHelp)}</th>`);
    let detail;
    if (sel === null) detail = item("pointer", "#a3999f", t("pickRow"), "", {});
    else if (!d.details[sel]) detail = item("lock", "#a3999f", t("privateDetail"), t("privateSub"), {});
    else {
      const x = d.details[sel]; const [file, line] = [x.location.replace(/:\d+$/, ""), (x.location.match(/:(\d+)$/) || [])[1]];
      detail = `<div class="grid2"><div class="items">
          ${item("file", "#ecc8e1", `${base(file)}${line ? ` : ${line}` : ""}`, `${t("location")} · ${dir(file)} · ${t("lineScan", x.side || "–", x.revision || "–")}`, { one: true, subOne: true })}
          ${item("shieldx", "#f07a7a", x.missing_guard || "–", "missing_guard", { mono: true })}
          ${item("alert", "#f0b37a", x.reason || "–", "reason", { mono: true })}</div>
        <div class="items">
          ${item("check", "#5bd68a", x.verified || "–", "verified", { right: x.verified ? st("READY", S.lang === "en" ? "Verified" : "확인됨") : "" })}
          ${item("route", "#a3999f", x.reach || t("reachNone"), x.reach ? t("reach") : t("reachNoneSub"))}
          ${item("note", "#d3a2c6", x.note || "–", t("note"), { top: true })}</div></div>
        <div class="snippet"><span class="ic" style="width:38px;height:38px;border-radius:50%;display:grid;place-items:center;border:1px solid var(--border);flex:none">${icon("code", 18, "#d3a2c6")}</span>
          <span style="display:flex;flex-direction:column;gap:2px"><code>${esc(x.snippet || "–")}</code><span class="caption">snippet</span></span></div>`;
    }
    const lbl = sel !== null ? d.rows[sel].label : "";
    bodyHtml = `<div class="scroll" style="max-height:34vh">${tbl}</div>
      <div class="card inner fill scroll"><h3 style="font-size:15px">${esc(t("candDetail"))}${lbl ? st(lbl) : ""}</h3>${detail}</div>`;
  }
  return `${scanLine(d.scan_basis)}${kp}<div class="card fill" style="gap:12px">
    <div class="caption">${tabs([t("candList")], 0, "tab")}<span>${esc(n ? t("nCands", n.total) : t("nCands", 0))}${n && n.private ? ` · ${esc(t("hiddenN", n.private))}` : ""}</span>${tip(disclosure)}</div>
    ${bodyHtml}</div>`;
}

async function pageReport() {
  const d = await get(`/api/report?cve=${encodeURIComponent(S.cve)}`);
  const ev = d.evaluation; const pub = d.public_report;
  let panel = "";
  if (S.tab === 0) {
    const ag = d.inner.agreement;
    const kappa = ev && ev.kappa !== null && ev.kappa !== undefined ? [String(ev.kappa), t("kappaSub")]
      : ag && ag.kappa !== null && ag.kappa !== undefined ? [Number(ag.kappa).toFixed(3), t("kappaSub")]
      : ag ? ["–", t("kappaTab")] : ["–", "(#83)"];
    let left;
    if (!ev) left = empty("report", "#a3999f", t("notEvaluated"), "");
    else {
      const p = ev.primary;
      const metrics = `<div class="stats">
        <div class="stat"><span class="k">${esc(t("precision"))}</span><span class="v">${pct(p.precision)}</span><span class="n">${esc(t("primary"))}</span></div>
        <div class="stat"><span class="k">${esc(t("fpRate"))}</span><span class="v">${pct(p.fp_rate)}</span><span class="n">fp ${dash(p.fp)} / ${dash(p.candidates)}</span></div>
        <div class="stat"><div class="donut-card">${donut([{ n: p.fp || 0, color: "red" }, { n: p.hold || 0, color: "orange" }, { n: p.tp || 0, color: "green" }], p.candidates || 0)}
          <div class="donut-legend"><span class="k">${esc(t("candList"))}</span>${st("fp", `fp ${dash(p.fp)}`)}${st("hold", `hold ${dash(p.hold)}`)}${st("tp", `tp ${dash(p.tp)}`)}</div></div></div>
        <div class="stat"><span class="k">${esc(t("kappa"))}</span><span class="v">${esc(kappa[0])}</span><span class="n">${esc(kappa[1])}</span></div></div>`;
      const I = d.inner; const src = (s) => (s ? `<p class="caption">${icon("file", 13, "#a3999f")} ${esc(s[0])} · ${esc(s[1])}</p>` : "");
      const none = (n) => empty("report", "#a3999f", t("resultNone", n), "");
      const rv = ev.rule_validity;
      const innerHtml = [
        () => dataTable(I.latest, { mono: [0] }),
        () => table([L("항목"), L("값")], [[t("rulesPassed"), `${dash(rv.rules_pass)} / ${dash(rv.rules_scanned)}`],
          [t("inventoryCves"), `${dash(rv.inventory_total)} (${Object.entries(rv.inventory_status).map(([k, v]) => `${k} ${v}`).join(", ")})`],
          [t("adoptReady"), pct(rv.adoption_rate_ready)], [t("adoptTarget"), `${pct(rv.adoption_rate_target)} (${t("target")} ${dash(rv.target_non_historical)})`]]),
        () => dataTable(ev.scan, { mono: [0] }),
        () => dataTable(ev.accuracy, { sel: 1 }),
        () => { const max = Math.max(1, ...ev.fp_reason_chart.map((r) => r.count));
          return `<h3 style="font-size:14px">${esc(t("fpReasons"))}</h3><div class="bars">${ev.fp_reason_chart.map((r) => `<div class="barrow"><span class="lab mono">${esc(r.code)}<small>${esc(codeText(r.code, r.desc))}</small></span>
            <span class="track"><span class="fillb" style="display:block;width:${(r.count / max) * 100}%"></span></span><b>${r.count}</b></div>`).join("")}</div>`; },
        () => (I.retro ? `${src(I.retro.source)}${dataTable(I.retro.summary)}<p class="caption">matches</p>${dataTable(I.retro.matches, { mono: [0, 1] })}` : none("#81")),
        () => (I.reach ? `${src(I.reach.source)}${I.reach.warning ? `<p class="warn-line">⚠ ${esc(I.reach.warning)}</p>` : ""}${dataTable(I.reach.summary)}` : none("#65")),
        () => (I.baseline ? `${src(I.baseline.source)}${I.baseline.warning ? `<p class="warn-line">⚠ ${esc(I.baseline.warning)}</p>` : ""}${dataTable(I.baseline.summary)}
            <p class="caption">${esc(t("metricsTitle"))}${tip(I.baseline.notes)}</p>${dataTable(I.baseline.metrics)}<p class="caption">${esc(t("perRule"))}</p>${dataTable(I.baseline.rules, { mono: [0] })}` : none("#71")),
        () => (ag ? `${ag.warning ? `<p class="warn-line">⚠ ${esc(ag.warning)}</p>` : ""}${ag.rows ? dataTable(ag.rows) + `<p class="caption">counts</p>` + dataTable(ag.counts) : ""}
            ${ag.doc ? (ag.rows ? `<details class="json"><summary>${esc(t("openDoc"))}</summary><div class="md">${md(ag.doc)}</div></details>` : `<div class="md">${md(ag.doc)}</div>`) : ""}` : none("#83")),
      ][Math.min(8, Math.max(0, S.inner))]();
      left = `<div class="caption" style="color:var(--text);font-size:15px;font-weight:500">${esc(t("evalTitle"))}${tip(`aosp_revision ${ev.aosp_revision || "–"} · revision_matches ${ev.revision_matches} · unlabeled ${ev.unlabeled}`)}</div>
        ${metrics}${tabs(t("inner"), S.inner, "inner", true)}<div class="card inner fill scroll">${innerHtml}</div>`;
    }
    const reasonList = (rows) => rows.map((r) => `<div class="item" style="padding:7px 0"><span class="tx"><span class="t mono" style="font-size:13px">${esc(r.code)}</span>
      <span class="s">${esc(codeText(r.code, r.text))}${r.notes && r.notes.length ? ` · ${esc(r.notes.join(" / "))}` : ""}</span></span><b style="font-size:18px;font-weight:500">${r.count}</b></div>`).join("");
    const right = `<div class="card"><h3>${esc(t("exclReasons"))}</h3><p class="sub">${esc(t("exclSub"))}</p><div class="items">${reasonList(d.scope.excluded) || '<p class="caption">–</p>'}</div></div>
      <div class="card fill scroll"><h3>${esc(t("holdReasons"))}</h3><p class="sub">${esc(t("holdSub"))}</p>${d.scope.hold ? `<div class="items">${reasonList(d.scope.hold)}</div>` : `<p class="caption">${esc(t("noHold"))}</p>`}</div>`;
    panel = `<p class="caption">${esc(t("allCves"))}</p><div class="row fill split"><div class="col grow">${left}</div><div class="col" style="width:400px;flex:none">${right}</div></div>`;
  } else if (S.tab === 1) {
    if (d.cve_report.markdown) panel = `<p class="caption">${esc(S.cve)} · report.md</p><div class="card inner fill scroll md">${md(d.cve_report.markdown)}</div>`;
    else if (pub.status === "not_public") panel = empty("lock", "#a3999f", t("notPublic"), `report/${pub.json_name} summary.public != true`);
    else if (pub.status !== "ok") panel = empty("report", "#a3999f", t("reportPending"), "");
    else panel = `<p class="caption">${esc(t("publicCap", pub.cve_count || "–", pub.md_name))}</p><div class="card inner fill scroll md">${md(pub.markdown)}</div>`;
  } else {
    const btn = (name, q) => `<a class="btn-dl" href="${esc(apiPath(`/api/report/file/${encodeURIComponent(name)}${q}`))}" download>${icon("download", 16)}${esc(name)}</a>`;
    panel = `<div class="card"><h3>${esc(t("publicReport"))}</h3>
        ${pub.status === "ok" ? `<p class="sub">${esc(t("publicCap", pub.cve_count || "–", pub.md_name))}</p><div class="row" style="gap:10px">${pub.files.map((f) => btn(f, "")).join("")}</div>`
          : `<p class="caption">${esc(pub.status === "not_public" ? t("notPublic") : t("reportPending"))}</p>`}</div>
      <div class="card"><h3>${esc(t("cveReport", S.cve))}</h3><p class="sub">${esc(t("existingOnly", S.cve))}</p>
        ${d.cve_report.files.length ? `<div class="row" style="gap:10px">${d.cve_report.files.map((f) => btn(f, `?cve=${encodeURIComponent(S.cve)}`)).join("")}</div>` : `<p class="caption">${esc(t("noCveReport"))}</p>`}</div>`;
  }
  return `${scanLine(d.scan_basis)}<div class="card fill" style="gap:14px">${tabs([t("evaluation"), t("preview"), t("download")], S.tab, "tab")}<div class="col fill">${panel}</div></div>`;
}

/* ------------------------------------------------------------------ render */
const VIEWS = { overview: pageOverview, patterns: pagePatterns, rules: pageRules, candidates: pageCandidates, report: pageReport };
let seq = 0;
async function render() {
  readHash();
  if (!META) return;
  if (!cveById(S.cve)) S.cve = META.default_cve;
  document.documentElement.lang = S.lang;
  document.title = `${t(S.page)} · ${S.cve} · ${t("brand")}`;
  renderSidebar(); renderHeader();
  const body = $("#body"); const my = ++seq;
  body.innerHTML = '<div class="skeleton" style="height:112px"></div><div class="skeleton fill"></div>';
  try {
    const html = await VIEWS[S.page]();
    if (my === seq) body.innerHTML = html;
  } catch (err) {
    if (my === seq) body.innerHTML = `<div class="card fill">${empty("alert", "#f07a7a", "Error", String(err.message || err))}</div>`;
  }
}
async function boot() {
  META = await get("/api/meta");
  readHash();
  if (!S.cve || !cveById(S.cve)) S.cve = META.default_cve;
  render();
}
window.addEventListener("hashchange", render);
boot();
