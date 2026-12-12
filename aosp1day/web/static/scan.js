/* 먼잘귀 앱 — "내 코드 검사" 페이지. 앱 모드(aosp1day app / exe)에서만 서버가 이 파일을 넣는다.
   app.js 의 전역(S, t, esc, icon, go, render …)을 쓰고, PAGES/VIEWS 에 scan 페이지를 더한다.
   /api/app/* 는 실행마다 새로 만든 토큰을 X-App-Token 헤더로 보내야 한다 (server.py). */
"use strict";

const APP = window.AOSP1DAY_APP || {};
const ST = {
  en: {
    scan: "Scan my code", scanSub: "Run the verified rules on your own frameworks/base. Everything stays on this PC unless you turn on LLM priority.",
    folder: "frameworks/base folder", browse: "Browse", folderPh: "e.g. C:\\aosp\\frameworks\\base",
    rulesPick: "Rules", rulesHelp: "READY CVEs whose rule passed the differential check (before: detected, after: clean).",
    options: "Options", optReach: "Reachability analysis", optReachSub: "Trace callers back to Binder entry points (≤40 s per candidate).",
    optLlm: "LLM priority (Claude Code)", optLlmSub: "Sends candidate locations and method code to your Claude account.",
    optExt: "Extended scope", optExtSub: "Also scan apex modules, media, SystemUI, WM Shell, SettingsProvider/Lib.",
    optAvd: "Emulator check (Android 17)", optAvdSub: "Sends a harmless foreign object from a no-permission test app and checks system_server (untyped Parcelable candidates). First run installs the SDK and image (30–60 min, ~14 GB).",
    optAvdNoWin: "Windows only. On this OS the test bundle is created but not run.",
    llmNeedConsent: "Turn on consent in the Claude Code card first.", llmNeedInstall: "Claude Code is not installed on this PC.",
    run: "Run scan", running: "Scanning…", cancel: "Cancel",
    claude: "Claude Code", installed: "Installed", notInstalled: "Not installed", installGuide: "Install guide",
    consent: "External sending", consentOn: "Agreed", consentOff: "Not agreed", consentAsk: "Not asked yet",
    test: "Test connection", login: "Open login window", revoke: "Withdraw consent", agree: "Agree",
    testOk: "Connected", testing: "Testing…",
    progress: "Progress", step_scan: "Rule scan", step_reach: "Reachability", step_filter: "Logic filter", step_rank: "Priority", step_avd: "Emulator check",
    s_pending: "Waiting", s_running: "Running", s_done: "Done", s_failed: "Failed", s_skipped: "Skipped",
    results: "Results", noResult: "No scan yet", noResultSub: "Pick your frameworks/base folder and run the scan.",
    noCands: "No candidates", noCandsSub: "No location matched the verified rules in this tree.",
    kCands: "Candidates", kReach: "Reachable (resolved)", kLlm: "LLM answered", kRules: "Rules with hits",
    kKept: "After logic filter", kAvd: "Emulator confirmed",
    cols: ["#", "Score", "Rule", "Location", "Method", "Reach", "Filter", "Emulator", "LLM"],
    logic: "Logic filter", logicKept: "kept", avd: "Emulator check", avdNot: "not tested",
    v_confirmed: "confirmed", v_fp: "fp", v_hold: "hold",
    avdHelp: "confirmed: system_server built the foreign object a no-permission app sent before any permission check. Impact is not reproduced.",
    avdWork: "Test bundle and logs",
    detail: "Candidate detail", ctx: "Code around the hit", missing: "Missing check", callPath: "Call path",
    llmReason: "LLM reasoning", noLlm: "LLM not used for this scan", export: "Export JSON",
    history: "Recent scans", open: "Open", local: "Local only — not masked (your own code)",
    consentTitle: "Connect Claude Code?",
    consentBody: "The scan itself runs only on this PC. If you agree, the optional “LLM priority” step sends each candidate's file, line, class, method code, the original patch summary and the reachability result to Claude through the Claude Code you are signed in to on this PC. Your account's usage limits apply. You can change this any time.",
    consentYes: "Agree and connect", consentNo: "Not now (rule score only)",
    revisionNote: "Revision differs from the reference snapshot: results are preliminary.",
    errorTitle: "Something went wrong",
  },
  ko: {
    scan: "내 코드 검사", scanSub: "검증된 규칙으로 내 frameworks/base 를 검사합니다. LLM 우선순위를 켜지 않으면 모든 처리가 이 PC 안에서 끝납니다.",
    folder: "frameworks/base 폴더", browse: "찾아보기", folderPh: "예: C:\\aosp\\frameworks\\base",
    rulesPick: "규칙", rulesHelp: "차분 검증을 통과한(패치 전 탐지 · 패치 후 미탐지) READY CVE 규칙",
    options: "옵션", optReach: "도달성 분석", optReachSub: "호출자를 거슬러 Binder 진입점까지 확인 (후보당 최대 40초)",
    optLlm: "LLM 우선순위 (Claude Code)", optLlmSub: "후보 위치와 메서드 코드를 내 Claude 계정으로 보냅니다.",
    optExt: "확장 범위", optExtSub: "apex 모듈·media·SystemUI·WM Shell·SettingsProvider/Lib 도 검사",
    optAvd: "에뮬레이터 확인 (Android 17)", optAvdSub: "권한 없는 시험 앱으로 해 없는 이물 객체를 보내 system_server 동작을 확인 (타입 없는 Parcelable 후보). 처음에는 SDK·이미지 설치 30분~1시간, 약 14GB",
    optAvdNoWin: "Windows 에서만 실행됩니다. 이 OS 에서는 시험 묶음만 만듭니다.",
    llmNeedConsent: "Claude Code 카드에서 먼저 동의해 주세요.", llmNeedInstall: "이 PC 에 Claude Code 가 설치되어 있지 않습니다.",
    run: "검사 시작", running: "검사 중…", cancel: "중지",
    claude: "Claude Code", installed: "설치됨", notInstalled: "설치 안 됨", installGuide: "설치 안내",
    consent: "외부 전송", consentOn: "동의함", consentOff: "동의 안 함", consentAsk: "아직 묻지 않음",
    test: "연결 시험", login: "로그인 창 열기", revoke: "동의 철회", agree: "동의",
    testOk: "연결됨", testing: "시험 중…",
    progress: "진행 상황", step_scan: "규칙 스캔", step_reach: "도달성", step_filter: "논리 필터", step_rank: "우선순위", step_avd: "에뮬레이터 확인",
    s_pending: "대기", s_running: "진행 중", s_done: "완료", s_failed: "실패", s_skipped: "건너뜀",
    results: "결과", noResult: "아직 검사하지 않았습니다", noResultSub: "frameworks/base 폴더를 고르고 검사를 시작하세요.",
    noCands: "후보 없음", noCandsSub: "이 트리에서 검증된 규칙과 맞는 위치가 없습니다.",
    kCands: "후보", kReach: "도달 가능 (resolved)", kLlm: "LLM 응답", kRules: "후보가 나온 규칙",
    kKept: "논리 필터 뒤", kAvd: "에뮬레이터 확인됨",
    cols: ["#", "점수", "규칙", "위치", "메서드", "도달성", "필터", "에뮬레이터", "LLM"],
    logic: "논리 필터", logicKept: "남김", avd: "에뮬레이터 확인", avdNot: "미시험",
    v_confirmed: "확인된 후보", v_fp: "fp", v_hold: "판단 보류",
    avdHelp: "확인된 후보: 권한 없는 앱이 보낸 이물 객체를 system_server 가 권한 검사 전에 만든 것까지 확인. 실제 영향은 재현하지 않음",
    avdWork: "시험 묶음·로그",
    detail: "후보 상세", ctx: "탐지 위치 주변 코드", missing: "누락된 검사", callPath: "호출 경로",
    llmReason: "LLM 판단 근거", noLlm: "이 검사에서는 LLM 을 쓰지 않았습니다", export: "JSON 내보내기",
    history: "최근 검사", open: "열기", local: "로컬 전용 — 마스킹 없음 (내 코드)",
    consentTitle: "Claude Code 를 연결할까요?",
    consentBody: "검사 자체는 이 PC 에서만 돌아갑니다. 동의하면 선택 단계인 “LLM 우선순위”에서 후보마다 파일·줄·클래스·메서드 코드, 원래 패치 요약, 도달성 결과를 이 PC 에 로그인된 Claude Code 를 통해 Claude 로 보냅니다. 내 계정의 사용 한도가 적용되며, 언제든 바꿀 수 있습니다.",
    consentYes: "동의하고 연결", consentNo: "나중에 (규칙 점수만)",
    revisionNote: "기준 스냅샷과 revision 이 달라 예비 결과입니다.",
    errorTitle: "문제가 생겼습니다",
  },
};
const s2 = (k) => (ST[S.lang] && ST[S.lang][k]) ?? ST.en[k];
Object.assign(T.en, { scan: ST.en.scan }); Object.assign(T.ko, { scan: ST.ko.scan });
PATHS.folder = '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>';
PATHS.play = '<polygon points="6 3 20 12 6 21 6 3"/>';
PATHS.scan = '<path d="M3 7V5a2 2 0 0 1 2-2h2"/><path d="M17 3h2a2 2 0 0 1 2 2v2"/><path d="M21 17v2a2 2 0 0 1-2 2h-2"/><path d="M7 21H5a2 2 0 0 1-2-2v-2"/><circle cx="12" cy="12" r="3"/><path d="m16 16-1.9-1.9"/>';
PAGES.unshift("scan");
NAV_ICON.scan = "scan";

/* ------------------------------------------------------------------ api */
async function appApi(url, body) {
  const opt = { headers: { "X-App-Token": APP.token || "" } };
  if (body !== undefined) { opt.method = "POST"; opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  const r = await fetch(url, opt);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || `${r.status}`);
  return j;
}

const SC = {
  state: null, job: null, result: null, sel: 0, detail: null, test: null, busy: false, err: "",
  root: store.get("aosp1day.root") || "", cves: null, reach: store.get("aosp1day.reach") !== "0", llm: false, timer: null,
  ext: store.get("aosp1day.ext") === "1", avd: store.get("aosp1day.avd") === "1",
};

async function loadState() { SC.state = await appApi("/api/app/state"); if (!SC.cves) SC.cves = new Set(SC.state.rules.map((r) => r.cve)); }
async function loadResult(id) {
  SC.result = await appApi(`/api/app/scan/${id}/result`);
  SC.job = SC.result.job; SC.sel = 0; SC.detail = null;
  if (SC.result.rows.length) await loadDetail(0);
}
async function loadDetail(i) { SC.sel = i; SC.detail = await appApi(`/api/app/scan/${SC.job.id}/candidate/${i}`); }

/* ------------------------------------------------------------------ view parts */
const btn = (label, attr, o = {}) => `<button class="${o.primary ? "btn-dl" : "pill"}" ${attr}${o.disabled ? " disabled" : ""}>${o.icon ? icon(o.icon, 16, o.primary ? "#f4eff3" : "#d3a2c6", 2) : ""}${esc(label)}</button>`;
const toggle = (on, attr, label, sub, o = {}) => `<label class="opt${o.disabled ? " off" : ""}"><input type="checkbox" ${attr}${on ? " checked" : ""}${o.disabled ? " disabled" : ""}>
  <span class="sw" aria-hidden="true"></span><span class="tx"><b>${esc(label)}</b><small>${esc(sub)}</small></span></label>`;
const REACH_COLOR = { resolved: "red", restricted: "orange", unknown: "muted", none: "green", guarded: "green" };
const AVD_COLOR = { confirmed: "red", hold: "orange", fp: "green" };
const avdCell = (v) => v ? `<span class="st"><i class="dot sm c-${AVD_COLOR[v] || "muted"}"></i>${esc(s2(`v_${v}`))}</span>` : "–";
const logicCell = (x) => x.logic_drop == null ? "–" : x.logic_drop
  ? `<span class="t-muted" title="${esc((x.logic_reasons || []).join(", "))}">${esc((x.logic_reasons || [])[0] || "drop")}</span>` : esc(s2("logicKept"));

function setupCard() {
  const st = SC.state; const set = st.settings; const cl = st.claude;
  const running = SC.job && SC.job.state === "running";
  const llmBlock = !cl.installed ? s2("llmNeedInstall") : set.llm_consent !== true ? s2("llmNeedConsent") : "";
  if (llmBlock) SC.llm = false;
  return `<div class="card">
    <h3>${icon("scan", 18, "#d3a2c6")}${esc(s2("scan"))}</h3><p class="sub">${esc(s2("scanSub"))}</p>
    <div class="field"><span class="lbl">${esc(s2("folder"))}</span>
      <div class="pathrow"><input id="sc-root" class="input mono" spellcheck="false" placeholder="${esc(s2("folderPh"))}" value="${esc(SC.root)}">
      ${btn(s2("browse"), 'data-sc="browse"', { icon: "folder" })}</div></div>
    <div class="field"><span class="lbl">${esc(s2("rulesPick"))}${tip(s2("rulesHelp"))}</span>
      <div class="chips">${st.rules.map((r) => `<button class="pill" data-sc="rule" data-cve="${esc(r.cve)}" aria-pressed="${SC.cves.has(r.cve)}" data-tip="${esc([r.component, r.type, r.pattern_type, r.subject].filter(Boolean).join(" · "))}">${esc(r.cve)}</button>`).join("")}</div></div>
    <div class="field"><span class="lbl">${esc(s2("options"))}</span>
      ${toggle(SC.reach, 'data-sc="reach"', s2("optReach"), s2("optReachSub"))}
      ${toggle(SC.ext, 'data-sc="ext"', s2("optExt"), s2("optExtSub"))}
      ${toggle(SC.avd, 'data-sc="avd"', s2("optAvd"), st.windows === false ? `${s2("optAvdSub")} · ${s2("optAvdNoWin")}` : s2("optAvdSub"))}
      ${toggle(SC.llm, 'data-sc="llm"', s2("optLlm"), llmBlock || s2("optLlmSub"), { disabled: !!llmBlock })}</div>
    ${SC.err ? `<p class="warn-line">⚠ ${esc(SC.err)}</p>` : ""}
    <div class="actions">${running ? btn(s2("cancel"), 'data-sc="cancel"', { icon: "minus" }) : ""}
      ${btn(running ? s2("running") : s2("run"), 'data-sc="run"', { primary: true, icon: "play", disabled: running || SC.busy || !SC.cves.size })}</div>
  </div>`;
}

function claudeCard() {
  const { settings: set, claude: cl } = SC.state;
  const consent = set.llm_consent === true ? s2("consentOn") : set.llm_consent === false ? s2("consentOff") : s2("consentAsk");
  const test = SC.test;
  return `<div class="card">
    <h3>${icon("zap", 18, "#d3a2c6")}${esc(s2("claude"))}</h3>
    <div class="items">
      ${item(cl.installed ? "check" : "alert", cl.installed ? "#5bd68a" : "#f0b37a", cl.installed ? s2("installed") : s2("notInstalled"), cl.path || "", { sm: true })}
      ${item("lock", set.llm_consent ? "#5bd68a" : "#a3999f", `${s2("consent")}: ${consent}`, s2("optLlmSub"), { sm: true })}
      ${test ? item(test.ok ? "check" : "alert", test.ok ? "#5bd68a" : test.pending ? "#a3999f" : "#f07a7a", test.pending ? s2("testing") : test.ok ? s2("testOk") : test.reason || "error", test.pending ? "" : test.message || "", { sm: true }) : ""}
    </div>
    <div class="actions left">
      ${cl.installed ? btn(s2("test"), 'data-sc="test"', { icon: "refresh", disabled: test && test.pending }) + btn(s2("login"), 'data-sc="login"', { icon: "arrow" })
        : `<a class="pill" href="${esc(cl.install_url)}" target="_blank" rel="noopener">${icon("ext", 14, "#d3a2c6", 2)}${esc(s2("installGuide"))}</a>`}
      ${set.llm_consent === true ? btn(s2("revoke"), 'data-sc="consent" data-v="0"') : btn(s2("agree"), 'data-sc="consent" data-v="1"')}
    </div>
  </div>`;
}

function progressCard() {
  const j = SC.job; if (!j || j.state === "done") return "";
  const color = { pending: "muted", running: "accent", done: "green", failed: "red", skipped: "muted" };
  return `<div class="card" id="sc-progress">
    <h3>${icon("route", 18, "#d3a2c6")}${esc(s2("progress"))}<span class="spacer"></span><small class="t-muted mono">${esc(j.id)}</small></h3>
    <div class="steps">${j.steps.map((s) => `<div class="stepc ${s.state}"><i class="dot c-${color[s.state]}"></i><b>${esc(s2(`step_${s.name}`))}</b>
      <small>${esc(s2(`s_${s.state}`))}${s.seconds != null ? ` · ${s.seconds}s` : ""}</small></div>`).join("")}</div>
    ${j.error ? `<p class="warn-line">⚠ ${esc(j.error)}</p>` : ""}
    <pre class="code log">${esc(j.log.slice(-14).join("\n")) || "…"}</pre>
  </div>`;
}

function codeCtx(ctx) {
  if (!ctx) return "";
  return `<pre class="code ctx">${ctx.text.split("\n").map((l, i) => {
    const n = ctx.start + i;
    return `<span class="ln${n === ctx.line ? " hit" : ""}"><i>${n}</i>${esc(l) || " "}</span>`;
  }).join("")}</pre>`;
}

function detailCard() {
  const d = SC.detail; if (!d) return "";
  const mc = d.missing_check || {};
  const llm = d.llm;
  const path = (d.call_path || []).map((p) => `${p.cls}.${p.method}`).join(" ← ");
  return `<div class="card">
    <h3>${icon("file", 18, "#d3a2c6")}${esc(s2("detail"))}<span class="spacer"></span><span class="notice sm">${icon("lock", 13, "#a3999f", 2)}${esc(s2("local"))}</span></h3>
    <div class="cells c2">
      <div class="cell"><span class="k">${esc(s2("cols")[2])}</span><span class="v mono">${esc(d.rule_id)}</span></div>
      <div class="cell"><span class="k">${esc(s2("cols")[3])}</span><span class="v mono">${esc(d.file)}:${esc(d.line)}</span></div>
      <div class="cell"><span class="k">${esc(s2("cols")[4])}</span><span class="v mono">${esc(d.cls)}.${esc(d.method)}</span></div>
      <div class="cell"><span class="k">${esc(s2("missing"))}</span><span class="v">${esc((mc.guard_types || []).join(", ") || mc.kind || "–")}</span></div>
    </div>
    <span class="lbl">${esc(s2("ctx"))}</span>${codeCtx(d.context) || `<pre class="code wrap">${esc(d.snippet)}</pre>`}
    ${path ? item("route", "#a3999f", s2("callPath"), path, { sm: true }) : ""}
    ${logicItem(d)}${avdItem(d)}
    ${llm ? item("zap", "#d3a2c6", `${s2("llmReason")} · priority ${llm.priority} · ${llm.impact}`, llm.reason, { sm: true }) : item("zap", "#a3999f", s2("noLlm"), "", { sm: true })}
  </div>`;
}

function logicItem(d) {
  const lg = (d.filters || {}).logic; if (!lg) return "";
  const ev = (lg.evidence || []).join(" · ");
  return item(lg.drop ? "minus" : "check", lg.drop ? "#a3999f" : "#d3a2c6",
    `${s2("logic")} · ${lg.drop ? (lg.reasons || []).join(", ") : s2("logicKept")}`, ev, { sm: true });
}

function avdItem(d) {
  const av = (d.filters || {}).avd; if (!av) return "";
  const col = { confirmed: "#f07a7a", hold: "#f0b37a", fp: "#5bd68a" }[av.verdict] || "#a3999f";
  return item(av.verdict === "confirmed" ? "alert" : "check", col,
    `${s2("avd")} · ${s2(`v_${av.verdict}`)}${av.cast_to ? ` · Rect → ${av.cast_to}` : ""}`, `${av.reason || ""} ${s2("avdHelp")}`, { sm: true });
}

function resultsBlock() {
  const r = SC.result;
  if (!r || !r.summary) {
    if (SC.job && SC.job.state === "running") return "";
    return `<div class="card fill">${empty("scan", "#a3999f", s2("noResult"), s2("noResultSub"))}</div>`;
  }
  const rows = r.rows; const sm = r.summary;
  const kpis = `<div class="kpis">${kpi(s2("kCands"), rows.length, { glow: true })}${kpi(s2("kReach"), rows.filter((x) => x.reachability === "resolved").length)}
    ${kpi(s2("kKept"), sm.logic_filter ? rows.filter((x) => x.logic_drop === false).length : "–")}
    ${sm.avd ? kpi(s2("kAvd"), `${rows.filter((x) => x.avd === "confirmed").length}/${sm.avd.targets ?? 0}`) : kpi(s2("kLlm"), sm.llm_used ?? 0)}
    ${kpi(s2("kRules"), `${sm.rules.filter((x) => x.candidates).length}/${sm.rules.length}`)}</div>`;
  const head = `<div class="title-row sm"><span class="caption">${tag(S.lang === "en" ? "Scanned" : "검사 대상")} <span class="mono">${esc(sm.aosp_root)}</span></span>
    <span class="spacer"></span>${SC.job ? `<small class="t-muted">${SC.job.steps.filter((x) => x.state === "done").map((x) => `${esc(s2(`step_${x.name}`))} ${x.seconds}s`).join(" · ")}</small>` : ""}
    ${btn(s2("export"), 'data-sc="export"', { icon: "download" })}</div>
    ${sm.revision_matches === false ? `<p class="warn-line t-muted">${esc(s2("revisionNote"))}</p>` : ""}
    ${sm.avd && sm.avd.work ? `<p class="warn-line t-muted">${esc(s2("avdWork"))}: <span class="mono">${esc(sm.avd.work)}</span>${sm.avd.device ? ` · ${esc(sm.avd.device.split("|").slice(1, 4).join(" / "))}` : ""}</p>` : ""}`;
  if (!rows.length) return `${head}${kpis}<div class="card fill">${empty("check", "#5bd68a", s2("noCands"), s2("noCandsSub"))}</div>`;
  const tbl = `<table><thead><tr>${s2("cols").map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead><tbody>${rows.map((x, i) =>
    `<tr class="click${i === SC.sel ? " sel" : ""}" data-sc-row="${i}"><td>${esc(dash(x.rank))}</td><td><b>${esc(dash(x.score))}</b></td>
      <td class="mono nowrap">${esc(x.cve_id)}<br><small class="t-muted">${esc(x.template_id)}</small></td>
      <td class="mono trunc" title="${esc(x.file)}:${esc(x.line)}">${esc(base(x.file))}:${esc(x.line)}</td>
      <td class="mono trunc" title="${esc(x.cls)}.${esc(x.method)}">${esc(x.method)}</td>
      <td>${x.reachability ? `<span class="st"><i class="dot sm c-${REACH_COLOR[x.reachability] || "muted"}"></i>${esc(x.reachability)}</span>` : "–"}</td>
      <td class="nowrap">${logicCell(x)}</td><td class="nowrap">${avdCell(x.avd)}</td>
      <td>${x.llm_priority != null ? `P${esc(x.llm_priority)}` : "–"}</td></tr>`).join("")}</tbody></table>`;
  return `${head}${kpis}<div class="grid2 res"><div class="card tbl">${tbl}</div>${detailCard()}</div>`;
}

function historyCard() {
  const h = (SC.state.history || []).filter((x) => !SC.job || x.id !== SC.job.id).slice(0, 5);
  if (!h.length) return "";
  return `<div class="card"><h3>${icon("list", 18, "#d3a2c6")}${esc(s2("history"))}</h3><div class="items">${h.map((x) =>
    `<div class="item sm"><span class="ic">${icon(x.state === "done" ? "check" : "alert", 16, x.state === "done" ? "#5bd68a" : "#f0b37a")}</span>
      <span class="tx"><span class="t mono one">${esc(x.root)}</span><span class="s">${esc(new Date(x.created * 1000).toLocaleString())} · ${esc(x.candidates ?? "–")} ${esc(s2("kCands"))}${x.llm ? " · LLM" : ""}${x.avd ? " · AVD" : ""}</span></span>
      ${btn(s2("open"), `data-sc="open" data-id="${esc(x.id)}"`)}</div>`).join("")}</div></div>`;
}

function consentModal() {
  if (!SC.state || SC.state.settings.llm_consent !== null) return "";
  return `<div class="modal-bg"><div class="modal card" role="dialog" aria-modal="true" aria-labelledby="sc-consent-t">
    <h3 id="sc-consent-t">${icon("zap", 18, "#d3a2c6")}${esc(s2("consentTitle"))}</h3>
    <p class="body-t">${esc(s2("consentBody"))}</p>
    <div class="actions">${btn(s2("consentNo"), 'data-sc="consent" data-v="0"')}${btn(s2("consentYes"), 'data-sc="consent" data-v="1"', { primary: true })}</div>
  </div></div>`;
}

function scanHtml() {
  return `<div class="grid2 top">${setupCard()}<div class="col">${claudeCard()}${historyCard()}</div></div>
    ${progressCard()}${resultsBlock()}${consentModal()}`;
}

async function pageScan() {
  if (!SC.state) await loadState();
  if (!SC.job && SC.state.history.length) {
    const last = SC.state.history[0];
    try { if (last.state === "running") { SC.job = await appApi(`/api/app/job/${last.id}`); poll(); } else await loadResult(last.id); } catch { /* 지난 결과를 못 읽으면 빈 화면 */ }
  }
  return scanHtml();
}

function redraw() { if (S.page === "scan") $("#body").innerHTML = scanHtml(); }

function poll() {
  clearInterval(SC.timer);
  SC.timer = setInterval(async () => {
    try {
      SC.job = await appApi(`/api/app/job/${SC.job.id}`);
      if (SC.job.state !== "running") {
        clearInterval(SC.timer);
        await loadResult(SC.job.id).catch(() => { SC.result = null; });
        await loadState();
        redraw();
      } else if (S.page === "scan") {
        const el = $("#sc-progress"); if (el) el.outerHTML = progressCard();
      }
    } catch (e) { clearInterval(SC.timer); SC.err = String(e.message || e); redraw(); }
  }, 1000);
}

async function act(b) {
  const a = b.dataset.sc; SC.err = "";
  try {
    if (a === "rule") { const c = b.dataset.cve; SC.cves.has(c) ? SC.cves.delete(c) : SC.cves.add(c); b.setAttribute("aria-pressed", SC.cves.has(c)); return; }
    if (a === "browse") { const r = await appApi("/api/app/pick-folder", {}); if (r.path) { SC.root = r.path; store.set("aosp1day.root", SC.root); } else return $("#sc-root").focus(); }
    if (a === "consent") { SC.state.settings = await appApi("/api/app/settings", { llm_consent: b.dataset.v === "1" }); }
    if (a === "test") { SC.test = { pending: true }; redraw(); SC.test = await appApi("/api/app/claude/test", {}); }
    if (a === "login") { const r = await appApi("/api/app/claude/login", {}); SC.test = { ok: r.ok, reason: r.ok ? "" : "error", message: r.message }; }
    if (a === "cancel") { await appApi(`/api/app/job/${SC.job.id}/cancel`, {}); }
    if (a === "open") { await loadResult(b.dataset.id); }
    if (a === "export") {
      const r = await fetch(`/api/app/scan/${SC.job.id}/export`, { headers: { "X-App-Token": APP.token } });
      const url = URL.createObjectURL(await r.blob()); const l = document.createElement("a");
      l.href = url; l.download = `aosp1day-scan-${SC.job.id}.json`; l.click(); setTimeout(() => URL.revokeObjectURL(url), 2000); return;
    }
    if (a === "run") {
      SC.root = $("#sc-root").value.trim(); store.set("aosp1day.root", SC.root); SC.busy = true; redraw();
      SC.job = await appApi("/api/app/scan", { root: SC.root, cves: [...SC.cves], reach: SC.reach, llm: SC.llm, avd: SC.avd, extended: SC.ext });
      SC.result = null; SC.detail = null; poll();
    }
  } catch (e) { SC.err = String(e.message || e); }
  SC.busy = false; redraw();
}

document.addEventListener("click", (e) => {
  if (S.page !== "scan") return;
  const b = e.target.closest("button[data-sc]"); if (b) { e.stopPropagation(); return act(b); }
  const tr = e.target.closest("tr[data-sc-row]");
  if (tr) loadDetail(+tr.dataset.scRow).then(redraw).catch((err) => { SC.err = String(err.message || err); redraw(); });
}, true);
document.addEventListener("change", (e) => {
  if (S.page !== "scan") return;
  const el = e.target.closest("input[data-sc]");
  if (el && el.dataset.sc === "reach") { SC.reach = el.checked; store.set("aosp1day.reach", SC.reach ? "1" : "0"); }
  if (el && el.dataset.sc === "llm") SC.llm = el.checked;
  if (el && el.dataset.sc === "ext") { SC.ext = el.checked; store.set("aosp1day.ext", SC.ext ? "1" : "0"); }
  if (el && el.dataset.sc === "avd") { SC.avd = el.checked; store.set("aosp1day.avd", SC.avd ? "1" : "0"); }
  if (e.target.id === "sc-root") { SC.root = e.target.value.trim(); store.set("aosp1day.root", SC.root); }
});

/* 헤더: scan 페이지에서는 CVE 선택·상태 필터 대신 제목과 언어만 */
const baseHeader = renderHeader;
renderHeader = function () {   // eslint-disable-line no-func-assign
  if (S.page !== "scan") return baseHeader();
  $("#header").innerHTML = `<div class="title-row">
      <div class="title-block"><h1>${esc(s2("scan"))}</h1><div class="sum"><b>${esc(S.lang === "en" ? "Local app" : "로컬 앱")}</b><span>${esc(s2("local"))}</span></div></div>
      <button class="round-btn wide" id="lang" aria-haspopup="menu" aria-label="${esc(t("language"))}">${icon("languages", 18)}${S.lang.toUpperCase()}</button>
    </div>`;
};
VIEWS.scan = pageScan;
if (!location.hash) location.hash = "#/scan";
