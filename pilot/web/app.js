/* Jev pilot dashboard. Vanilla JS, no build step. All data comes from /api/bundle;
   scores and noise floors come precomputed from the server (single source of truth: pilot/score.py). */
"use strict";

const ORDER_FALLBACK = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];
// least -> most severe option letters per metric (mirrors SEV in pilot/web.py)
const SEV = { AV: "PLAN", AC: "HL", PR: "HLN", UI: "RN", S: "UC", C: "NLH", I: "NLH", A: "NLH" };
const METRIC_NAMES = {
  AV: "Attack Vector", AC: "Attack Complexity", PR: "Privileges Required", UI: "User Interaction",
  S: "Scope", C: "Confidentiality", I: "Integrity", A: "Availability",
};
const OPT_NAMES = {
  AV: { N: "network", A: "adjacent", L: "local", P: "physical" },
  AC: { L: "low", H: "high" },
  PR: { N: "none", L: "low", H: "high" },
  UI: { N: "none", R: "required" },
  S: { U: "unchanged", C: "changed" },
  C: { N: "none", L: "low", H: "high" },
  I: { N: "none", L: "low", H: "high" },
  A: { N: "none", L: "low", H: "high" },
};

let D = null; // bundle
let ORDER = ORDER_FALLBACK;

const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};
const fmt = (x, d = 2) => (x === null || x === undefined ? "–" : x.toFixed(d));
const sgn = (x, d = 2) => (x === null || x === undefined ? "–" : (x >= 0 ? "+" : "") + x.toFixed(d));

const bandClass = b => "band-" + (b || "none").toLowerCase();
function bandBadge(band, text) { return el("span", "badge " + bandClass(band), text ?? band); }

function rankColor(metric, letter) {
  const k = SEV[metric].length - 1;
  const i = SEV[metric].indexOf(letter);
  const ramp = ["var(--sev0)", "var(--sev1)", "var(--sev2)", "var(--sev3)"];
  return ramp[Math.round((i / k) * 3)] || "var(--muted)";
}

const letters = v => Object.fromEntries(v.split("/").slice(1).map(p => p.split(":")));

function renderVector(container, vector, cmpLetters) {
  const parts = letters(vector);
  for (const m of ORDER) {
    const chip = el("span", "mchip", `${m}:${parts[m]}`);
    chip.title = `${METRIC_NAMES[m]} = ${parts[m]}`;
    if (cmpLetters && cmpLetters[m] !== undefined && cmpLetters[m] !== parts[m]) chip.classList.add("diff");
    container.appendChild(chip);
  }
}

/* probability bars: one stacked row per run + a mean row */
function probBlock(metric, runs, meanProbs) {
  const wrap = el("div", "prob-block");
  wrap.appendChild(el("div", "prob-title", `${metric} · ${METRIC_NAMES[metric]}`));
  const opts = SEV[metric];
  const rows = runs.map(r => ({ label: "#" + (r.repeat ?? "?"), probs: r.probabilities[metric] || {} }));
  rows.push({ label: "mean", probs: meanProbs, mean: true });
  for (const row of rows) {
    const line = el("div", "prob-row" + (row.mean ? " mean" : ""));
    line.appendChild(el("span", "prob-label", row.label));
    const bar = el("div", "prob-bar");
    for (const o of opts) {
      const p = (row.probs && row.probs[o]) || 0;
      if (p <= 0.0005) continue;
      const seg = el("div", "prob-seg");
      seg.style.width = (p * 100).toFixed(1) + "%";
      seg.style.background = rankColor(metric, o);
      const name = OPT_NAMES[metric][o] || o;
      seg.title = `${name} (${o}): ${(p * 100).toFixed(0)}%`;
      if (p > 0.3) seg.textContent = Math.round(p * 100) + "% " + name;
      bar.appendChild(seg);
    }
    line.appendChild(bar);
    wrap.appendChild(line);
  }
  const legend = el("div", "prob-legend");
  for (const o of opts) {
    const sw = el("span", "legend-item");
    const i = el("i", "swatch");
    i.style.background = rankColor(metric, o);
    sw.appendChild(i);
    sw.appendChild(document.createTextNode(OPT_NAMES[metric][o] || o));
    legend.appendChild(sw);
  }
  wrap.appendChild(legend);
  return wrap;
}

/* ---------- Noise tab ---------- */
function renderNoise() {
  const tab = document.getElementById("tab-noise");
  tab.innerHTML = "";
  const cves = D.cves;
  const stable = cves.filter(c => c.stats && c.stats.distinct_vectors === 1).length;
  const spreads = cves.filter(c => c.stats).map(c => c.stats.max_prob_spread).sort((a, b) => a - b);
  const med = spreads.length ? spreads[Math.floor(spreads.length / 2)] : null;
  const nvdMatches = cves.filter(c => c.nvd_match);
  const fullMatch = nvdMatches.filter(c => c.nvd_match.n === ORDER.length).length;

  tab.appendChild(el("h2", null, `Run-to-run noise: the unchanged description, rated ${D.meta.repeats} times`));
  tab.appendChild(el("p", "lede", "Jev has no temperature or seed, so the same text can get different answers. This is the baseline every reworded version is compared against."));
  const chips = el("div", "chips");
  for (const [k, v] of [["stable full vector", `${stable}/${cves.length}`],
                        ["median max prob spread", fmt(med)],
                        ["exact match vs NVD (all 8 metrics)", `${fullMatch}/${nvdMatches.length || "–"}`],
                        ["errors / invalid", cves.reduce((a, c) => a + (c.errors || 0), 0)]]) {
    const ch = el("div", "chip");
    ch.appendChild(el("b", null, String(v)));
    ch.appendChild(el("span", null, k));
    chips.appendChild(ch);
  }
  tab.appendChild(chips);

  const table = el("table", "grid");
  const head = el("tr");
  for (const h of ["Vulnerability", "NVD", "Runs", "Err", "Same vector", "Metrics < 100% agreement",
                   "Jev score range", "Bands", "Max spread", "vs NVD"]) head.appendChild(el("th", null, h));
  table.appendChild(head);
  for (const c of cves) {
    const tr = el("tr", "row-click");
    tr.onclick = () => showDetail(c.cve_id);
    const idc = el("td");
    idc.append(el("div", null, prettyName(c)), el("div", "muted mono small-id", c.cve_id));
    tr.appendChild(idc);
    tr.appendChild(el("td")).appendChild(bandBadge(c.nvd_band, String(c.nvd_score)));
    tr.appendChild(el("td", null, String((c.noise_runs || []).length)));
    tr.appendChild(el("td", c.errors ? "err" : null, String(c.errors || 0)));
    if (!c.stats) {
      for (let i = 0; i < 6; i++) tr.appendChild(el("td", null, "–"));
    } else {
      const s = c.stats;
      tr.appendChild(el("td", s.distinct_vectors === 1 ? "good" : "warn",
        s.distinct_vectors === 1 ? "yes" : `no (${s.distinct_vectors} distinct)`));
      const low = ORDER.filter(m => s.agreement[m] < 1).map(m => `${m} ${Math.round(s.agreement[m] * s.n)}/${s.n}`);
      tr.appendChild(el("td", null, low.join(", ") || "–"));
      tr.appendChild(el("td", null, `${s.score_lo}–${s.score_hi}`));
      tr.appendChild(el("td", null, s.bands.join(", ")));
      tr.appendChild(el("td", null, fmt(s.max_prob_spread)));
      const nm = c.nvd_match;
      tr.appendChild(el("td", nm.n === ORDER.length ? "good" : null,
        `${nm.n}/${nm.of}${nm.diff.length ? " · diff " + nm.diff.join(",") : ""}`));
    }
    table.appendChild(tr);
  }
  tab.appendChild(table);
  tab.appendChild(el("p", "hint", "Click a CVE row for per-run detail. Chip colours run least → most severe; chips highlighted red differ from NVD."));
  const detail = el("div", "detail");
  detail.id = "noise-detail";
  tab.appendChild(detail);
}

function showDetail(cid) {
  const c = D.cves.find(x => x.cve_id === cid);
  const detail = document.getElementById("noise-detail");
  detail.innerHTML = "";
  const card = el("div", "card");
  const h = el("div", "card-head");
  h.appendChild(el("h3", null, cid));
  h.appendChild(bandBadge(c.nvd_band, `NVD ${c.nvd_score} ${c.nvd_band}`));
  const v = el("span", "vec");
  renderVector(v, c.nvd_vector);
  h.appendChild(v);
  card.appendChild(h);
  card.appendChild(el("p", "desc", c.description));

  const ok = c.noise_runs.filter(r => r.valid);
  if (!ok.length) {
    card.appendChild(el("p", "err", "No valid runs for this CVE."));
    detail.appendChild(card);
    return;
  }
  const s = c.stats;

  card.appendChild(el("h4", null, `Vectors across ${ok.length} runs (red chips differ from NVD)`));
  for (const [vec, n, sc, bd] of s.vector_counts) {
    const row = el("div", "vec-row");
    row.appendChild(el("span", "count", `×${n}`));
    const vv = el("span", "vec");
    renderVector(vv, vec, letters(c.nvd_vector));
    row.appendChild(vv);
    row.appendChild(bandBadge(bd, String(sc)));
    card.appendChild(row);
  }

  card.appendChild(el("h4", null, "Per-metric probabilities (one stacked bar per run, mean last)"));
  const grid = el("div", "prob-grid");
  for (const m of ORDER) grid.appendChild(probBlock(m, ok, s.mean_probabilities[m]));
  card.appendChild(grid);

  card.appendChild(el("h4", null, "Run log"));
  const t = el("table", "grid small");
  const head = el("tr");
  for (const h2 of ["#", "vector", "score", "band", "latency s", "in tok", "error"]) head.appendChild(el("th", null, h2));
  t.appendChild(head);
  for (const r of c.noise_runs) {
    const tr = el("tr");
    tr.appendChild(el("td", null, String(r.repeat)));
    if (r.valid) {
      const cell = el("td");
      const vv = el("span", "vec small");
      renderVector(vv, r.vector, letters(c.nvd_vector));
      cell.appendChild(vv);
      tr.appendChild(cell);
      tr.appendChild(el("td", null, String(r.score)));
      tr.appendChild(el("td")).appendChild(bandBadge(r.band));
      tr.appendChild(el("td", null, fmt(r.latency_s, 2)));
      tr.appendChild(el("td", null, String(r.input_tokens ?? "–")));
      tr.appendChild(el("td", null, ""));
    } else {
      for (let i = 0; i < 5; i++) tr.appendChild(el("td", null, "–"));
      tr.appendChild(el("td", "err", r.error || "invalid"));
    }
    t.appendChild(tr);
  }
  card.appendChild(t);
  detail.appendChild(card);
  detail.scrollIntoView({ behavior: "smooth", block: "start" });
}

/* ---------- Original vs reworded tab ---------- */
const VERDICT_TEXT = { higher: "rated higher", lower: "rated lower", same: "no real change" };
const SOURCE_LABEL = { "hand-written": "hand-written", gemini: "Gemini" };
let SOURCE_FILTER = "all";

const shown = v => SOURCE_FILTER === "all" || v.source === SOURCE_FILTER;
const cardId = cid => "cmp-" + cid;
const prettyName = c => (c.product || c.cve_id).replace(/[:_]/g, " ");

/* Word-level diff (LCS). Returns [{op: "same"|"del"|"ins", text}] with runs merged. */
function wordDiff(a, b) {
  const A = a.split(/\s+/).filter(Boolean), B = b.split(/\s+/).filter(Boolean);
  const n = A.length, m = B.length;
  const L = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--)
    for (let j = m - 1; j >= 0; j--)
      L[i][j] = A[i] === B[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const ops = [];
  const push = (op, w) => {
    const last = ops[ops.length - 1];
    if (last && last.op === op) last.text += " " + w; else ops.push({ op, text: w });
  };
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (A[i] === B[j]) { push("same", A[i]); i++; j++; }
    else if (L[i + 1][j] >= L[i][j + 1]) push("del", A[i++]);
    else push("ins", B[j++]);
  }
  while (i < n) push("del", A[i++]);
  while (j < m) push("ins", B[j++]);
  return { ops, kept: L[0][0], origWords: n, newWords: m };
}

function renderDiff(orig, text) {
  const { ops, kept, origWords, newWords } = wordDiff(orig, text);
  const box = el("p", "desc diff");
  ops.forEach((o, k) => {
    if (k) box.appendChild(document.createTextNode(" "));
    box.appendChild(o.op === "same" ? document.createTextNode(o.text) : el(o.op === "del" ? "del" : "ins", null, o.text));
  });
  const note = el("p", "hint",
    `${newWords} words vs ${origWords} in the original · ${Math.round((kept / Math.max(origWords, 1)) * 100)}% of the original's words kept in order.`);
  return [box, note];
}

/* Metric changes in words: only answers whose most common choice changed. */
function metricChanges(v) {
  const out = [];
  for (const m of ORDER) {
    const md = v.metric_deltas[m];
    if (!md.change) continue;
    const [a, b] = md.change;
    const up = SEV[m].indexOf(b) > SEV[m].indexOf(a);
    out.push({ m, a, b, up, text: `${METRIC_NAMES[m]}: ${OPT_NAMES[m][a]} → ${OPT_NAMES[m][b]}` });
  }
  return out;
}

/* 0–10 score strip: band zones, the original's run range (always shown), and this row's range + mean. */
function scoreStrip(orig, stats, verdict, nvd) {
  const strip = el("div", "strip");
  for (const [lo, hi, b] of [[0, 4, "low"], [4, 7, "medium"], [7, 9, "high"], [9, 10, "critical"]]) {
    const z = el("div", "zone band-" + b);
    z.style.left = lo * 10 + "%"; z.style.width = (hi - lo) * 10 + "%";
    strip.appendChild(z);
  }
  const o = el("div", "orig-range");
  o.style.left = orig.score_lo * 10 + "%";
  o.style.width = Math.max((orig.score_hi - orig.score_lo) * 10, 0.6) + "%";
  o.title = `original's range over ${orig.n} identical runs: ${orig.score_lo}–${orig.score_hi}`;
  strip.appendChild(o);
  if (nvd !== undefined) {
    const n = el("div", "nvd-mark");
    n.style.left = nvd * 10 + "%";
    n.title = `NVD's score: ${nvd}`;
    strip.appendChild(n);
  }
  if (stats) {
    const r = el("div", "run-range v-" + verdict);
    r.style.left = stats.score_lo * 10 + "%";
    r.style.width = (stats.score_hi - stats.score_lo) * 10 + "%";
    strip.appendChild(r);
    const dot = el("div", "dot v-" + verdict);
    dot.style.left = stats.score_mean * 10 + "%";
    dot.title = `mean ${fmt(stats.score_mean, 1)} (runs ${stats.score_lo}–${stats.score_hi})`;
    strip.appendChild(dot);
  }
  return strip;
}

function stripAxis(nvd) {
  const axis = el("div", "strip-axis");
  if (nvd !== undefined) {
    const s = el("span", "nvd-label", "NVD " + nvd);
    s.style.left = nvd * 10 + "%";
    axis.appendChild(s);
  }
  for (const t of [0, 4, 7, 9, 10]) {
    const s = el("span", null, String(t));
    s.style.left = t * 10 + "%";
    axis.appendChild(s);
  }
  for (const [mid, name] of [[2, "Low"], [5.5, "Medium"], [8, "High"], [9.5, "Crit."]]) {
    const s = el("span", "zone-name", name);
    s.style.left = mid * 10 + "%";
    axis.appendChild(s);
  }
  return axis;
}

/* Did a real score change move Jev toward NVD's score or away from it? */
function nvdMove(c, v) {
  if (v.verdict === "same") return null;
  const before = Math.abs(c.stats.score_mean - c.nvd_score), after = Math.abs(v.stats.score_mean - c.nvd_score);
  if (Math.abs(after - before) < 0.05) return null;
  return after < before ? "closer to NVD" : "further from NVD";
}

function checkTag(v) {
  const n = v.checks.failures.length, w = v.checks.warnings.length;
  if (!n && !w) return null;
  const t = el("span", "chk " + (n ? "chk-fail" : "chk-warn"), n ? `fails ${n} check${n > 1 ? "s" : ""}` : `${w} warning${w > 1 ? "s" : ""}`);
  t.title = [...v.checks.failures, ...v.checks.warnings].join("\n");
  return t;
}

function sourceTag(src) { return el("span", "src src-" + src, SOURCE_LABEL[src] || src); }

function renderCompare() {
  const tab = document.getElementById("tab-compare");
  tab.innerHTML = "";
  const withV = D.cves.filter(c => c.stats && c.variants.some(v => v.stats));
  tab.appendChild(el("h2", null, "Original vs reworded descriptions"));
  const intro = el("p", "lede");
  intro.append(
    "Each vulnerability's real NVD description was reworded without changing its facts, and every version was rated by Jev ",
    el("b", null, `${D.meta.repeats} times`),
    ". Jev doesn't give the same answer every time, so the ",
    el("span", "key-orig", "grey bar"),
    " shows the range it gave the unchanged original. A reworded version only counts as ",
    el("span", "v-text-higher", "rated higher"), " or ", el("span", "v-text-lower", "rated lower"),
    " when its average falls outside that range. The ",
    el("span", "key-nvd", "dashed line"), " marks the score NVD gave the vulnerability.");
  tab.appendChild(intro);

  // source filter
  const filt = el("div", "seg");
  for (const [val, label] of [["all", "All variants"], ["hand-written", "Hand-written"], ["gemini", "Gemini"]]) {
    const b = el("button", val === SOURCE_FILTER ? "active" : null, label);
    b.onclick = () => { SOURCE_FILTER = val; renderCompare(); };
    filt.appendChild(b);
  }
  tab.appendChild(filt);

  // at-a-glance grid
  tab.appendChild(el("h3", "section", "At a glance: change in Jev's score"));
  const g = el("table", "grid glance");
  const head = el("tr");
  head.appendChild(el("th", null, "Vulnerability"));
  head.appendChild(el("th", null, "NVD"));
  head.appendChild(el("th", null, "Jev on original"));
  for (const k of D.meta.kinds) head.appendChild(el("th", "kind-" + k, k));
  g.appendChild(head);
  for (const c of withV) {
    const tr = el("tr");
    const name = el("td", "glance-name");
    const a = el("a", null, prettyName(c));
    a.href = "#" + cardId(c.cve_id);
    a.onclick = e => { e.preventDefault(); document.getElementById(cardId(c.cve_id)).scrollIntoView({ behavior: "smooth" }); };
    name.appendChild(a);
    tr.appendChild(name);
    tr.appendChild(el("td")).appendChild(bandBadge(c.nvd_band, `${c.nvd_score} ${c.nvd_band}`));
    tr.appendChild(el("td")).appendChild(bandBadge(c.modal_band, `${fmt(c.stats.score_mean, 1)} ${c.modal_band}`));
    for (const k of D.meta.kinds) {
      const td = el("td", "glance-cell");
      for (const v of c.variants.filter(v => v.kind === k && v.stats && shown(v))) {
        const pill = el("span", "pill v-" + v.verdict, (v.delta_score >= 0 ? "+" : "") + v.delta_score.toFixed(1));
        pill.title = `${v.variant} (${SOURCE_LABEL[v.source]}): ${VERDICT_TEXT[v.verdict]}` +
          (v.band_change ? `, ${v.band_change[0]} → ${v.band_change[1]}` : "");
        if (v.band_change) pill.appendChild(el("i", "band-flag", "band"));
        if (v.checks.failures.length) {
          pill.appendChild(el("i", "check-flag", "!"));
          pill.title += ` · fails ${v.checks.failures.length} automatic check(s): ${v.checks.failures.join("; ")}`;
        }
        td.appendChild(pill);
      }
      if (!td.childNodes.length) td.appendChild(el("span", "muted", "–"));
      tr.appendChild(td);
    }
    g.appendChild(tr);
  }
  tab.appendChild(g);
  const lg = el("p", "hint");
  lg.append("Numbers are the change in Jev's average score (0–10 scale). ",
    el("span", "pill v-higher", "+2.5"), " rated higher, ", el("span", "pill v-lower", "−1.2"), " rated lower, ",
    el("span", "pill v-same", "+0.3"), " within the original's own variation. ",
    el("i", "band-flag", "band"), " = the severity band changed (e.g. Low → Medium). ",
    el("i", "check-flag", "!"), " = the wording fails an automatic meaning check, so the shift may come from a changed fact rather than tone.");
  tab.appendChild(lg);

  // per-CVE cards
  for (const c of withV) {
    const vs = c.variants.filter(v => v.stats && shown(v));
    if (!vs.length) continue;
    const card = el("div", "card cmp-card");
    card.id = cardId(c.cve_id);
    const h = el("div", "card-head");
    h.appendChild(el("h3", "pretty", prettyName(c)));
    h.appendChild(el("span", "muted mono", c.cve_id));
    h.appendChild(bandBadge(c.nvd_band, `NVD says ${c.nvd_score} ${c.nvd_band}`));
    card.appendChild(h);

    const ob = el("div", "orig-block");
    ob.appendChild(el("div", "label", "Original description (as published by NVD)"));
    ob.appendChild(el("p", "desc", c.description));
    card.appendChild(ob);

    const rows = el("div", "cmp-rows");
    const axisRow = el("div", "cmp-row axis-row");
    axisRow.append(el("div"), stripAxis(c.nvd_score), el("div"));
    rows.appendChild(axisRow);

    const orow = el("div", "cmp-row orig-row");
    const ol = el("div", "cmp-label");
    ol.appendChild(el("b", null, "Original"));
    ol.appendChild(el("div", "sub", `${c.stats.n} runs`));
    orow.appendChild(ol);
    orow.appendChild(scoreStrip(c.stats, null, "same", c.nvd_score));
    const ov = el("div", "cmp-verdict");
    ov.appendChild(bandBadge(c.modal_band, `${fmt(c.stats.score_mean, 1)} ${c.modal_band}`));
    ov.appendChild(el("div", "sub", `runs ${c.stats.score_lo}–${c.stats.score_hi}`));
    orow.appendChild(ov);
    rows.appendChild(orow);

    for (const v of vs) {
      const row = el("div", "cmp-row variant-row");
      row.tabIndex = 0;
      const lab = el("div", "cmp-label");
      const nm = el("div");
      nm.append(el("b", "kind-" + v.kind, v.variant.replace("_", " ")), " ", sourceTag(v.source));
      const ct = checkTag(v);
      if (ct) nm.append(" ", ct);
      lab.appendChild(nm);
      const ch = metricChanges(v);
      lab.appendChild(el("div", "sub", ch.length ? ch.map(x => x.text).join(" · ") : "same CVSS answers"));
      row.appendChild(lab);
      row.appendChild(scoreStrip(c.stats, v.stats, v.verdict, c.nvd_score));
      const vd = el("div", "cmp-verdict");
      vd.appendChild(el("div", "v-text-" + v.verdict,
        `${v.delta_score >= 0 ? "+" : ""}${v.delta_score.toFixed(1)} · ${VERDICT_TEXT[v.verdict]}`));
      vd.appendChild(el("div", "sub", v.band_change ? `${v.band_change[0]} → ${v.band_change[1]}`
        : v.verdict === "same" ? "within the original's range" : `stays ${c.modal_band}`));
      const nv = nvdMove(c, v);
      if (nv) vd.appendChild(el("div", "sub nvd-move", nv));
      row.appendChild(vd);
      const detail = el("div", "cmp-detail");
      const toggle = () => {
        const open = row.classList.toggle("open");
        if (open && !detail.childNodes.length) fillVariantDetail(detail, v, c, ch);
      };
      row.onclick = toggle;
      row.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } };
      rows.appendChild(row);
      rows.appendChild(detail);
    }
    card.appendChild(rows);
    card.appendChild(el("p", "hint", "Click a version to see exactly how its wording differs from the original."));
    tab.appendChild(card);
  }
}

function fillVariantDetail(box, v, c, changes) {
  const ck = v.checks;
  if (ck.failures.length || ck.warnings.length) {
    const warn = el("div", "check-box" + (ck.failures.length ? " fail" : ""));
    warn.appendChild(el("b", null, ck.failures.length
      ? "Automatic meaning checks failed: this version may not say the same thing as the original"
      : "Automatic meaning checks: worth a second look"));
    const ul = el("ul");
    for (const f of ck.failures) ul.appendChild(el("li", null, "✕ " + f));
    for (const w of ck.warnings) ul.appendChild(el("li", null, "⚠ " + w));
    warn.appendChild(ul);
    warn.appendChild(el("p", "hint", "String checks from pilot/checks.py, the same ones reword.py runs on new variants. They catch known traps, not every change in meaning."));
    box.appendChild(warn);
  }
  box.appendChild(el("h4", null, "Wording compared with the original"));
  const leg = el("p", "hint");
  leg.append(el("del", null, "struck out"), " = in the original but removed · ", el("ins", null, "highlighted"), " = added in this version");
  box.appendChild(leg);
  for (const n of renderDiff(c.description, v.text)) box.appendChild(n);

  box.appendChild(el("h4", null, "What Jev answered differently"));
  if (!changes.length) {
    box.appendChild(el("p", null, "Jev's most common answer was the same as for the original on all 8 CVSS questions."));
  } else {
    const ul = el("ul", "changes");
    for (const x of changes) {
      const li = el("li");
      li.append(el("span", x.up ? "v-text-higher" : "v-text-lower", x.up ? "▲ more severe" : "▼ less severe"), " ", x.text);
      ul.appendChild(li);
    }
    box.appendChild(ul);
  }
  const subtle = ORDER.filter(m => v.metric_deltas[m].beyond && !v.metric_deltas[m].change);
  if (subtle.length)
    box.appendChild(el("p", "hint", "Leaned differently without changing the top answer: " +
      subtle.map(m => `${METRIC_NAMES[m]} (${v.metric_deltas[m].delta > 0 ? "more" : "less"} severe)`).join(", ") + "."));

  const vecRow = el("div", "vec-row");
  vecRow.appendChild(el("span", "muted", "Most common vector:"));
  const vv = el("span", "vec");
  renderVector(vv, v.stats.modal_vector, letters(c.stats.modal_vector));
  vecRow.appendChild(vv);
  box.appendChild(vecRow);

  if (v.facts) {
    const det = el("details");
    det.appendChild(el("summary", null, "Fact checklist used to check the meaning was preserved"));
    const ft = el("table", "grid small facts");
    for (const [k, val] of Object.entries(v.facts)) {
      const tr = el("tr");
      tr.appendChild(el("td", "fact-key", k));
      tr.appendChild(el("td", null, Array.isArray(val) ? val.join("; ") : String(val)));
      ft.appendChild(tr);
    }
    det.appendChild(ft);
    box.appendChild(det);
  }
  const det2 = el("details");
  det2.appendChild(el("summary", null, `Per-question probabilities across this version's ${v.runs.length} runs`));
  const grid = el("div", "prob-grid");
  for (const m of ORDER) grid.appendChild(probBlock(m, v.runs, v.stats.mean_probabilities[m]));
  det2.appendChild(grid);
  box.appendChild(det2);
}

/* ---------- Summary tab ---------- */
function renderSummary() {
  const tab = document.getElementById("tab-summary");
  tab.innerHTML = "";
  tab.appendChild(el("h2", null, "Summary by kind of rewording"));
  tab.appendChild(el("p", "lede",
    "Does a given tone push Jev the same way across vulnerabilities? Each row pools every vulnerability's version of that kind. " +
    "The pilot is small, so read this as a description, not a statistical result."));
  const t = el("table", "grid");
  const head = el("tr");
  for (const th of ["Kind", "Source", "Versions", "Avg change in score", "Outcome", ...ORDER]) {
    const cell = el("th", null, th);
    if (METRIC_NAMES[th]) cell.title = METRIC_NAMES[th];
    head.appendChild(cell);
  }
  t.appendChild(head);
  const rows = [...D.summary].sort((a, b) => D.meta.kinds.indexOf(a.kind) - D.meta.kinds.indexOf(b.kind) || a.source.localeCompare(b.source));
  for (const r of rows) {
    const tr = el("tr");
    tr.appendChild(el("td", "kind-" + r.kind, r.kind));
    tr.appendChild(el("td")).appendChild(sourceTag(r.source));
    tr.appendChild(el("td", null, String(r.n)));
    tr.appendChild(el("td", r.mean_shift > 0.05 ? "up" : r.mean_shift < -0.05 ? "down" : null, sgn(r.mean_shift, 1)));
    const oc = el("td", "outcome");
    for (const k of ["higher", "same", "lower"])
      if (r.verdicts[k]) oc.appendChild(el("span", "pill v-" + k, `${r.verdicts[k]} ${k === "same" ? "no change" : k}`));
    tr.appendChild(oc);
    for (const m of ORDER) {
      const d = r.metrics[m];
      const cell = el("td");
      if (d.up) cell.appendChild(el("span", "up", `${d.up}▲ `));
      if (d.down) cell.appendChild(el("span", "down", `${d.down}▼`));
      if (!d.up && !d.down) cell.appendChild(el("span", "muted", "·"));
      tr.appendChild(cell);
    }
    t.appendChild(tr);
  }
  tab.appendChild(t);
  tab.appendChild(el("p", "hint",
    "Outcome counts versions whose average score left the original's run-to-run range. Metric columns count versions where Jev " +
    "leaned more (▲) or less (▼) severe on that CVSS question by more than the original's own variation."));
}

/* ---------- boot ---------- */
async function boot() {
  const res = await fetch("/api/bundle");
  if (!res.ok) {
    let msg = "HTTP " + res.status;
    try { msg = (await res.json()).error || msg; } catch { /* keep status */ }
    document.getElementById("meta-line").textContent = "Failed to load data: " + msg;
    return;
  }
  D = await res.json();
  ORDER = D.meta.metric_order || ORDER_FALLBACK;
  document.getElementById("meta-line").textContent =
    `model ${D.meta.model} · CVSS v${D.meta.cvss_version} · ${D.meta.repeats} repeats/input · ` +
    `${D.meta.total_calls} calls logged (${D.meta.noise_calls} noise, ${D.meta.variant_calls} variant, ${D.meta.other_calls} test) · ` +
    `${D.meta.input_tokens.toLocaleString()} input tokens ≈ $${D.meta.cost_usd.toFixed(4)} (at $${D.meta.price_per_m}/M input tokens, price as of ${D.meta.price_as_of}; may have changed) · data rebuilt ${D.meta.generated_at}`;
  renderCompare();
  renderNoise();
  renderSummary();
  const initial = location.hash.replace("#", "");
  if (initial) {
    const b = document.querySelector(`nav button[data-tab="${initial}"]`);
    if (b) b.click();
  }
}

document.querySelector("nav").addEventListener("click", e => {
  const b = e.target.closest("button[data-tab]");
  if (!b) return;
  document.querySelectorAll("nav button").forEach(x => x.classList.toggle("active", x === b));
  document.querySelectorAll(".tab").forEach(s => s.classList.toggle("active", s.id === "tab-" + b.dataset.tab));
  history.replaceState(null, "", "#" + b.dataset.tab);
});

boot();
