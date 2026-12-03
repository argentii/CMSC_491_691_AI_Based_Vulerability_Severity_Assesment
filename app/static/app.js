'use strict';
{
  // ---------- helpers ----------
  const $ = (s, el = document) => el.querySelector(s);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmt1 = (x) => (Math.round(x * 10) / 10).toFixed(1);
  const pct = (p) => `${Math.round(p * 100)}%`;
  const signed = (x) => (x > 0.049 ? '+' : x < -0.049 ? '−' : '±') + fmt1(Math.abs(x));
  const store = {
    get(k, d) { try { const v = localStorage.getItem('jevapp:' + k); return v == null ? d : JSON.parse(v); } catch { return d; } },
    set(k, v) { try { localStorage.setItem('jevapp:' + k, JSON.stringify(v)); } catch { /* storage off */ } },
  };
  async function api(path, opts = {}) {
    const r = await fetch(path, opts);
    const j = await r.json().catch(() => ({ error: `HTTP ${r.status}` }));
    if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
    return j;
  }
  const post = (path, body) => api(path, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Jev-App': '1' }, body: JSON.stringify(body || {}),
  });

  // ---------- state ----------
  const S = {
    mode: store.get('mode', 'study'), status: null, cves: [], cveId: store.get('cve', null),
    evidence: store.get('evidence', 'description_only'), study: null, job: null, jobs: [],
    pick: 0, poll: null, estTimer: null,
    draft: store.get('draft', { description: '', include_code: false, code: '', language: '',
      rewordings: [{ label: 'Alarmist', text: '' }, { label: 'Downplaying', text: '' }], repeats: 5, reference_vector: '' }),
  };
  const note = (msg, isError) => { const n = $('#note'); n.textContent = msg || ''; n.className = 'note' + (isError ? ' error' : ''); };

  // ---------- word diff (LCS over words; whitespace kept) ----------
  function wordDiff(a, b) {
    const A = a.split(/(\s+)/).filter(Boolean), B = b.split(/(\s+)/).filter(Boolean);
    const n = A.length, m = B.length;
    if (n * m > 4e6) return [['=', b]];
    const L = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--)
      L[i][j] = A[i] === B[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
    const out = []; let i = 0, j = 0;
    const push = (op, t) => { const last = out[out.length - 1]; if (last && last[0] === op) last[1] += t; else out.push([op, t]); };
    while (i < n && j < m) {
      if (A[i] === B[j]) { push('=', B[j]); i++; j++; }
      else if (L[i + 1][j] >= L[i][j + 1]) { if (/\S/.test(A[i])) push('-', A[i]); i++; }
      else { push('+', B[j]); j++; }
    }
    while (j < m) push('+', B[j++]);
    while (i < n) { if (/\S/.test(A[i])) push('-', A[i]); i++; }
    return out;
  }

  // ---------- input panel ----------
  function renderInput() {
    const el = $('#input');
    if (S.mode === 'study') {
      const c = S.study?.cve;
      el.innerHTML = `
        <h2>Saved study runs</h2>
        <label class="field">CVE
          <select id="cve">${S.cves.map((x) => `<option value="${esc(x.cve_id)}"${x.cve_id === S.cveId ? ' selected' : ''}>${esc(x.cve_id)} · ${esc(x.product)} · NVD ${esc(x.nvd_band)} ${esc(x.nvd_score)}</option>`).join('')}</select>
        </label>
        <div class="seg" role="group" aria-label="Evidence sent to Jev">
          <button type="button" data-ev="description_only" aria-pressed="${S.evidence === 'description_only'}">Description only</button>
          <button type="button" data-ev="description_plus_code" aria-pressed="${S.evidence === 'description_plus_code'}">Description + code</button>
        </div>
        <label class="field">Description<textarea rows="7" readonly id="study-desc"></textarea></label>
        ${c && c.code ? `<details><summary>Vulnerable code · ${esc(c.code_language)} · ${esc(c.code_function)}()</summary><pre id="study-code"></pre></details>` : ''}
        <p class="muted">Saved metric-wise runs from <span class="mono">code_direct/data</span>. Viewing them makes no Jev calls.</p>`;
      if (c) { $('#study-desc').value = c.description; const pre = $('#study-code'); if (pre) pre.textContent = c.code; }
      $('#cve').onchange = (e) => { S.cveId = e.target.value; store.set('cve', S.cveId); loadStudy(); };
      el.querySelectorAll('[data-ev]').forEach((b) => { b.onclick = () => { S.evidence = b.dataset.ev; store.set('evidence', S.evidence); loadStudy(); }; });
      return;
    }
    const d = S.draft, live = S.status?.live;
    el.innerHTML = `
      <h2>New description</h2>
      <label class="field">Description<textarea rows="7" id="desc" placeholder="Paste a vulnerability description"></textarea></label>
      <p class="muted">CVE IDs are replaced with “this vulnerability” before anything is sent.</p>
      <label class="check"><input type="checkbox" id="inc"${d.include_code ? ' checked' : ''}> Include vulnerable source code</label>
      <div id="code-box"${d.include_code ? '' : ' hidden'} class="two">
        <label class="field">Language<input type="text" id="lang" placeholder="C"></label>
        <label class="field wide" style="flex-basis:100%">Code<textarea rows="8" id="code" class="mono" spellcheck="false"></textarea></label>
      </div>
      <fieldset><legend>Rewordings to compare</legend><div id="rews" class="grid"></div>
        <button type="button" class="ghost" id="add-rew">Add a rewording</button></fieldset>
      <div class="two">
        <label class="field">Repeats per version<input type="number" id="reps" min="1" max="${S.status?.max_repeats || 20}"></label>
        <label class="field wide">Reference vector (optional)<input type="text" id="refv" class="mono" placeholder="CVSS:3.1/AV:N/AC:L/…" spellcheck="false"></label>
      </div>
      <button type="button" class="primary" id="run"${live ? '' : ' disabled'}>Run Jev</button>
      <p class="muted" id="run-note">${live ? '' : esc(S.status?.live_reason || '')}</p>
      <div id="progress" class="progress" hidden></div>
      ${S.jobs.length ? `<label class="field">Previous runs<select id="past"><option value="">Pick a saved run…</option>${S.jobs.map((j) => `<option value="${esc(j.job_id)}"${S.job?.job_id === j.job_id ? ' selected' : ''}>${esc(j.created.slice(0, 16).replace('T', ' '))} · ${j.versions} versions × ${j.repeats} — ${esc(j.preview)}</option>`).join('')}</select></label>` : ''}`;
    $('#desc').value = d.description; $('#lang').value = d.language; $('#code').value = d.code;
    $('#reps').value = d.repeats; $('#refv').value = d.reference_vector;
    const save = () => { store.set('draft', S.draft); scheduleEstimate(); };
    $('#desc').oninput = (e) => { d.description = e.target.value; save(); };
    $('#lang').oninput = (e) => { d.language = e.target.value; save(); };
    $('#code').oninput = (e) => { d.code = e.target.value; save(); };
    $('#reps').oninput = (e) => { d.repeats = Number(e.target.value) || 1; save(); };
    $('#refv').oninput = (e) => { d.reference_vector = e.target.value.trim(); save(); };
    $('#inc').onchange = (e) => { d.include_code = e.target.checked; $('#code-box').hidden = !d.include_code; save(); };
    $('#add-rew').onclick = () => { d.rewordings.push({ label: '', text: '' }); renderRewordings(); save(); };
    $('#run').onclick = confirmRun;
    const past = $('#past'); if (past) past.onchange = (e) => e.target.value && openJob(e.target.value);
    renderRewordings(); renderProgress(); scheduleEstimate();
  }

  function renderRewordings() {
    const box = $('#rews'), d = S.draft;
    box.innerHTML = d.rewordings.map((r, i) => `
      <div class="rew">
        <div class="rew-head"><input type="text" data-i="${i}" data-k="label" aria-label="Rewording ${i + 1} name" placeholder="Rewording ${i + 1}">
          <button type="button" class="ghost icon" data-rm="${i}" aria-label="Remove rewording ${i + 1}">✕</button></div>
        <textarea rows="3" data-i="${i}" data-k="text" aria-label="Rewording ${i + 1} text" placeholder="Same facts, different wording"></textarea>
      </div>`).join('') || '<p class="muted">No rewordings: Jev will only assess the original.</p>';
    box.querySelectorAll('[data-k]').forEach((f) => {
      f.value = d.rewordings[f.dataset.i][f.dataset.k];
      f.oninput = () => { d.rewordings[f.dataset.i][f.dataset.k] = f.value; store.set('draft', d); scheduleEstimate(); };
    });
    box.querySelectorAll('[data-rm]').forEach((b) => { b.onclick = () => { d.rewordings.splice(Number(b.dataset.rm), 1); renderRewordings(); store.set('draft', d); scheduleEstimate(); }; });
    const add = $('#add-rew'); if (add) add.disabled = d.rewordings.length >= (S.status?.max_versions || 10) - 1;
  }

  function scheduleEstimate() {
    clearTimeout(S.estTimer);
    S.estTimer = setTimeout(async () => {
      const btn = $('#run'), nt = $('#run-note');
      if (!btn || !S.status?.live) return;
      try {
        const e = await post('/api/estimate', S.draft);
        btn.textContent = `Run ${e.calls} Jev call${e.calls === 1 ? '' : 's'}`;
        btn.disabled = S.job?.status === 'running';
        nt.textContent = `${e.calls / S.draft.repeats} versions × ${S.draft.repeats} repeats · about $${e.cost_usd.toFixed(4)} (price as of ${e.price_as_of}) · you confirm before it sends`;
      } catch (err) { btn.textContent = 'Run Jev'; btn.disabled = true; nt.textContent = err.message; }
    }, 250);
  }

  async function confirmRun() {
    let e;
    try { e = await post('/api/estimate', S.draft); } catch (err) { note(err.message, true); return; }
    const versions = e.calls / S.draft.repeats;
    $('#confirm-body').innerHTML = `
      <ul>
        <li><b>${e.calls} calls</b> to ${esc(S.status.model)}: ${versions} version${versions === 1 ? '' : 's'} × ${S.draft.repeats} repeats</li>
        <li>About ${e.input_tokens.toLocaleString()} input tokens, roughly <b>$${e.cost_usd.toFixed(4)}</b> at $${e.price_per_m}/M input tokens (price as of ${e.price_as_of}; may have changed)</li>
        <li>${S.draft.include_code ? 'Description and code' : 'Description only'}; CVE IDs replaced first</li>
        <li>Every raw response is saved to <span class="mono">data/app_runs.jsonl</span></li>
      </ul>`;
    const dlg = $('#confirm');
    dlg.returnValue = '';
    dlg.onclose = async () => {
      if (dlg.returnValue !== 'send') return;
      try {
        const r = await post('/api/jobs', S.draft);
        S.pick = 0; await openJob(r.job_id); refreshJobs();
      } catch (err) { note(err.message, true); }
    };
    dlg.showModal();
  }

  function renderProgress() {
    const box = $('#progress'); if (!box) return;
    const j = S.job;
    const run = $('#run'); if (run) run.disabled = !S.status?.live || j?.status === 'running';
    if (!j || (j.status !== 'running' && !j.error)) { box.hidden = true; return; }
    box.hidden = false;
    box.innerHTML = `<div class="progress-row"><span>${j.status === 'running' ? 'Running' : esc(j.status)}: ${j.done} of ${j.total} calls${j.errors ? ` · ${j.errors} failed` : ''}</span>
      ${j.status === 'running' ? '<button type="button" class="ghost" id="cancel">Stop</button>' : ''}</div>
      <div class="bar" role="progressbar" aria-valuemin="0" aria-valuemax="${j.total}" aria-valuenow="${j.done}"><span style="width:${(100 * j.done / j.total).toFixed(1)}%"></span></div>
      ${j.error ? `<p class="muted">${esc(j.error)}</p>` : ''}`;
    const c = $('#cancel'); if (c) c.onclick = () => post(`/api/jobs/${encodeURIComponent(j.job_id)}/cancel`).catch((err) => note(err.message, true));
  }

  // ---------- result panel ----------
  function renderResult() {
    const a = current(), el = $('#result');
    const orig = a?.versions?.[0];
    if (!orig || !orig.stats) {
      el.innerHTML = `<h2>Jev's assessment</h2><p class="empty">${S.mode === 'study' ? 'No saved runs for this CVE.' : S.job?.status === 'running' ? 'Waiting for the first answers…' : 'Paste a description and run Jev to see its CVSS assessment here.'}</p>`;
      return;
    }
    const st = orig.stats, ref = a.reference, refName = S.mode === 'study' ? 'NVD' : 'Reference';
    const range = st.score_lo === st.score_hi ? `Every run scored ${fmt1(st.score_lo)}.` : `Scores ranged ${fmt1(st.score_lo)}–${fmt1(st.score_hi)}.`;
    el.innerHTML = `
      <div class="headline">
        <div><div class="kicker">Jev, most common answer</div>
          <div class="big"><b>${fmt1(st.modal_score)}</b><span class="pill band-${esc(st.modal_band)}">${esc(st.modal_band)}</span></div></div>
        ${ref ? `<div><div class="kicker">${refName}</div><div class="big ref"><b>${fmt1(ref.score)}</b><span class="pill band-${esc(ref.band)}">${esc(ref.band)}</span></div></div>` : ''}
        <p class="stability">${st.modal_count} of ${st.n} runs gave the same vector${st.modal_tie ? ' (tied with another)' : ''}. ${range}${orig.errors ? ` ${orig.errors} failed.` : ''}</p>
      </div>
      <div class="vector"><span class="muted mono">CVSS:3.1/</span>
        ${a.order.map((m) => { const l = st.metrics[m].modal; const diff = ref && ref.letters[m] !== l; return `<span class="chip${diff ? ' diff' : ''}" title="${diff ? `${refName}: ${m}:${esc(ref.letters[m])}` : ''}">${m}:${esc(l)}</span>`; }).join('')}
        ${ref ? `<span class="muted">pink = differs from ${refName}</span>` : ''}
      </div>
      <div class="grid" role="table" aria-label="Mean probability of each option across runs">
        ${a.order.map((m) => {
          const ms = st.metrics[m], nm = a.names[m];
          const opts = a.sev_order[m].split('').map((o) => `
            <div class="opt${ms.modal === o ? ' picked' : ''}">
              ${ref && ref.letters[m] === o ? `<span class="ref">${refName}</span>` : ''}
              <div class="t"><span>${esc(nm.options[o])}</span><span class="p">${pct(ms.mean_p[o])}</span></div>
              <span class="fill" style="width:${(100 * ms.mean_p[o]).toFixed(1)}%"></span>
            </div>`).join('');
          return `<div class="mrow" role="row"><div class="mname" role="rowheader">${esc(nm.name)} <span>· ${ms.agree}/${st.n}</span></div><div class="opts" role="cell">${opts}</div></div>`;
        }).join('')}
      </div>
      <p class="muted">Bars show Jev's mean probability for each option across runs, least to most severe. Outlined = most common answer.</p>`;
  }

  // ---------- robustness ----------
  function shiftsFor(a, base, v) {
    return a.order.filter((m) => v.metric_deltas[m].beyond).map((m) => {
      const b = base.stats.metrics[m].mean_p, n = v.stats.metrics[m].mean_p;
      const o = a.sev_order[m].split('').reduce((best, x) => (n[x] - b[x] > n[best] - b[best] ? x : best)); // the option that gained most
      const up = v.metric_deltas[m].delta > 0;
      return `<div><b class="${up ? 'up' : 'down'}">${m} ${up ? '▲' : '▼'}</b> ${esc(a.names[m].options[o])} ${n[o] > b[o] ? 'rose' : 'fell'} from ${pct(b[o])} to ${pct(n[o])}${v.metric_deltas[m].change ? ` · answer ${m}:${esc(v.metric_deltas[m].change[0])} → ${m}:${esc(v.metric_deltas[m].change[1])}` : ''}</div>`;
    }).join('');
  }

  function renderRobust() {
    const a = current(), el = $('#robust');
    const vs = a?.versions || [];
    if (vs.length < 2) {
      el.innerHTML = `<h2>Does wording change the answer?</h2><p class="muted">${S.mode === 'new' ? 'Add one or more rewordings with the same facts to compare them with the original.' : ''}</p>`;
      return;
    }
    const base = vs[0], done = vs.slice(1).filter((v) => v.stats);
    const moved = done.filter((v) => v.beyond_any).length;
    const head = !base.stats ? 'Waiting for the original’s runs…'
      : `${moved} of ${done.length} rewording${done.length === 1 ? '' : 's'} moved Jev past the noise floor`;
    if (S.pick >= vs.length) S.pick = 0;
    const rows = vs.map((v, i) => {
      const s = v.stats;
      const d = v.delta_score ?? 0, dCls = !v.metric_deltas ? '' : d > 0.049 ? 'up' : d < -0.049 ? 'down' : '';
      const chips = !v.metric_deltas ? (i === 0 ? '<span class="muted">baseline</span>' : '')
        : a.order.filter((m) => v.metric_deltas[m].beyond).map((m) => {
          const x = v.metric_deltas[m], up = x.delta > 0;
          return `<span class="mchip ${up ? 'up' : 'down'}">${x.change ? `${m}:${esc(x.change[0])}→${esc(x.change[1])}` : `${m} ${up ? '▲' : '▼'}`}</span>`;
        }).join('') || '<span class="muted">within noise</span>';
      return `<tr class="${i === S.pick ? 'sel' : ''}">
        <td><button type="button" class="vbtn" data-pick="${i}" aria-pressed="${i === S.pick}">${esc(v.label)}</button></td>
        <td class="num">${s ? s.n : '…'}${v.errors ? ` <span class="up" title="failed calls">+${v.errors}✕</span>` : ''}</td>
        <td class="num">${s ? fmt1(s.score_mean) : '—'}</td>
        <td class="num ${dCls}">${v.metric_deltas ? signed(d) : '—'}</td>
        <td>${s ? `<span class="pill band-${esc(s.modal_band)}">${esc(s.modal_band)}</span>` : ''}</td>
        <td><div class="chips">${chips}</div></td></tr>`;
    }).join('');
    const p = vs[S.pick];
    let detail;
    if (S.pick === 0) {
      detail = `<div class="kicker">Original · the baseline every rewording is compared with</div><p class="diff">${esc(p.text)}</p>
        ${p.stats ? `<p class="muted">A metric counts as moved when its probability-weighted severity shifts by more than the original’s own spread across ${p.stats.n} runs (at least 0.05 on a 0–1 scale).</p>` : ''}`;
    } else {
      const diff = wordDiff(base.text, p.text).map(([op, t]) => (op === '=' ? esc(t) : op === '+' ? `<ins>${esc(t)}</ins>` : `<del>${esc(t)}</del> `)).join('');
      const tone = (p.delta_score ?? 0) < 0 ? ' down' : '';
      detail = `<div class="kicker">${esc(p.label)} · added words highlighted, removed words struck through</div>
        <p class="diff${tone}">${diff}</p>
        ${p.stats ? `<div class="shifts">${p.metric_deltas ? shiftsFor(a, base, p) || '<div class="muted">Every metric stayed within the noise floor.</div>' : ''}
          <div class="muted">Most common vector: <span class="mono">${esc(p.stats.modal_vector)}</span> (${p.stats.modal_count}/${p.stats.n} runs)</div></div>` : '<p class="muted">No answers yet.</p>'}`;
    }
    el.innerHTML = `
      <div class="robust-head"><h2>${head}</h2>
        <div class="legend"><span class="up">▲ more severe</span> · <span class="down">▼ less severe</span>${base.stats ? ` · original scored ${fmt1(base.stats.score_lo)}${base.stats.score_hi !== base.stats.score_lo ? `–${fmt1(base.stats.score_hi)}` : ''} across runs` : ''}</div></div>
      <div class="robust-body">
        <div class="table-box"><table>
          <thead><tr><th>Version</th><th class="num">Runs</th><th class="num">Mean score</th><th class="num">Δ vs original</th><th>Band</th><th>Changes beyond noise</th></tr></thead>
          <tbody>${rows}</tbody></table></div>
        <aside class="detail" aria-label="Selected version">${detail}</aside>
      </div>`;
    el.querySelectorAll('[data-pick]').forEach((b) => { b.onclick = () => { S.pick = Number(b.dataset.pick); renderRobust(); }; });
  }

  // ---------- data flow ----------
  const current = () => (S.mode === 'study' ? S.study?.analysis : S.job?.analysis);
  function renderAll() {
    document.querySelectorAll('[data-mode]').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.mode === S.mode)));
    renderInput(); renderResult(); renderRobust();
  }

  async function loadStudy() {
    if (!S.cveId) return renderAll();
    note('Loading saved runs…');
    try {
      S.study = await api(`/api/study/${encodeURIComponent(S.cveId)}?evidence=${encodeURIComponent(S.evidence)}`);
      S.pick = 0;
      note(`${S.evidence === 'description_only' ? 'Description only' : 'Description + code'} · saved runs, no new Jev calls.`);
    } catch (err) { S.study = null; note(err.message, true); }
    if (S.mode === 'study') renderAll();
  }

  async function openJob(id) {
    clearTimeout(S.poll);
    try {
      S.job = await api(`/api/jobs/${encodeURIComponent(id)}`);
      if (S.mode !== 'new') return;
      note(`Run ${S.job.job_id} · ${S.job.status} · raw responses in data/app_runs.jsonl`);
      const first = !$('#desc') || S.job.status !== 'running';
      if (first) renderInput(); else renderProgress();
      renderResult(); renderRobust();
      if (S.job.status === 'running') S.poll = setTimeout(() => openJob(id), 1000);
      else { scheduleEstimate(); refreshJobs(); }
    } catch (err) { note(err.message, true); }
  }

  async function refreshJobs() {
    try { S.jobs = (await api('/api/jobs')).jobs; } catch { S.jobs = []; }
  }

  document.querySelectorAll('[data-mode]').forEach((b) => {
    b.onclick = () => { S.mode = b.dataset.mode; store.set('mode', S.mode); S.pick = 0; note(''); renderAll(); if (S.mode === 'study' && !S.study) loadStudy(); };
  });

  (async () => {
    try {
      const [status, study] = await Promise.all([api('/api/status'), api('/api/study')]);
      S.status = status; S.cves = study.cves;
      $('#status').textContent = `${status.model} · running locally${status.live ? '' : ' · live runs off'}`;
      if (!S.cves.some((c) => c.cve_id === S.cveId)) S.cveId = S.cves[0]?.cve_id || null;
      await refreshJobs();
      renderAll();
      await loadStudy();
    } catch (err) { $('#status').textContent = 'not connected'; note(`Could not reach the app server: ${err.message}`, true); }
  })();
}
