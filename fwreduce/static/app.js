/* FWReduce single-page UI.  Vanilla JS, no external resources. */
const S = {lang: 'ar', theme: 'light', view: 'dashboard', fws: [], cur: null, z3: false, an: {}, res: {}, busy: null, tab: {data: 'import', evidence: 'class', exp: 'e1'}, rank: 'risk_usage', w: 0.5, reqs: {}, lookup: null};
try { S.lang = localStorage.getItem('fw_lang') || (navigator.language || '').startsWith('ar') ? 'ar' : 'en'; S.lang = localStorage.getItem('fw_lang') || S.lang; S.theme = localStorage.getItem('fw_theme') || 'light'; } catch (e) {}
const $ = (s, e = document) => e.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const t = k => { const v = I18N[k]; return v ? v[S.lang === 'ar' ? 1 : 0] : k; };
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function api(path, body, method) {
  const r = await fetch(path, body === undefined && !method ? {} : {method: method || 'POST', headers: {'Content-Type': 'application/json'}, body: body === undefined ? undefined : JSON.stringify(body)});
  const j = await r.json().catch(() => ({error: 'bad response'}));
  if (!r.ok || j.error) throw new Error(j.error || r.statusText);
  return j;
}
function toast(msg, err) { const d = document.createElement('div'); d.className = 'toast' + (err ? ' err' : ''); d.textContent = msg; $('#toast').appendChild(d); setTimeout(() => d.remove(), err ? 7000 : 3500); }
async function guard(fn) { try { return await fn(); } catch (e) { toast(e.message || String(e), true); S.busy = null; paintBusy(); } }
function paintBusy() { const el = $('#busy'); if (!el) return; if (!S.busy) { el.innerHTML = ''; return; } el.innerHTML = `<div class="card" style="display:flex;gap:14px;align-items:center"><span class="spinner"></span><div style="flex:1"><div>${esc(S.busy.label)} <span class="help">${esc(S.busy.msg || '')}</span></div><div class="bar" style="margin-top:6px"><i style="width:${Math.round((S.busy.p || 0) * 100)}%"></i></div></div><button class="btn sm" onclick="A.cancel()">${t('cancel')}</button></div>`; }
async function runJob(path, body, label) {
  const {job} = await api(path, body); S.busy = {label, p: 0, job}; paintBusy();
  for (;;) { const j = await api('/api/job/' + job, undefined, 'GET'); S.busy = {label, p: j.progress, msg: j.message, job}; paintBusy(); if (j.status !== 'running') { S.busy = null; paintBusy(); if (j.status === 'error') throw new Error(j.error); if (j.status === 'cancelled') throw new Error(t('cancelled')); return j.result; } await sleep(350); }
}
async function refresh() { const st = await api('/api/state', undefined, 'GET'); S.fws = st.firewalls; S.z3 = st.z3; if (!S.cur || !S.fws.find(f => f.name === S.cur)) S.cur = S.fws.length ? S.fws[S.fws.length - 1].name : null; }
const fw = (n = S.cur) => S.fws.find(f => f.name === n);
function readFile(f) { return new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(r.result); r.onerror = rej; r.readAsText(f); }); }
function bindDrop(id, cb, multiple = true) {
  const dz = $('#' + id); if (!dz) return; const inp = dz.querySelector('input');
  const go = async files => { for (const f of [...files]) await cb(f.name, await readFile(f)); };
  dz.onclick = e => { if (e.target !== inp) inp.click(); }; inp.onchange = () => go(inp.files);
  dz.ondragover = e => { e.preventDefault(); dz.classList.add('over'); }; dz.ondragleave = () => dz.classList.remove('over');
  dz.ondrop = e => { e.preventDefault(); dz.classList.remove('over'); go(e.dataTransfer.files); };
}
function download(name, text, type = 'text/plain') { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], {type: type + ';charset=utf-8'})); a.download = name; a.click(); }
const TYPES = ['shadowing', 'generalisation', 'correlation', 'redundancy_up', 'redundancy_down'];
const tyName = x => t('ty_' + x);
const tag = (txt, cls = '') => `<span class="tag ${cls}">${esc(txt)}</span>`;
const kpi = (v, l, cls = '') => `<div class="kpi ${cls}"><b>${v}</b><span>${l}</span></div>`;
const need = () => fw() ? '' : `<div class="card"><div class="note info">${t('need_fw')}</div><button class="btn pri" onclick="A.go('data')">${t('go_data')}</button></div>`;
function fwSelect() { return `<select style="width:auto;min-width:170px" onchange="A.pick(this.value)">${S.fws.map(f => `<option ${f.name === S.cur ? 'selected' : ''}>${esc(f.name)}</option>`).join('')}</select>`; }
function head(title, sub, extra = '') { return `<div class="top"><div style="flex:1"><h1>${title}</h1><p class="sub">${sub || ''}</p></div>${extra}</div><div id="busy"></div>`; }

/* ---------------------------------------------------------------- shell */
const NAV = [['dashboard', '🏠'], ['data', '📥'], ['policy', '📋'], ['anomalies', '🔎'], ['evidence', '⚖️'], ['reduce', '✂️'], ['experiments', '🧪'], ['report', '📄'], ['settings', '⚙️']];
function paintSide() {
  $('#side').innerHTML = `<div class="brand"><div class="logo">FW</div><div><b>FWReduce</b><small>${t('tagline')}</small></div></div>` +
    NAV.map(([k, ic]) => `<button class="nav ${S.view === k ? 'on' : ''}" onclick="A.go('${k}')"><span class="ic">${ic}</span>${t('nav_' + k)}</button>`).join('') + '<div class="sp"></div>' +
    `<div class="row" style="padding:6px 8px"><button class="btn sm" onclick="A.lang()">${S.lang === 'ar' ? 'English' : 'العربية'}</button><button class="btn sm" onclick="A.theme()">${S.theme === 'dark' ? '☀️' : '🌙'}</button></div><div class="help" style="padding:0 10px">${t('readonly_note')}</div>`;
}
function applyLook() { document.documentElement.lang = S.lang; document.documentElement.dir = S.lang === 'ar' ? 'rtl' : 'ltr'; document.documentElement.dataset.theme = S.theme; try { localStorage.setItem('fw_lang', S.lang); localStorage.setItem('fw_theme', S.theme); } catch (e) {} }
function render() {
  applyLook(); paintSide(); const v = VIEWS[S.view]; $('#main').innerHTML = v ? v() : ''; paintBusy(); const post = POST[S.view]; if (post) post();
}
const VIEWS = {}, POST = {};

/* ----------------------------------------------------------- dashboard */
VIEWS.dashboard = () => {
  const f = fw();
  const steps = [['data', '1', 'st_data'], ['anomalies', '2', 'st_an'], ['evidence', '3', 'st_ev'], ['reduce', '4', 'st_red'], ['experiments', '5', 'st_exp']];
  return head(t('nav_dashboard'), '') + `<div class="hero"><h2>${t('hero_title')}</h2><p>${t('hero_text')}</p><div class="steps">${steps.map(([k, n, s]) => `<div class="step" onclick="A.go('${k}')"><b>${n}. ${t(s)}</b><span style="opacity:.85;font-size:12px">${t(s + '_d')}</span></div>`).join('')}</div>
  <div class="row" style="margin-top:16px"><button class="btn" onclick="A.demo()">🚀 ${t('demo')}</button><button class="btn" onclick="A.quick()">🎲 ${t('quick')}</button><button class="btn" onclick="A.go('data')">📥 ${t('import_conf')}</button></div></div>` +
    (S.fws.length ? `<div class="grid g3">${S.fws.map(x => `<div class="card fwcard ${x.name === S.cur ? 'on' : ''}" onclick="A.pick('${esc(x.name)}')"><div class="row" style="justify-content:space-between"><h3>${esc(x.name)}</h3>${tag(t('src_' + x.source), x.synthetic ? 'info' : 'ok')}</div>
      <div class="grid g3" style="gap:8px">${kpi(x.rules, t('rules'))}${kpi(x.opaque, t('opaque'), x.opaque ? 'warn' : '')}${kpi(x.backups, t('backups'), x.backups_ok ? 'ok' : '')}</div>
      <div class="help" style="margin-top:8px">${esc(x.model)} · FortiOS ${esc(x.version)} · ${x.hits} ${t('hit_rows')}</div></div>`).join('')}</div>` : `<div class="card"><div class="note info">${t('empty_ws')}</div></div>`) +
    `<div class="card"><h3>${t('how')}</h3><div class="grid g3"><div><b>${t('how1')}</b><p class="help">${t('how1d')}</p></div><div><b>${t('how2')}</b><p class="help">${t('how2d')}</p></div><div><b>${t('how3')}</b><p class="help">${t('how3d')}</p></div></div></div>`;
};

/* ----------------------------------------------------------------- data */
const GEN_DEF = {name: '', n_rules: 100, seed: 42, n_ifaces: 4, domain: 'full', accept_share: 0.6, overlap: 0.5, opaque_share: 0, comment_share: 0.3, hits_zero_share: 0.2, backups: 8, backup_months: 18, window_days: 180, a_shadowing: 0.04, a_redundancy_up: 0.03, a_redundancy_down: 0.04, a_generalisation: 0.05, a_correlation: 0.04};
S.gen = {...GEN_DEF};
const num = (id, lbl, step = 1, min = 0, max = '') => `<div><label>${lbl}</label><input type="number" id="g_${id}" value="${S.gen[id]}" step="${step}" min="${min}" ${max !== '' ? `max="${max}"` : ''}></div>`;
VIEWS.data = () => {
  const tab = S.tab.data, f = fw();
  const tabs = ['import', 'backups', 'hits', 'generate', 'rest'];
  let body = '';
  if (tab === 'import') body = `<div class="card"><h3>${t('imp_title')}</h3><p class="help">${t('imp_help')}</p><div id="dz-conf" class="drop"><input type="file" multiple hidden accept=".conf,.txt,.cfg">📄 ${t('drop_conf')}</div><details style="margin-top:10px"><summary>${t('paste')}</summary><label>${t('name')}</label><input id="paste_name" value="HQ"><label>${t('conf_text')}</label><textarea id="paste_text"></textarea><button class="btn pri" style="margin-top:8px" onclick="A.pasteImport()">${t('import')}</button></details></div>`;
  if (tab === 'backups') body = `<div class="card"><h3>${t('bk_title')}</h3><p class="help">${t('bk_help')}</p>${f ? `<div class="row"><div class="grow"><label>${t('firewall')}</label>${fwSelect()}</div><div>${tag(f.backups + ' ' + t('backups'), f.backups_ok ? 'ok' : 'warn')} ${f.backups_ok ? '' : `<span class="help">${t('bk_need')}</span>`}</div></div><div id="dz-bk" class="drop" style="margin-top:10px"><input type="file" multiple hidden>🗂️ ${t('drop_bk')}</div>` : need()}</div>`;
  if (tab === 'hits') body = `<div class="card"><h3>${t('hits_title')}</h3><p class="help">${t('hits_help')}</p>${f ? `<div class="row"><div class="grow"><label>${t('firewall')}</label>${fwSelect()}</div><div><label>${t('window_days')}</label><input type="number" id="h_win" value="${f.window_days ?? ''}" style="width:120px"></div><div><label>${t('counter_reset')}</label><input type="checkbox" id="h_reset" style="width:auto"></div></div><div id="dz-hits" class="drop" style="margin-top:10px"><input type="file" hidden accept=".csv,.txt">📊 ${t('drop_hits')}</div><label>${t('paste_csv')}</label><textarea id="h_text" placeholder="policyid,hits\n1,10234\n2,0"></textarea><div class="row" style="margin-top:8px"><button class="btn pri" onclick="A.hitsText()">${t('apply')}</button><button class="btn" onclick="A.saveSettings()">${t('save_settings')}</button></div>` : need()}</div>`;
  if (tab === 'generate') body = `<div class="card"><h3>${t('gen_title')}</h3><p class="help">${t('gen_help')}</p>
    <div class="grid g4"><div><label>${t('name')}</label><input id="g_name" value="${esc(S.gen.name)}" placeholder="HQ"></div>${num('n_rules', t('n_rules'), 1, 2, 5000)}<div><label>${t('seed')}</label><div class="row" style="flex-wrap:nowrap"><input type="number" id="g_seed" value="${S.gen.seed}"><button class="btn sm" onclick="document.getElementById('g_seed').value=Math.floor(Math.random()*1e6)">🎲</button></div></div>${num('n_ifaces', t('n_ifaces'), 1, 2, 12)}
    <div><label>${t('domain')}</label><select id="g_domain"><option value="full" ${S.gen.domain === 'full' ? 'selected' : ''}>${t('dom_full')}</option><option value="reduced" ${S.gen.domain === 'reduced' ? 'selected' : ''}>${t('dom_red')}</option></select></div>
    ${num('accept_share', t('accept_share'), 0.05, 0, 1)}${num('overlap', t('overlap'), 0.05, 0, 1)}${num('opaque_share', t('opaque_share'), 0.05, 0, 1)}${num('comment_share', t('comment_share'), 0.05, 0, 1)}${num('hits_zero_share', t('zero_hits'), 0.05, 0, 1)}${num('backups', t('n_backups'), 1, 1, 60)}${num('backup_months', t('bk_months'), 1, 1, 60)}${num('window_days', t('window_days'), 1, 1, 3650)}</div>
    <h3 style="margin-top:14px">${t('inject')}</h3><div class="grid g4">${TYPES.map(x => num('a_' + x, tyName(x), 0.01, 0, 0.5)).join('')}</div>
    <div class="row" style="margin-top:14px"><button class="btn pri" onclick="A.generate()">🎲 ${t('generate')}</button><button class="btn" onclick="A.genRandom()">🔀 ${t('randomise')}</button></div></div>`;
  if (tab === 'rest') body = `<div class="card"><h3>${t('rest_title')}</h3><div class="note">${t('rest_note')}</div><div class="grid g4"><div><label>${t('host')}</label><input id="r_host" placeholder="https://192.168.1.99"></div><div><label>${t('token')}</label><input id="r_token" type="password" autocomplete="off"></div><div><label>VDOM</label><input id="r_vdom" value="root"></div><div><label>${t('verify_tls')}</label><select id="r_tls"><option value="1">${t('yes')}</option><option value="0">${t('no')}</option></select></div></div><div class="row" style="margin-top:10px"><button class="btn" onclick="A.restTest()">${t('test_conn')}</button><button class="btn pri" onclick="A.restFetch()">${t('fetch_conf')}</button></div></div>`;
  return head(t('nav_data'), t('data_sub')) + `<div class="tabs">${tabs.map(k => `<button class="tab ${tab === k ? 'on' : ''}" onclick="A.tab('data','${k}')">${t('dt_' + k)}</button>`).join('')}</div>${body}` +
    (S.fws.length ? `<div class="card"><h3>${t('workspace')}</h3><div class="tbl-wrap"><table><thead><tr><th>${t('name')}</th><th>${t('source')}</th><th>${t('rules')}</th><th>${t('backups')}</th><th>${t('hit_rows')}</th><th></th></tr></thead><tbody>${S.fws.map(x => `<tr class="${x.name === S.cur ? 'sel' : ''}"><td><b>${esc(x.name)}</b></td><td>${t('src_' + x.source)}</td><td>${x.rules}${x.opaque ? ` <span class="tag warn">${x.opaque} ${t('opaque')}</span>` : ''}</td><td>${x.backups}</td><td>${x.hits}</td><td class="row"><button class="btn sm" onclick="A.pick('${esc(x.name)}')">${t('select')}</button><a class="btn sm" href="/api/fw/${encodeURIComponent(x.name)}/export/csv">CSV</a><a class="btn sm" href="/api/fw/${encodeURIComponent(x.name)}/export/json">JSON</a>${x.source !== 'reduced' ? `<a class="btn sm" href="/api/fw/${encodeURIComponent(x.name)}/export/conf">.conf</a>` : ''}<button class="btn sm danger" onclick="A.del('${esc(x.name)}')">✕</button></td></tr>`).join('')}</tbody></table></div></div>` : '');
};
POST.data = () => {
  bindDrop('dz-conf', async (n, txt) => guard(async () => { const r = await api('/api/import', {text: txt, filename: n}); await refresh(); S.cur = r.imported[0].name; toast(`${t('imported')} ${r.imported.map(x => x.name).join(', ')} (${t('secrets')}: ${r.secrets_removed})`); render(); }));
  bindDrop('dz-bk', async (n, txt) => guard(async () => { await api('/api/backup', {name: S.cur, text: txt, filename: n}); delete S.an[S.cur]; await refresh(); toast(n); render(); }));
  bindDrop('dz-hits', async (n, txt) => guard(async () => { await applyHits(txt); }));
};
async function applyHits(txt) { await api('/api/hits', {name: S.cur, csv: txt, window_days: $('#h_win')?.value || null, reset: $('#h_reset')?.checked}); delete S.an[S.cur]; await refresh(); toast(t('applied')); render(); }
const A = {
  go(v) { S.view = v; render(); }, pick(n) { S.cur = n; render(); }, tab(g, k) { S.tab[g] = k; render(); },
  lang() { S.lang = S.lang === 'ar' ? 'en' : 'ar'; render(); }, theme() { S.theme = S.theme === 'dark' ? 'light' : 'dark'; render(); },
  async cancel() { if (S.busy?.job) await api('/api/job/' + S.busy.job + '/cancel', {}); },
  pasteImport() { return guard(async () => { const r = await api('/api/import', {text: $('#paste_text').value, name: $('#paste_name').value}); await refresh(); S.cur = r.imported[0].name; toast(t('imported')); render(); }); },
  hitsText() { return guard(() => applyHits($('#h_text').value)); },
  saveSettings() { return guard(async () => { await api('/api/settings', {name: S.cur, window_days: $('#h_win').value || null, reset: $('#h_reset').checked}); delete S.an[S.cur]; await refresh(); toast(t('applied')); }); },
  del(n) { return guard(async () => { await api('/api/fw/' + encodeURIComponent(n), undefined, 'DELETE'); delete S.an[n]; await refresh(); render(); }); },
  readGen() { const g = {}; document.querySelectorAll('[id^=g_]').forEach(e => { const k = e.id.slice(2); g[k] = e.type === 'number' ? +e.value : e.value; }); S.gen = {...S.gen, ...g}; return S.gen; },
  async genOne(name, over = {}) {
    const g = {...S.gen, ...over}; const params = {n_rules: g.n_rules, seed: g.seed, n_ifaces: g.n_ifaces, domain: g.domain, accept_share: g.accept_share, overlap: g.overlap, opaque_share: g.opaque_share, comment_share: g.comment_share, hits_zero_share: g.hits_zero_share, backups: g.backups, backup_months: g.backup_months, window_days: g.window_days, anomalies: Object.fromEntries(TYPES.map(x => [x, g['a_' + x]]))};
    const r = await api('/api/generate', {params, name}); S.cur = r.name; return r;
  },
  generate() { return guard(async () => { const g = A.readGen(); await A.genOne(g.name); await refresh(); toast(t('generated')); S.view = 'policy'; render(); }); },
  genRandom() { const R = (a, b) => +(a + Math.random() * (b - a)).toFixed(2); const set = (k, v) => { const e = $('#g_' + k); if (e) e.value = v; }; set('seed', Math.floor(Math.random() * 1e6)); set('n_rules', 30 + Math.floor(Math.random() * 270)); set('accept_share', R(.3, .8)); set('overlap', R(.2, .8)); set('opaque_share', R(0, .15)); TYPES.forEach(x => set('a_' + x, R(.01, .09))); },
  quick() { return guard(async () => { await A.genOne('Sample', {n_rules: 100, seed: Math.floor(Math.random() * 99999)}); await refresh(); S.view = 'anomalies'; render(); await A.analyse(); }); },
  demo() { return guard(async () => { for (const [n, k, s] of [['HQ', 20, 11], ['Branch-1', 17, 12], ['Branch-2', 14, 13]]) await A.genOne(n, {n_rules: k, seed: s, a_shadowing: 0.08, a_generalisation: 0.1, a_correlation: 0.08, a_redundancy_up: 0.06, a_redundancy_down: 0.08}); await refresh(); S.cur = 'HQ'; toast(t('demo_done')); render(); }); },
  restTest() { return guard(async () => { const r = await api('/api/rest/test', {host: $('#r_host').value, token: $('#r_token').value, vdom: $('#r_vdom').value, verify_tls: $('#r_tls').value === '1'}); toast(`OK ${r.version || ''} ${r.serial || ''}`); }); },
  restFetch() { return guard(async () => { const r = await api('/api/rest/fetch', {host: $('#r_host').value, token: $('#r_token').value, vdom: $('#r_vdom').value, verify_tls: $('#r_tls').value === '1'}); await refresh(); S.cur = r.imported[0].name; toast(t('imported')); render(); }); },
  async analyse() { if (!S.cur) return; return guard(async () => { S.an[S.cur] = await runJob('/api/analyse', {name: S.cur}, t('analysing')); await refresh(); render(); }); },
};
window.A = A;

/* --------------------------------------------------------------- policy */
S.pq = ''; S.pf = 'all'; S.ruleCache = {};
VIEWS.policy = () => {
  const f = fw(); if (!f) return head(t('nav_policy'), '') + need();
  return head(t('nav_policy'), t('policy_sub'), fwSelect()) + `<div class="card"><div class="row"><div class="grow"><input id="p_q" placeholder="${t('search')}" value="${esc(S.pq)}" oninput="S.pq=this.value;A.paintRules()"></div><div><select id="p_f" onchange="S.pf=this.value;A.paintRules()" style="width:auto">${['all', 'accept', 'deny', 'opaque', 'disabled'].map(x => `<option value="${x}" ${S.pf === x ? 'selected' : ''}>${t('f_' + x)}</option>`).join('')}</select></div></div><div class="tbl-wrap" style="margin-top:10px" id="rules"><div class="help" style="padding:12px">…</div></div></div>
  <div class="card"><h3>🧭 ${t('lookup')}</h3><p class="help">${t('lookup_help')}</p><div class="grid g4">
  <div><label>${t('in_if')}</label><select id="l_in">${f.ifaces.map(x => `<option>${esc(x)}</option>`).join('')}</select></div><div><label>${t('out_if')}</label><select id="l_out">${f.ifaces.map((x, i) => `<option ${i == 1 ? 'selected' : ''}>${esc(x)}</option>`).join('')}</select></div>
  <div><label>${t('src')}</label><input id="l_src" value="10.0.0.5" class="mono"></div><div><label>${t('dst')}</label><input id="l_dst" value="10.0.0.9" class="mono"></div>
  <div><label>${t('proto')}</label><select id="l_proto"><option>tcp</option><option>udp</option><option>icmp</option></select></div><div><label>${t('port')}</label><input id="l_port" type="number" value="443"></div></div>
  <div class="row" style="margin-top:10px"><button class="btn pri" onclick="A.lookup()">${t('run_lookup')}</button></div><div id="lk" style="margin-top:12px"></div></div>`;
};
POST.policy = () => { if (fw()) A.paintRules(); };
A.paintRules = async function () {
  const f = fw(); if (!f || !$('#rules')) return;
  if (!S.ruleCache[S.cur] || S.ruleCache[S.cur].n !== f.rules + f.disabled + f.hits) { const r = await api(`/api/fw/${encodeURIComponent(S.cur)}/rules`, undefined, 'GET'); S.ruleCache[S.cur] = {n: f.rules + f.disabled + f.hits, rules: r.rules}; }
  const q = S.pq.toLowerCase(), rules = S.ruleCache[S.cur].rules.filter(r => (S.pf === 'all' || (S.pf === 'opaque' ? r.status !== 'exact' : S.pf === 'disabled' ? !r.enabled : r.action === S.pf)) && (!q || JSON.stringify(r).toLowerCase().includes(q)));
  $('#rules').innerHTML = `<table><thead><tr><th>#</th><th>ID</th><th>${t('action')}</th><th>${t('in_if')}</th><th>${t('out_if')}</th><th>${t('src')}</th><th>${t('dst')}</th><th>${t('service')}</th><th>${t('hits')}</th><th>${t('status')}</th></tr></thead><tbody>${rules.slice(0, 600).map(r => `<tr style="${r.enabled ? '' : 'opacity:.5'}"><td>${r.pos}</td><td><b>${r.id}</b>${r.comment ? `<div class="help">${esc(r.comment)}</div>` : ''}</td><td>${tag(r.action, r.action === 'accept' ? 'ok' : 'bad')}</td><td class="mono">${esc(r.ingress)}</td><td class="mono">${esc(r.egress)}</td><td class="mono">${esc(r.source)}</td><td class="mono">${esc(r.destination)}</td><td class="mono">${esc(r.service)}</td><td>${r.hits ?? '–'}</td><td>${r.status === 'exact' ? '' : tag(t('opaque') + ': ' + (r.reasons || []).join(','), 'warn')}${r.enabled ? '' : tag(t('disabled'))}</td></tr>`).join('')}</tbody></table>`;
};
A.lookup = () => guard(async () => {
  const r = await api('/api/lookup', {name: S.cur, flow: {in: $('#l_in').value, out: $('#l_out').value, src: $('#l_src').value, dst: $('#l_dst').value, proto: $('#l_proto').value, port: $('#l_port').value}});
  $('#lk').innerHTML = `<div class="grid g3"><div class="card">${kpi(r.decision === 'accept' ? t('accept') : t('deny'), t('decision'), r.decision === 'accept' ? 'ok' : 'bad')}</div><div class="card">${kpi(r.rule_id ?? t('implicit'), t('matched_rule'))}</div><div class="card">${kpi(r.certain ? t('yes') : t('no'), t('certain'), r.certain ? 'ok' : 'warn')}</div></div>${r.matches.length ? `<div class="help">${t('all_matches')}: ${r.matches.map(m => tag(`#${m.id} ${m.action}${m.winner ? ' ★' : ''}`, m.winner ? 'info' : '')).join(' ')}</div>` : ''}`;
});

/* ------------------------------------------------------------ anomalies */
S.af = 'all';
VIEWS.anomalies = () => {
  const f = fw(); if (!f) return head(t('nav_anomalies'), '') + need();
  const an = S.an[S.cur];
  const ex = `<div class="row"><button class="btn pri" onclick="A.analyse()">▶ ${an ? t('rerun') : t('run_analysis')}</button>${fwSelect()}</div>`;
  if (!an) return head(t('nav_anomalies'), t('an_sub'), ex) + `<div class="card"><div class="note info">${t('an_intro')}</div></div>`;
  const conflicts = TYPES.slice(0, 3).reduce((a, x) => a + (an.counts[x] || 0), 0), subs = (an.counts.redundancy_up || 0) + (an.counts.redundancy_down || 0);
  const col = {}; an.findings.forEach(x => { [x.rule_id, x.other_id, ...(x.coverers || []), ...(x.takeover || [])].forEach(id => { if (id != null && (!col[id] || TYPES.indexOf(x.type) < TYPES.indexOf(col[id]))) col[id] = x.type; }); });
  const cells = an.rules.map((r, i) => ({color: r.status !== 'exact' ? '#8b97b1' : col[r.id] ? TYPE_COL[col[r.id]] : 'var(--ok)', title: `#${r.id} ${r.status}${col[r.id] ? ' · ' + tyName(col[r.id]) : ''}${r.hits != null ? ' · ' + r.hits + ' hits' : ''}`, label: r.id}));
  const rows = an.findings.filter(x => S.af === 'all' || x.type === S.af);
  return head(t('nav_anomalies'), t('an_sub'), ex) + `<div class="grid g4"><div class="card">${kpi(f.rules, t('rules'))}</div><div class="card">${kpi(conflicts, t('conflicts'), conflicts ? 'bad' : 'ok')}</div><div class="card">${kpi(subs, t('suboptimisations'), subs ? 'warn' : 'ok')}</div><div class="card">${kpi('<bdi>' + fmt(an.seconds, 3) + ' s</bdi>', t('exact') + ' · <bdi>' + fmt(an.pairwise_seconds, 3) + ' s</bdi> ' + t('pairwise'))}</div></div>
  <div class="grid g2"><div class="card"><h3>${t('exact_vs_pair')}</h3>${groupedBars(TYPES.map(tyName), [{name: t('exact'), color: PAL[0], values: TYPES.map(x => an.counts[x] || 0)}, {name: t('pairwise'), color: PAL[3], values: TYPES.map(x => an.pairwise_counts[x] || 0)}])}<p class="help">${t('pair_note')}</p></div>
  <div class="card"><h3>${t('policy_map')}</h3>${policyMap(cells, {cols: 16})}<div class="legend"><span><i style="background:var(--ok)"></i>${t('clean')}</span>${TYPES.map(x => `<span><i style="background:${TYPE_COL[x]}"></i>${tyName(x)}</span>`).join('')}<span><i style="background:#8b97b1"></i>${t('opaque')}</span></div></div></div>
  <div class="card"><div class="row" style="justify-content:space-between"><h3>${t('findings')} (${rows.length})</h3><select style="width:auto" onchange="S.af=this.value;render()"><option value="all">${t('f_all')}</option>${TYPES.map(x => `<option value="${x}" ${S.af === x ? 'selected' : ''}>${tyName(x)}</option>`).join('')}</select></div>
  <div class="tbl-wrap"><table><thead><tr><th>#</th><th>${t('type')}</th><th>${t('rule')}</th><th>${t('with')}</th><th>${t('region')}</th><th>${t('class')}</th></tr></thead><tbody>${rows.slice(0, 500).map(x => `<tr><td>${x.id}</td><td><span class="tag" style="border-color:${TYPE_COL[x.type]};color:${TYPE_COL[x.type]}">${tyName(x.type)}</span></td><td><b>${x.rule_id}</b> ${tag(x.action, x.action === 'accept' ? 'ok' : 'bad')}</td><td>${[x.other_id, ...(x.coverers || []), ...(x.takeover || [])].filter(v => v != null).map(v => '#' + v).join(', ') || '–'}</td><td class="mono" style="font-size:11px">${x.region ? esc(`${x.region.ingress}→${x.region.egress} | ${x.region.source} → ${x.region.destination} | ${x.region.service}`) : '–'}${x.boxes > 1 ? ` <span class="tag">+${x.boxes - 1}</span>` : ''}</td><td>${x.label ? tag(t('lab_' + x.label), x.label === 'probable_error' ? 'bad' : x.label === 'intended_exception' ? 'ok' : '') + (x.confidence === 'low' ? ' ' + tag(t('low_conf'), 'warn') : '') : x.uncertain ? tag(t('uncertain'), 'warn') : ''}</td></tr>`).join('')}</tbody></table></div></div>`;
};

/* ------------------------------------------------------------- evidence */
VIEWS.evidence = () => {
  const f = fw(); if (!f) return head(t('nav_evidence'), '') + need();
  const tab = S.tab.evidence, tabs = ['class', 'req', 'rank'], an = S.an[S.cur];
  let body = '';
  if (tab === 'class') {
    if (!an) body = `<div class="card"><div class="note info">${t('run_first')}</div><button class="btn pri" onclick="A.analyse()">${t('run_analysis')}</button></div>`;
    else {
      const cc = an.classification_counts, byr = {}; an.findings.filter(x => x.label).forEach(x => byr[x.label_rule] = (byr[x.label_rule] || 0) + 1);
      body = `<div class="grid g2"><div class="card"><h3>${t('label_dist')}</h3>${donut([{label: t('lab_probable_error'), value: cc.probable_error || 0, color: '#e5484d'}, {label: t('lab_intended_exception'), value: cc.intended_exception || 0, color: '#12a36b'}, {label: t('lab_undecided'), value: cc.undecided || 0, color: '#8b97b1'}])}</div>
      <div class="card"><h3>${t('by_rule')}</h3>${hbars([1, 2, 3, 4, 5].map(k => ({label: t('rule') + ' ' + k + ' · ' + t('t4_' + k), value: byr[k] || 0, color: k === 5 ? '#8b97b1' : PAL[k - 1]})), {left: 210})}${f.backups_ok ? '' : `<div class="note">${t('bk_skip')} (${f.backups} ${t('backups')})</div>`}${f.window_days && f.window_days < 30 ? `<div class="note">${t('short_window')}</div>` : ''}</div></div>
      <div class="card"><h3>${t('table4')}</h3><ol class="help" style="line-height:1.9"><li>${t('t4_1d')}</li><li>${t('t4_2d')}</li><li>${t('t4_3d')}</li><li>${t('t4_4d')}</li><li>${t('t4_5d')}</li></ol></div>`;
    }
  }
  if (tab === 'req') {
    const rq = S.reqs[S.cur] = S.reqs[S.cur] || [];
    body = `<div class="card"><h3>${t('req_title')}</h3><p class="help">${t('req_help')}</p><div class="tbl-wrap"><table><thead><tr><th>ID</th><th>${t('kind')}</th><th>${t('in_if')}</th><th>${t('out_if')}</th><th>${t('src')}</th><th>${t('dst')}</th><th>${t('service')}</th><th></th></tr></thead><tbody>${rq.map((r, i) => `<tr><td>${esc(r.id)}</td><td>${tag(t(r.kind), r.kind === 'must_deny' ? 'bad' : 'ok')}</td><td>${esc(r.ingress)}</td><td>${esc(r.egress)}</td><td class="mono">${esc(r.src)}</td><td class="mono">${esc(r.dst)}</td><td class="mono">${esc(r.service)}</td><td><button class="btn sm danger" onclick="A.rqDel(${i})">✕</button></td></tr>`).join('')}</tbody></table></div>
    <div class="grid g4" style="margin-top:10px"><div><label>${t('kind')}</label><select id="q_kind"><option value="must_deny">${t('must_deny')}</option><option value="must_allow">${t('must_allow')}</option></select></div><div><label>${t('in_if')}</label><input id="q_in" value="any"></div><div><label>${t('out_if')}</label><input id="q_out" value="any"></div><div><label>${t('src')}</label><input id="q_src" value="any" class="mono"></div><div><label>${t('dst')}</label><input id="q_dst" value="any" class="mono"></div><div><label>${t('service')}</label><input id="q_svc" value="tcp/22" class="mono"></div></div>
    <div class="row" style="margin-top:10px"><button class="btn" onclick="A.rqAdd()">＋ ${t('add')}</button><button class="btn pri" onclick="A.rqCheck()">✔ ${t('check_req')}</button></div><div id="rq_res" style="margin-top:12px"></div></div>`;
  }
  if (tab === 'rank') body = `<div class="card"><h3>${t('rank_title')}</h3><p class="help">${t('rank_help')}</p><div class="row"><div class="grow"><label>${t('w_risk')}: <b id="wv">${S.w}</b> &nbsp; ${t('w_use')}: <b id="wu">${(1 - S.w).toFixed(2)}</b></label><input type="range" min="0" max="1" step="0.05" value="${S.w}" oninput="S.w=+this.value;$('#wv').textContent=S.w;$('#wu').textContent=(1-S.w).toFixed(2)" onchange="A.loadRank()"></div><div><label>${t('order_by')}</label><select onchange="S.rank=this.value;A.loadRank()">${['position', 'risk', 'risk_usage', 'usage_only', 'unused_first'].map(k => `<option value="${k}" ${S.rank === k ? 'selected' : ''}>${t('ord_' + k)}</option>`).join('')}</select></div></div><div id="rank_tbl" style="margin-top:12px"></div></div>`;
  return head(t('nav_evidence'), t('ev_sub'), fwSelect()) + `<div class="tabs">${tabs.map(k => `<button class="tab ${tab === k ? 'on' : ''}" onclick="A.tab('evidence','${k}')">${t('et_' + k)}</button>`).join('')}</div>${body}`;
};
POST.evidence = () => { if (S.tab.evidence === 'rank' && fw()) A.loadRank(); };
A.rqAdd = () => { S.reqs[S.cur].push({id: 'R' + (S.reqs[S.cur].length + 1), kind: $('#q_kind').value, ingress: $('#q_in').value, egress: $('#q_out').value, src: $('#q_src').value, dst: $('#q_dst').value, service: $('#q_svc').value}); render(); };
A.rqDel = i => { S.reqs[S.cur].splice(i, 1); render(); };
A.rqCheck = () => guard(async () => {
  await api('/api/requirements', {name: S.cur, requirements: S.reqs[S.cur]}); delete S.an[S.cur]; const r = await api('/api/check_requirements', {name: S.cur});
  $('#rq_res').innerHTML = `<div class="tbl-wrap"><table><thead><tr><th>ID</th><th>${t('result')}</th><th>${t('counterexample')}</th></tr></thead><tbody>${r.results.map(x => `<tr><td>${esc(x.id)}</td><td>${x.violated === null ? tag(x.error, 'warn') : x.violated ? tag(t('violated'), 'bad') : tag(t('satisfied'), 'ok')}</td><td class="mono">${x.counterexample ? esc(JSON.stringify(x.counterexample)) : ''}</td></tr>`).join('')}</tbody></table></div>`;
});
A.loadRank = () => guard(async () => {
  const r = await api(`/api/fw/${encodeURIComponent(S.cur)}/ranking?w=${S.w}`, undefined, 'GET'); const ord = r.orders[S.rank] || r.orders.risk; const el = $('#rank_tbl');
  if (!r.items.length) { el.innerHTML = `<div class="note info">${t('no_items')}</div>`; return; }
  if (!r.has_hits) el.innerHTML = `<div class="note">${t('no_hits')}</div>`; else el.innerHTML = '';
  const bar = v => v == null ? '–' : `<div style="display:flex;gap:6px;align-items:center"><div class="bar" style="width:70px"><i style="width:${Math.round(v * 100)}%"></i></div>${fmt(v, 2)}</div>`;
  el.innerHTML += `<div class="tbl-wrap"><table><thead><tr><th>#</th><th>${t('type')}</th><th>${t('rules')}</th><th>A</th><th>B</th><th>T</th><th>R</th><th>U</th><th>P</th></tr></thead><tbody>${ord.slice(0, 200).map((i, n) => { const x = r.items[i]; return `<tr><td>${n + 1}</td><td><span class="tag" style="border-color:${TYPE_COL[x.type]};color:${TYPE_COL[x.type]}">${tyName(x.type)}</span></td><td>${x.rule_ids.map(v => '#' + v).join(' ')}</td><td>${fmt(x.A, 2)}</td><td>${fmt(x.B, 2)}</td><td>${fmt(x.T, 2)}</td><td>${bar(x.R)}</td><td>${bar(x.U)}</td><td>${bar(x.P)}</td></tr>`; }).join('')}</tbody></table></div>`;
});

/* --------------------------------------------------------------- reduce */
VIEWS.reduce = () => {
  const f = fw(); if (!f) return head(t('nav_reduce'), '') + need();
  const r = (S.res.reduce || {})[S.cur];
  let out = '';
  if (r) {
    out = `<div class="grid g4"><div class="card">${kpi(r.before, t('before'))}</div><div class="card">${kpi(r.after, t('after'), 'ok')}</div><div class="card">${kpi(pct(1 - r.after / r.before, 0), t('reduction'), 'ok')}</div><div class="card">${kpi(r.final ? t('vd_' + r.final.verdict) : '–', t('final_check'), r.final && r.final.verdict === 'equivalent' ? 'ok' : 'bad')}</div></div>
    <div class="grid g2"><div class="card"><h3>${t('before_after')}</h3>${hbars([{label: t('before'), value: r.before, color: '#8b97b1'}, {label: t('after'), value: r.after, color: '#12a36b'}], {left: 90})}<p class="help">${t('removed')}: ${r.removed} · ${t('merged')}: ${r.merged}</p>${r.z3_available ? '' : `<div class="note">${t('no_z3')}</div>`}</div>
    <div class="card"><h3>${t('status_dist')}</h3>${donut(['accepted', 'refused', 'unverified', 'disagree', 'advisory'].map((k, i) => ({label: t('st_' + k), value: r.proposals.filter(p => p.status === k).length, color: ['#12a36b', '#e5484d', '#e69a00', '#7c4dff', '#8b97b1'][i]})))}</div></div>
    <div class="card"><h3>${t('proposals')}</h3><div class="tbl-wrap"><table><thead><tr><th>#</th><th>${t('type')}</th><th>${t('rules')}</th><th>V1</th><th>V2</th><th>V3</th><th>${t('status')}</th><th>${t('reason')}</th></tr></thead><tbody>${r.proposals.map(p => `<tr><td>${p.id}</td><td>${t('pt_' + p.type)}</td><td>${p.rule_ids.map(v => '#' + v).join(' ')}</td>${['v1', 'v2'].map(k => `<td>${p[k] == null ? '–' : p[k] ? tag('✓', 'ok') : tag('✗', 'bad')}</td>`).join('')}<td>${p.v3 == null ? '–' : p.v3 === 'equivalent' ? tag('✓', 'ok') : p.v3 === 'different' ? tag('✗', 'bad') : tag(p.v3)}</td><td>${tag(t('st_' + p.status), p.status === 'accepted' ? 'ok' : p.status === 'refused' ? 'bad' : 'warn')}</td><td class="help">${esc(p.note || p.reason || '')}${p.cex ? ` <span class="mono">${esc(JSON.stringify(p.cex.flow))}</span>` : ''}</td></tr>`).join('')}</tbody></table></div></div>
    <div class="card"><h3>${t('plan')}</h3><div class="note">${t('plan_note')}</div><div class="pre" id="plan">${esc(r.plan)}</div><div class="row" style="margin-top:8px"><button class="btn" onclick="navigator.clipboard.writeText($('#plan').textContent);toast(t('copied'))">${t('copy')}</button><button class="btn" onclick="download('plan.txt',$('#plan').textContent)">${t('download')}</button><a class="btn" href="/api/fw/${encodeURIComponent(S.cur)}/export/proposals?lang=ar">⬇ ${t('proposals_docx')} (العربية)</a><a class="btn" href="/api/fw/${encodeURIComponent(S.cur)}/export/proposals?lang=en">⬇ ${t('proposals_docx')} (English)</a><button class="btn" onclick="A.pick('${esc(r.reduced_name)}');A.go('anomalies')">${t('open_reduced')}: ${esc(r.reduced_name)}</button></div></div>`;
  }
  return head(t('nav_reduce'), t('red_sub'), fwSelect()) + `<div class="card"><div class="row"><div><label>${t('flows_n')}</label><input id="rd_n" type="number" value="100000" step="10000" style="width:140px"></div><div><label>Z3</label><select id="rd_z3"><option value="1">${S.z3 ? t('yes') : t('na')}</option><option value="0">${t('no')}</option></select></div><div style="align-self:end"><button class="btn pri" onclick="A.reduce()">✂️ ${t('run_reduce')}</button></div></div><p class="help">${t('red_help')}</p></div>${out}
  <div class="card"><h3>${t('verify_two')}</h3><div class="row"><div><label>A</label>${fwSelectId('vf_a')}</div><div><label>B</label>${fwSelectId('vf_b', 1)}</div><div style="align-self:end"><button class="btn" onclick="A.verify()">${t('run_verify')}</button></div></div><div id="vf_out" style="margin-top:10px"></div></div>`;
};
const fwSelectId = (id, k = 0) => `<select id="${id}" style="width:auto;min-width:170px">${S.fws.map((f, i) => `<option ${i === (k ? Math.min(1, S.fws.length - 1) : 0) ? 'selected' : ''}>${esc(f.name)}</option>`).join('')}</select>`;
A.reduce = () => guard(async () => { const r = await runJob('/api/reduce', {name: S.cur, n_flows: +$('#rd_n').value, use_z3: $('#rd_z3').value === '1'}, t('reducing')); (S.res.reduce = S.res.reduce || {})[S.cur] = r; await refresh(); render(); });
A.verify = () => guard(async () => { const r = await runJob('/api/verify', {a: $('#vf_a').value, b: $('#vf_b').value, n_flows: 100000}, t('verifying')); $('#vf_out').innerHTML = `<div class="row">${tag(t('vd_' + r.verdict), r.verdict === 'equivalent' ? 'ok' : 'bad')} V1 ${r.v1.ok ? '✓' : '✗'} · V2 ${r.v2.ok ? '✓' : '✗'} (${r.v2.n}) · V3 ${r.v3.status}</div>${r.counterexample ? `<div class="pre">${esc(JSON.stringify(r.counterexample, null, 1))}</div>` : ''}`; });

/* ---------------------------------------------------------- experiments */
const EXPS = ['e1', 'e2', 'e3', 'e4', 'e5', 'e6'];
const inp = (id, lbl, v, extra = '') => `<div><label>${lbl}</label><input id="x_${id}" value="${v}" ${extra} style="width:130px"></div>`;
VIEWS.experiments = () => {
  const k = S.tab.exp, f = fw(), r = S.res[k];
  const needs = (k === 'e1' || k === 'e6') && !f;
  let form = '';
  if (k === 'e1') form = `<div class="row">${fwSelect()}${inp('n', t('probes'), 10000, 'type=number')}${inp('alter', t('alter'), 0, 'type=number')}<div><label>${t('device_src')}</label><select id="x_src" onchange="A.srcChange()"><option value="simulated">${t('sim_dev')}</option><option value="csv">${t('csv_dev')}</option><option value="rest">REST</option></select></div></div><div id="x_extra"></div><div class="note">${t('e1_note')}</div>`;
  if (k === 'e2') form = `<div class="row">${inp('sizes', t('sizes'), '50,100,200,500')}${inp('seeds', t('seeds'), 10, 'type=number')}${inp('enum', t('enum_seeds'), 5, 'type=number')}</div><div class="note info">${t('e2_note')}</div>`;
  if (k === 'e3') form = `<div class="row">${inp('n', t('n_rules'), 150, 'type=number')}${inp('seeds', t('seeds'), 10, 'type=number')}</div><div class="note">${t('e3_note')}</div>`;
  if (k === 'e4') form = `<div class="row">${inp('n', t('n_rules'), 60, 'type=number')}${inp('seeds', t('seeds'), 5, 'type=number')}${inp('mut', t('mutations'), 20, 'type=number')}${inp('flows', t('flows_n'), 100000, 'type=number')}</div>${S.z3 ? '' : `<div class="note">${t('no_z3')}</div>`}`;
  if (k === 'e5') form = `<div class="row">${inp('n', t('n_rules'), 150, 'type=number')}${inp('seeds', t('seeds'), 10, 'type=number')}</div>`;
  if (k === 'e6') form = `<div class="row">${fwSelect()}${inp('flows', t('flows_n'), 100000, 'type=number')}</div>`;
  return head(t('nav_experiments'), t('exp_sub')) + `<div class="tabs">${EXPS.map(x => `<button class="tab ${k === x ? 'on' : ''}" onclick="A.tab('exp','${x}')">${x.toUpperCase()} · ${t('x_' + x)}</button>`).join('')}</div>
  <div class="card"><h3>${k.toUpperCase()} — ${t('x_' + k)}</h3><p class="help">${t('xd_' + k)}</p>${needs ? need() : form + `<div class="row" style="margin-top:12px"><button class="btn pri" onclick="A.runExp('${k}')">▶ ${t('run')}</button></div>`}</div><div id="xres">${r ? renderExp(k, r) : ''}</div>`;
};
A.srcChange = () => { const s = $('#x_src').value; $('#x_extra').innerHTML = s === 'csv' ? `<div class="row" style="margin-top:8px"><a class="btn sm" href="/api/fw/${encodeURIComponent(S.cur)}/export/probes?n=10000">⬇ ${t('dl_probes')}</a></div><label>${t('answers_csv')}</label><textarea id="x_csv"></textarea>` : s === 'rest' ? `<div class="grid g4"><div><label>${t('host')}</label><input id="x_host"></div><div><label>${t('token')}</label><input id="x_token" type="password"></div></div><div class="note">${t('rest_unverified')}</div>` : ''; };
A.runExp = k => guard(async () => {
  const v = id => $('#x_' + id)?.value; let p = {};
  if (k === 'e1') { p = {name: S.cur, n: +v('n'), alter: +v('alter'), source: v('src'), answers_csv: v('csv'), rest: v('host') ? {host: v('host'), token: v('token')} : undefined}; }
  if (k === 'e2') p = {sizes: v('sizes').split(',').map(Number), seeds: +v('seeds'), enum_seeds: +v('enum')};
  if (k === 'e3' || k === 'e5') p = {n_rules: +v('n'), seeds: +v('seeds')};
  if (k === 'e4') p = {n_rules: +v('n'), seeds: +v('seeds'), mutations: +v('mut'), n_flows: +v('flows'), use_z3: S.z3};
  if (k === 'e6') p = {name: S.cur, n_flows: +v('flows'), use_z3: S.z3};
  S.res[k] = await runJob('/api/experiment', {id: k, params: p}, k.toUpperCase()); S.res[k]._fw = S.cur; render();
});
function renderExp(k, r) {
  if (k === 'e1') { const d = r.decision; return `<div class="card"><h3>${t('results')}</h3>${r.note ? `<div class="note">${esc(r.note)}</div>` : ''}<div class="grid g4">${kpi(r.n, t('probes'))}${kpi(pct(d.rate, 3), t('agreement'), d.meets_99 ? 'ok' : d.meets_98 ? 'warn' : 'bad')}${kpi(`[${pct(d.ci[0], 2)}, ${pct(d.ci[1], 2)}]`, t('ci95'))}${kpi(`${r.rules_probed}/${r.rules_total}`, t('rules_probed'))}</div><div class="row" style="margin-top:10px">${tag('≥98%: ' + (d.meets_98 ? '✓' : '✗'), d.meets_98 ? 'ok' : 'bad')}${tag('≥99%: ' + (d.meets_99 ? '✓' : '✗'), d.meets_99 ? 'ok' : 'bad')}${tag(t('uncertain') + ': ' + r.n_uncertain)}</div></div>
    <div class="grid g2"><div class="card"><h3>${t('per_rule')}</h3>${histogram(r.per_rule.map(x => x.rate), {bins: 10})}</div><div class="card"><h3>${t('mismatches')}</h3>${r.mismatches.length ? `<div class="tbl-wrap"><table><thead><tr><th>${t('flow')}</th><th>${t('model')}</th><th>${t('device')}</th></tr></thead><tbody>${r.mismatches.map(m => `<tr><td class="mono">${esc(JSON.stringify(m.flow))}</td><td>#${m.model_id} ${m.model_accept ? '✓' : '✗'}</td><td>#${m.device_id} ${m.device_accept ? '✓' : '✗'}</td></tr>`).join('')}</tbody></table></div>` : `<div class="note info">${t('none')}</div>`}</div></div>`; }
  if (k === 'e2') return `<div class="grid g2"><div class="card"><h3>${t('time_chart')}</h3>${lineChart(r.rows.map(x => x.n_rules), [{name: t('exact'), values: r.rows.map(x => x.t_exact_mean), color: PAL[0]}, {name: t('pairwise'), values: r.rows.map(x => x.t_pair_mean), color: PAL[3]}], {unit: ' s'})}</div><div class="card"><h3>${t('recall_pair')}</h3>${groupedBars(r.rows.map(x => x.n_rules), [{name: t('recall'), color: PAL[3], values: r.rows.map(x => x.pair_recall.reduce((a, b) => a + b, 0) / x.pair_recall.length)}, {name: t('precision'), color: PAL[2], values: r.rows.map(x => x.pair_precision.reduce((a, b) => a + b, 0) / x.pair_precision.length)}], {max: 1})}</div></div>
    <div class="card"><h3>${t('enum_check')}</h3><div class="row">${tag(r.enumeration_agree ? t('agree') : t('disagree'), r.enumeration_agree ? 'ok' : 'bad')}<span class="help">${r.enumeration.map(e => `${e.exact}/${e.truth}`).join(' · ')}</span></div></div>
    <div class="card"><h3>${t('details')}</h3><div class="tbl-wrap"><table><thead><tr><th>n</th><th>${t('seeds')}</th><th>${t('exact')} s</th><th>${t('pairwise')} s</th><th>${t('recall')}</th><th>Wilcoxon p</th><th>${t('boot_ci')}</th></tr></thead><tbody>${r.rows.map(x => `<tr><td>${x.n_rules}</td><td>${x.seeds}</td><td>${fmt(x.t_exact_mean, 3)}</td><td>${fmt(x.t_pair_mean, 3)}</td><td>${fmt(x.pair_recall.reduce((a, b) => a + b, 0) / x.pair_recall.length, 3)}</td><td>${fmt(x.recall_vs_exact.p_exact, 4)}</td><td>[${fmt(x.recall_vs_exact.boot_lo, 3)}, ${fmt(x.recall_vs_exact.boot_hi, 3)}]</td></tr>`).join('')}</tbody></table></div></div>`;
  if (k === 'e3') { const m = r.methods, ks = ['table4', 'all_error', 'comment_only']; return `<div class="card"><h3>${t('results')}</h3><div class="note info">${t('reference')}: ${esc(r.reference)}</div>${groupedBars([t('precision'), t('recall'), t('coverage'), t('accuracy')], ks.map((x, i) => ({name: t('m_' + x), color: PAL[i === 0 ? 0 : i + 1], values: [m[x].precision, m[x].recall, m[x].coverage, m[x].accuracy]})), {max: 1})}</div><div class="card"><div class="tbl-wrap"><table><thead><tr><th></th><th>TP</th><th>FP</th><th>FN</th><th>TN</th><th>${t('precision')} (CI)</th><th>${t('recall')} (CI)</th></tr></thead><tbody>${ks.map(x => `<tr><td><b>${t('m_' + x)}</b></td><td>${m[x].tp}</td><td>${m[x].fp}</td><td>${m[x].fn}</td><td>${m[x].tn}</td><td>${pct(m[x].precision)} [${pct(m[x].precision_ci[0], 0)}–${pct(m[x].precision_ci[1], 0)}]</td><td>${pct(m[x].recall)} [${pct(m[x].recall_ci[0], 0)}–${pct(m[x].recall_ci[1], 0)}]</td></tr>`).join('')}</tbody></table></div></div>`; }
  if (k === 'e4') return `<div class="grid g2"><div class="card"><h3>${t('reduction_runs')}</h3>${groupedBars(r.runs.map(x => x.seed), [{name: t('before'), color: '#8b97b1', values: r.runs.map(x => x.before)}, {name: t('after'), color: PAL[2], values: r.runs.map(x => x.after)}])}<p class="help">${t('reduction')}: ${pct(r.reduction_mean)} · ${r.runs.map(x => t('vd_' + x.final)).join(', ')}</p></div><div class="card"><h3>${t('fault_inj')}</h3><div class="tbl-wrap"><table><thead><tr><th>${t('mutation')}</th><th>n</th><th>V1</th><th>V2</th><th>V3</th><th>${t('any')}</th><th>${t('equiv_mut')}</th></tr></thead><tbody>${Object.entries(r.mutations).map(([k2, d]) => `<tr><td>${t('mu_' + k2)}</td><td>${d.n}</td><td>${d.v1}</td><td>${d.v2}</td><td>${r.z3_available ? d.v3 : '–'}</td><td><b>${d.any}</b></td><td>${d.equivalent_mutants}</td></tr>`).join('')}</tbody></table></div></div></div>`;
  if (k === 'e5') { const pk = r.precision_at_k, ms = ['position', 'risk', 'unused_first', 'usage_only', 'risk_usage']; return `<div class="card"><h3>${t('prec_at_k')}</h3>${groupedBars(['@10', '@20'], ms.map((x, i) => ({name: t('ord_' + x), color: PAL[i], values: [pk[x]['10'].mean, pk[x]['20'].mean]})), {max: 1})}</div><div class="card"><h3>${t('sensitivity')}</h3><div class="tbl-wrap"><table><thead><tr><th>${t('variant')}</th><th>${t('changed')}</th></tr></thead><tbody>${Object.entries(r.sensitivity).map(([n, d]) => `<tr><td>${esc(n)}</td><td>${d.changed}/${d.of} (${pct(d.share, 1)})</td></tr>`).join('')}</tbody></table></div></div>`; }
  if (k === 'e6') return `<div class="card"><h3>${esc(r.name)}</h3><div class="grid g4">${kpi(r.rules, t('rules'))}${kpi(r.opaque, t('opaque'))}${kpi(r.zero_hit, t('zero_hit_rules'))}${kpi(`${r.reduction.before}→${r.reduction.after}`, t('reduction'), 'ok')}</div></div><div class="grid g2"><div class="card"><h3>${t('findings')}</h3>${hbars(TYPES.map(x => ({label: tyName(x), value: r.anomalies[x] || 0, color: TYPE_COL[x]})))}</div><div class="card"><h3>${t('label_dist')}</h3>${donut(Object.entries(r.classification).map(([k2, v]) => ({label: t('lab_' + k2), value: v, color: k2 === 'probable_error' ? '#e5484d' : k2 === 'intended_exception' ? '#12a36b' : '#8b97b1'})))}</div></div>`;
  return '';
}

/* --------------------------------------------------------------- report */
function reportSections() {
  const s = [], f = fw();
  s.push({title: t('workspace'), table: {head: [t('name'), t('rules'), t('opaque'), t('backups'), t('hit_rows')], rows: S.fws.map(x => [x.name, x.rules, x.opaque, x.backups, x.hits])}});
  Object.entries(S.an).forEach(([n, a]) => s.push({title: `${t('nav_anomalies')} — ${n}`, table: {head: [t('type'), t('exact'), t('pairwise')], rows: TYPES.map(x => [tyName(x), a.counts[x] || 0, a.pairwise_counts[x] || 0])}, text: `${t('class')}: ` + Object.entries(a.classification_counts).map(([k, v]) => t('lab_' + k) + '=' + v).join(', ')}));
  Object.entries(S.res.reduce || {}).forEach(([n, r]) => s.push({title: `${t('nav_reduce')} — ${n}`, text: `${r.before} → ${r.after} (${pct(1 - r.after / r.before, 0)}) · ${t('final_check')}: ${r.final ? t('vd_' + r.final.verdict) : '–'}`}));
  const e = S.res;
  if (e.e1) s.push({title: 'E1', text: `${e.e1.n} ${t('probes')}: ${pct(e.e1.decision.rate, 3)} CI [${pct(e.e1.decision.ci[0], 2)}, ${pct(e.e1.decision.ci[1], 2)}]. ${e.e1.note || ''}`});
  if (e.e2) s.push({title: 'E2', table: {head: ['n', t('exact') + ' s', t('pairwise') + ' s', t('recall')], rows: e.e2.rows.map(x => [x.n_rules, fmt(x.t_exact_mean, 3), fmt(x.t_pair_mean, 3), fmt(x.pair_recall.reduce((a, b) => a + b, 0) / x.pair_recall.length, 3)])}, text: `${t('enum_check')}: ${e.e2.enumeration_agree ? t('agree') : t('disagree')}`});
  if (e.e3) s.push({title: 'E3 (' + e.e3.reference + ')', table: {head: ['', t('precision'), t('recall'), t('coverage')], rows: Object.entries(e.e3.methods).map(([k, m]) => [t('m_' + k), pct(m.precision), pct(m.recall), pct(m.coverage)])}});
  if (e.e4) s.push({title: 'E4', text: `${t('reduction')}: ${pct(e.e4.reduction_mean)}`, table: {head: [t('mutation'), 'n', t('any')], rows: Object.entries(e.e4.mutations).map(([k, d]) => [t('mu_' + k), d.n, d.any])}});
  if (e.e5) s.push({title: 'E5', table: {head: [t('order_by'), '@10', '@20'], rows: Object.entries(e.e5.precision_at_k).map(([k, d]) => [t('ord_' + k), fmt(d['10'].mean, 3), fmt(d['20'].mean, 3)])}});
  if (e.e6) s.push({title: 'E6 — ' + e.e6.name, text: JSON.stringify(e.e6.anomalies) + ' / ' + JSON.stringify(e.e6.classification)});
  s.push({title: t('limits'), text: t('limits_text')});
  return s;
}
VIEWS.report = () => { const s = reportSections(); return head(t('nav_report'), t('rep_sub'), `<button class="btn pri" onclick="A.report()">⬇ ${t('download_report')}</button>`) + s.map(x => `<div class="card"><h3>${esc(x.title)}</h3>${x.text ? `<p>${esc(x.text)}</p>` : ''}${x.table ? `<div class="tbl-wrap"><table><thead><tr>${x.table.head.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${x.table.rows.map(r => `<tr>${r.map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>` : ''}</div>`).join(''); };
A.report = () => guard(async () => { const r = await fetch('/api/report', {method: 'POST', body: JSON.stringify({title: 'FWReduce — ' + new Date().toLocaleString(), sections: reportSections()})}); download('fwreduce-report.html', await r.text(), 'text/html'); });

/* ------------------------------------------------------------- settings */
VIEWS.settings = () => head(t('nav_settings'), '') + `<div class="grid g2"><div class="card"><h3>${t('language')}</h3><div class="row"><button class="btn ${S.lang === 'ar' ? 'pri' : ''}" onclick="S.lang='ar';render()">العربية</button><button class="btn ${S.lang === 'en' ? 'pri' : ''}" onclick="S.lang='en';render()">English</button></div><h3 style="margin-top:16px">${t('theme')}</h3><div class="row"><button class="btn ${S.theme === 'light' ? 'pri' : ''}" onclick="S.theme='light';render()">☀️ ${t('light')}</button><button class="btn ${S.theme === 'dark' ? 'pri' : ''}" onclick="S.theme='dark';render()">🌙 ${t('dark')}</button></div></div>
<div class="card"><h3>${t('engine')}</h3><p>Z3: ${S.z3 ? tag(t('available'), 'ok') : tag(t('unavailable'), 'warn')}</p><p class="help">${t('z3_help')}</p></div></div><div class="card"><h3>${t('limits')}</h3><p>${t('limits_text')}</p></div>`;

/* ----------------------------------------------------------------- init */
(async function init() { applyLook(); try { await refresh(); } catch (e) {} render(); })();
