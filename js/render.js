// CVIEM - KPIs, brief, filter scope, threat log, priority queue, statistics.
'use strict';

/* =====================================================================
   Rendering
   ===================================================================== */
let pending = false;
function schedule() { if (!pending) { pending = true; requestAnimationFrame(() => { pending = false; render(); }); } }

// Live re-renders replace DOM nodes; put keyboard focus back on the same item afterwards.
function keepFocus(box, sel, paint) {
  const a = document.activeElement;
  const id = a && box.contains(a) && a.dataset ? a.dataset.id : null;
  paint();
  if (id) { const n = box.querySelector(`${sel}[data-id="${id}"]`); if (n) n.focus({ preventScroll:true }); }
}
function scoreCell(s) {
  return `<span class="score num" style="--c:${TIER_COLOR[tier(s)]}"><b>${s}</b><span class="bar"><i style="width:${s}%"></i></span></span>`;
}
function sevBadge(t) { return `<span class="sev ${t}">${t[0].toUpperCase()+t.slice(1)}</span>`; }
function actionLabel(e) {
  if (e.dropped) return '<span class="act">Dropped (blocklist)</span>';
  return `<span class="act ${e.action}">${e.action[0].toUpperCase()+e.action.slice(1)}</span>`;
}

function render() {
  const all = state.events;
  const now = Date.now();

  // KPIs (within the selected time window)
  const win = state.f.win;
  const inWin = win ? all.filter(e => now - e.ts <= win) : all;
  const lastMin = all.filter(e => now - e.ts < 60000).length;
  const n = inWin.length;
  const nCrit = inWin.filter(e => e.tier === 'critical').length;
  const nThrough = inWin.filter(e => e.action === 'allowed').length;
  const nBlockedEv = inWin.filter(e => e.action === 'blocked').length;
  const srcs = new Set(inWin.map(e => e.ip));
  const nBlockedIps = [...srcs].filter(ip => state.blocked.has(ip)).length;
  setNum('kTotal', n);
  $('#kRate').textContent = `${pct(nBlockedEv, n)}% blocked · ${pct(nThrough, n)}% got through`;
  setPct('kCrit', nCrit, n, 'events');
  setPct('kBlocked', nBlockedIps, srcs.size, 'attacker IPs', true);
  setNum('hudRate', lastMin);
  renderThreatLevel(now);
  renderBrief(now);

  renderScope();
  const view = viewEvents();
  renderMap(view);
  renderTable(view);
  renderQueue();
  renderSpark();
  renderCountries(view);
  renderOwasp(view);
  renderCves(view);
  state.lastSeenId = state.seq;
}

function renderTable(view) {
  let rows = state.f.ip ? view.filter(e => e.ip === state.f.ip) : view.slice();
  if (state.f.sort === 'score') rows.sort((a,b) => b.score - a.score || b.ts - a.ts);
  else rows.sort((a,b) => b.ts - a.ts);
  const total = rows.length;
  rows = rows.slice(0, 300);
  $('#logCount').textContent = `${total.toLocaleString()} of ${state.events.length.toLocaleString()} events${total > 300 ? ' · showing top 300' : ''}`;
  $('#ipChip').innerHTML = state.f.ip ? `<span class="chip">IP ${esc(state.f.ip)} <button aria-label="Hapus filter IP" id="clearIp">&times;</button></span>` : '';
  if (!rows.length) {
    const why = !state.events.length ? 'Menunggu event masuk…'
      : 'Tidak ada event yang cocok dengan filter ini.' + (state.f.important ? '<br><button class="btn" id="showAll">Tampilkan semua skor</button>' : '<br><button class="btn" id="resetFromEmpty">Reset filter</button>');
    $('#rows').innerHTML = `<tr><td colspan="10" class="empty">${why}</td></tr>`;
    return;
  }
  keepFocus($('#rows'), 'tr', () => $('#rows').innerHTML = rows.map(e => `
    <tr data-id="${e.id}" tabindex="0" aria-label="${esc(`${e.tier} ${e.score}: ${e.name} dari ${e.ip}`)}" class="${e.id > state.lastSeenId ? 'new' : ''} ${state.selected === e.id ? 'sel' : ''}">
      <td class="num muted">${hms(e.ts)}</td>
      <td>${scoreCell(e.score)} ${sevBadge(e.tier)}</td>
      <td class="mono">${esc(e.ip)}</td>
      <td data-tip="${esc([e.city, e.country].filter(Boolean).join(', '))}">${esc(e.cc || e.country)}</td>
      <td class="threat">${esc(e.name)}</td>
      <td>${e.cve ? `<span class="mono">${esc(e.cve)}</span>${e.kev ? ' <span class="tag kev" data-tip="On CISA Known Exploited Vulnerabilities list">KEV</span>' : ''}` : '<span class="muted">-</span>'}</td>
      <td>${e.owasp ? `<span class="tag" data-tip="${esc(OWASP[e.owasp].name)}">${e.owasp}</span>` : '<span class="muted">-</span>'}</td>
      <td>${e.tech ? `<span class="tag" data-tip="${esc(ATTACK[e.tech.split('.')[0]] || '')}">${esc(e.tech)}</span>` : '<span class="muted">-</span>'}</td>
      <td>${actionLabel(e)}</td>
      <td><span class="open-cue" aria-hidden="true">Detail &rsaquo;</span></td>
    </tr>`).join(''));
}

const groupKey = e => `${e.name}|${e.ip}`;
function renderQueue() {
  const groups = new Map();
  for (const e of state.events) {
    if (e.score < IMPORTANT) continue;
    const k = groupKey(e);
    if (state.acked.has(k)) continue;
    const g = groups.get(k) || { k, n:0, max:0, last:null };
    g.n++; g.max = Math.max(g.max, e.score);
    if (!g.last || e.ts >= g.last.ts) g.last = e;
    groups.set(k, g);
  }
  const top = [...groups.values()].sort((a,b) => b.max - a.max || b.last.ts - a.last.ts).slice(0, 8);
  const fb = $('#briefBtn');
  fb.disabled = !top.length;
  fb.innerHTML = top.length ? 'Show me what to fix first <kbd>F</kbd>' : 'Antrian kosong';
  if (!top.length) { $('#queue').innerHTML = '<li style="--c:var(--good);cursor:default">Tidak ada ancaman penting yang menunggu. Antrian bersih.</li>'; return; }
  keepFocus($('#queue'), 'li', () => $('#queue').innerHTML = top.map(g => {
    const e = g.last;
    return `<li data-id="${e.id}" tabindex="0" style="--c:${TIER_COLOR[tier(g.max)]}">
      <div class="q1"><b>${esc(e.name)}</b><span class="num" style="font-weight:700">${g.max}</span></div>
      <div class="q2"><span class="mono">${esc(e.ip)}</span><span>· ${esc(e.cc || e.country)}</span>
        ${e.cve ? `<span class="tag">${esc(e.cve)}</span>` : ''}${e.kev ? '<span class="tag kev">KEV</span>' : ''}${e.owasp ? `<span class="tag">${e.owasp}</span>` : ''}
        <span style="margin-left:auto">${g.n}× · ${hms(e.ts)}</span></div>
    </li>`;
  }).join(''));
}

function renderSpark() {
  const N = 30, now = Date.now(), minute = 60000;
  const end = Math.floor(now / minute) * minute + minute;
  const buckets = Array.from({length:N}, (_,i) => ({ t: end - (N-i)*minute, imp:0, oth:0 }));
  for (const e of state.events) {
    const i = N - Math.ceil((end - e.ts) / minute);
    if (i >= 0 && i < N) (e.score >= IMPORTANT ? buckets[i].imp++ : buckets[i].oth++);
  }
  const max = Math.max(4, ...buckets.map(b => b.imp + b.oth));
  const W = 300, H = 96, top = 12, bw = W / N, h = H - top - 2;
  let svg = `<line x1="0" x2="${W}" y1="${H-1}" y2="${H-1}" stroke="var(--axis)" stroke-width="1"/>
             <line x1="0" x2="${W}" y1="${top}" y2="${top}" stroke="var(--grid)" stroke-width="1" stroke-dasharray="2 3"/>
             <text x="${W}" y="9" text-anchor="end" fill="var(--muted)" font-size="9">${max}/min</text>`;
  buckets.forEach((b, i) => {
    const x = i*bw + 1, w = bw - 2;
    const ho = b.oth / max * h, hi = b.imp / max * h;
    const yo = H - 1 - ho, yi = yo - hi - (ho && hi ? 2 : 0);
    const d = new Date(b.t);
    const tip = `${pad(d.getHours())}:${pad(d.getMinutes())} — ${b.imp + b.oth} events, ${b.imp} important`;
    if (ho) svg += `<rect x="${x}" y="${yo}" width="${w}" height="${ho}" rx="1.5" fill="var(--other)"/>`;
    if (hi) svg += `<rect x="${x}" y="${yi}" width="${w}" height="${hi}" rx="1.5" fill="var(--high)"/>`;
    svg += `<rect x="${i*bw}" y="0" width="${bw}" height="${H}" fill="transparent" data-tip="${tip}"/>`;
  });
  $('#spark').innerHTML = svg;
}

// Keyed bar list: rows are reused so widths animate instead of being redrawn.
function updateBars(box, rows, fmtTip, dataFor, total) {
  if (!rows.length) { box.innerHTML = '<div class="muted bars-empty" style="font-size:12.5px">No events in view.</div>'; return; }
  box.querySelector('.bars-empty')?.remove();
  const max = rows[0][1];
  const existing = new Map([...box.children].map(c => [c.dataset.key, c]));
  rows.forEach(([label, v, extra], i) => {
    let el = existing.get(label);
    const fresh = !el;
    if (fresh) {
      el = document.createElement('div');
      el.className = 'bar-row'; el.dataset.key = label; el.style.cursor = 'pointer';
      el.tabIndex = 0; el.setAttribute('role', 'button');
      Object.assign(el.dataset, dataFor(label));
      el.innerHTML = '<span class="lbl"></span><span class="trk"><i style="width:0"></i></span><span class="v num"></span>';
      el.querySelector('.lbl').textContent = label;
    }
    existing.delete(label);
    el.dataset.tip = fmtTip(label, v, extra);
    el.querySelector('.v').textContent = total ? `${pct(v, total)}%` : v;
    if (box.children[i] !== el) box.insertBefore(el, box.children[i] || null);
    const bar = el.querySelector('i'), w = Math.max(1, v / max * 100) + '%';
    fresh ? requestAnimationFrame(() => { bar.style.width = w; }) : (bar.style.width = w);
  });
  existing.forEach(el => el.remove());
}

const pct = (part, whole) => whole ? Math.round(part / whole * 100) : 0;
const DEFAULT_WIN = 1800000;
// Tells the user exactly what the map, log and charts are showing (visibility + mapping).
function renderScope() {
  const f = state.f, parts = [];
  parts.push(f.important ? '<b>skor &ge; 70</b>' : 'semua skor');
  if (f.cat !== 'all') parts.push(`<b>${esc($('#cat').selectedOptions[0].text)}</b>`);
  if (f.q.trim()) parts.push(`kata kunci <b>“${esc(f.q.trim())}”</b>`);
  parts.push(f.win ? `<b>${f.win / 60000} menit terakhir</b>` : 'semua waktu');
  $('#scopeTxt').innerHTML = `Filter berlaku untuk peta, threat log, dan grafik. Sekarang menampilkan: ${parts.join(' · ')}`;
  $('#resetFilters').hidden = f.important && f.cat === 'all' && !f.q.trim() && f.win === DEFAULT_WIN;
}
function resetFilters() {
  Object.assign(state.f, { q:'', important:true, cat:'all', win:DEFAULT_WIN, ip:null });
  $('#q').value = ''; $('#imp').checked = true; $('#impWrap').classList.add('on'); $('#cat').value = 'all'; $('#win').value = String(DEFAULT_WIN);
  lastBrief = 0; schedule();
}
function flashViewbar() { const v = $('#viewbar'); v.classList.add('flash'); setTimeout(() => v.classList.remove('flash'), 700); }
// Percentage tile: big "12%", a fill bar, and the raw count underneath.
function setPct(id, part, whole, unit, bump) {
  setNum(id, pct(part, whole), bump, '%');
  $('#' + id + 'Bar').style.width = (whole ? part / whole * 100 : 0) + '%';
  $('#' + id + 'Hint').textContent = `${part.toLocaleString()} of ${whole.toLocaleString()} ${unit}`;
}
function setNum(id, v, bump, suffix = '') {
  const el = $('#' + id);
  const from = +(el.dataset.v || 0);
  if (from === v) return;
  el.dataset.v = v;
  if (bump && v > from) { const k = el.closest('.kpi'); if (k) { k.classList.add('bump'); clearTimeout(k._b); k._b = setTimeout(() => k.classList.remove('bump'), 700); } }
  cancelAnimationFrame(el._raf);
  if (motionOff()) { el.textContent = v.toLocaleString() + suffix; return; }
  const t0 = performance.now(), d = 450;
  const step = () => {
    const p = Math.max(0, Math.min(1, (performance.now() - t0) / d)), k = 1 - Math.pow(1 - p, 3);
    el.textContent = Math.round(from + (v - from) * k).toLocaleString() + suffix;
    if (p < 1) el._raf = requestAnimationFrame(step);
  };
  el._raf = requestAnimationFrame(step);
}

function renderThreatLevel(now) {
  let n = 0, crit = 0, imp = 0, through = 0;
  for (const e of state.events) {
    if (now - e.ts > 300000) continue;
    n++; if (e.tier === 'critical') crit++;
    if (e.score >= IMPORTANT) { imp++; if (e.action === 'allowed') through++; }
  }
  const d = Math.max(n, 20);
  const v = Math.min(100, Math.round(crit / d * 300 + imp / d * 60 + through / d * 150));
  const [label, color] = v >= 75 ? ['Severe', 'var(--crit)'] : v >= 50 ? ['High', 'var(--high)'] : v >= 25 ? ['Elevated', 'var(--med)'] : ['Guarded', 'var(--good)'];
  const g = $('#gVal'); g.style.strokeDashoffset = 100 - v; g.style.stroke = color;
  $('#tlLabel').textContent = label;
  $('#tlHint').textContent = `index ${v} / 100 · last 5 min`;
}

let lastBrief = 0;
function renderBrief(now, force) {
  if (!force && now - lastBrief < 2500) return;
  lastBrief = now;
  const recent = state.events.filter(e => now - e.ts <= 300000);
  const imp = recent.filter(e => e.score >= IMPORTANT);
  const crit = recent.filter(e => e.tier === 'critical');
  const through = imp.filter(e => e.action === 'allowed' && !state.acked.has(groupKey(e)));
  const top = (arr, f) => { const m = new Map(); arr.forEach(e => { const k = f(e); if (k) m.set(k, (m.get(k) || 0) + 1); }); return [...m].sort((a, b) => b[1] - a[1])[0]; };
  let html, color, ico;
  if (!recent.length) {
    html = 'Tidak ada serangan dalam 5 menit terakhir. Aman.'; color = 'var(--good)'; ico = '&#10003;';
  } else {
    // One sentence: what needs action right now.
    const threat = top(through.length ? through : crit.length ? crit : imp, e => e.name);
    const t = threat ? ` ${through.length ? 'Paling sering lolos' : 'Paling sering muncul'}: <b>${esc(threat[0])}</b>.` : '';
    if (through.length) html = `<b>${through.length} serangan penting lolos</b> dari pertahanan dalam 5 menit terakhir dan belum ditangani, cek itu dulu.${t}`;
    else if (crit.length) html = `<b>${crit.length} serangan critical</b> dalam 5 menit terakhir, semuanya tertahan.${t}`;
    else if (imp.length) html = `Tidak ada yang critical, <b>${imp.length} serangan penting</b> sedang dipantau.`;
    else html = 'Hanya noise latar dalam 5 menit terakhir. Aman.';
    color = through.length ? 'var(--crit)' : crit.length ? 'var(--high)' : imp.length ? 'var(--med)' : 'var(--good)';
    ico = through.length || crit.length ? '!' : '&#10003;';
  }
  $('#brief').style.setProperty('--bc', color);
  $('#briefIco').innerHTML = ico;
  $('#briefTxt').innerHTML = html;
}

function plainSummary(e) {
  const where = [e.city, e.country].filter(Boolean).join(', ') || 'lokasi tidak diketahui';
  const who = `Penyerang dari <b>${esc(where)}</b> (${esc(e.ip)})`;
  let what;
  if (e.cve) what = `mencoba masuk lewat <b>${esc(e.name)}</b>, bug software ${e.cvss >= 9 ? 'critical' : 'serius'} yang sudah dikenal (${esc(e.cve)}).`;
  else if (e.tech === 'T1110') what = `mencoba <b>menebak password</b> (${esc(e.name.toLowerCase())}).`;
  else if (e.tech === 'T1595') what = `sedang <b>memindai</b> sistem kamu untuk mencari celah (${esc(e.name.toLowerCase())}).`;
  else what = `mencoba <b>${esc(e.name.toLowerCase())}</b> ke aplikasi web kamu.`;
  const kev = e.kev ? ' Bug ini sedang dipakai penjahat dalam serangan nyata.' : '';
  const out = e.action === 'allowed' ? ' <b style="color:#f2a9a9">Serangan ini TIDAK diblokir</b>, anggap target mungkin sudah disusupi.'
    : e.action === 'blocked' ? ' Pertahanan kamu sudah <b>memblokirnya</b>. Tetap pastikan target sudah di-patch.'
    : ' Serangan ini <b>terdeteksi tapi tidak diblokir</b>.';
  return `${who} ${what}${kev}${out}`;
}
function renderCountries(view) {
  const m = new Map();
  for (const e of view) { const r = m.get(e.country) || [e.country, 0, 0]; r[1]++; if (e.score >= IMPORTANT) r[2]++; m.set(e.country, r); }
  const rows = [...m.values()].sort((a,b) => b[1]-a[1]).slice(0, 8);
  $('#ctyNote').textContent = `${new Set(view.map(e => e.ip)).size} IP sumber dari ${m.size} negara · ${state.f.important ? 'event penting saja' : 'semua event'}. Klik bar untuk filter.`;
  const total = view.length;
  updateBars($('#countries'), rows, (l, v, imp) => `${l}: ${pct(v, total)}% of attacks (${v} of ${total}), ${imp} important. Click to filter.`, l => ({ country:l }), total);
}
function renderOwasp(view) {
  const counts = {}; for (const k in OWASP) counts[k] = 0;
  for (const e of view) if (e.owasp) counts[e.owasp]++;
  const rows = Object.keys(OWASP).map(k => [`${k} ${OWASP[k].name}`, counts[k]]).filter(r => r[1] > 0).sort((a,b) => b[1]-a[1]);
  const total = rows.reduce((s, r) => s + r[1], 0);
  updateBars($('#owasp'), rows, (l, v) => `${l}: ${pct(v, total)}% of web-app attacks (${v} of ${total}). Click to filter.`, l => ({ q:l.slice(0, 3) }), total);
}
function renderCves(view) {
  const m = new Map();
  for (const e of view) if (e.cve) { const r = m.get(e.cve) || { cve:e.cve, name:e.name, cvss:e.cvss, kev:e.kev, n:0 }; r.n++; m.set(e.cve, r); }
  const rows = [...m.values()].sort((a,b) => (b.cvss||0)-(a.cvss||0) || b.n-a.n).slice(0, 8);
  $('#cves').innerHTML = rows.length ? rows.map(r => `
    <div class="cve-row" data-q="${esc(r.cve)}" tabindex="0" role="button">
      <span class="mono">${esc(r.cve)}</span>
      <span class="nm">${esc(r.name)}</span>
      <span>${r.cvss != null ? `<span class="tag num" data-tip="CVSS base score">${r.cvss.toFixed(1)}</span>` : ''} ${r.kev ? '<span class="tag kev">KEV</span>' : ''} <span class="num muted">${r.n}×</span></span>
    </div>`).join('') : '<div class="muted" style="font-size:12.5px">No CVE-linked events in view.</div>';
}
