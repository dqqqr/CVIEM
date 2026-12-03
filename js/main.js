// CVIEM - event listeners, dialogs, settings, keyboard shortcuts, boot. Load this file last.
'use strict';

/* =====================================================================
   Wiring
   ===================================================================== */
$('#rows').addEventListener('click', ev => { const tr = ev.target.closest('tr[data-id]'); if (tr) openDrawer(tr.dataset.id); });
$('#queue').addEventListener('click', ev => { const li = ev.target.closest('li[data-id]'); if (li) openDrawer(li.dataset.id); });
$('#scrim').addEventListener('click', closeDrawer);
document.addEventListener('keydown', ev => {
  if (ev.key === 'Escape' && state.selected && !document.querySelector('dialog[open]')) { closeDrawer(); return; }
  const t = ev.target;
  if ((ev.key === 'Enter' || ev.key === ' ') && t.matches && t.matches('tr[data-id],li[data-id],.bar-row,.cve-row')) { ev.preventDefault(); t.click(); return; }
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable;
  if (typing || ev.ctrlKey || ev.metaKey || ev.altKey || document.querySelector('dialog[open]')) return;
  if (ev.key === '/') { ev.preventDefault(); $('#q').focus(); }
  else if (ev.key === '?') { ev.preventDefault(); help.showModal(); }
  else if ((ev.key === 'f' || ev.key === 'F') && !state.selected) { ev.preventDefault(); $('#briefBtn').click(); }
});

document.addEventListener('click', ev => {
  // Resolve clicks on icons/children inside a button to the button itself
  const t = ev.target.closest('button[id]') || ev.target;
  if (t.id === 'closeDrawer') return closeDrawer();
  if (t.id === 'clearIp') { state.f.ip = null; return schedule(); }
  if (t.id === 'showAll') { state.f.important = false; $('#imp').checked = false; $('#impWrap').classList.remove('on'); flashViewbar(); return schedule(); }
  if (t.id === 'resetFromEmpty' || t.id === 'resetFilters') { resetFilters(); flashViewbar(); return; }
  if (t.classList.contains('js-filter-ip')) { setIpFilter(t.dataset.ip); map && map.closePopup(); return; }
  const selEv = state.selected ? state.byId.get(state.selected) : null;
  if (/^(blockIp|ackBtn|ipLogs)$/.test(t.id) && !selEv) return closeDrawer();
  if (t.id === 'blockIp') {
    const e = selEv, ip = e.ip;
    if (state.blocked.has(ip)) {
      state.blocked.delete(ip);
      actionToast(`${ip} unblocked`, 'New events from this IP are no longer marked Dropped.', () => { state.blocked.add(ip); refreshDrawer(); schedule(); });
    } else {
      state.blocked.add(ip);
      actionToast(`${ip} blocked`, 'New events from this IP will be marked Dropped (blocklist).', () => { state.blocked.delete(ip); refreshDrawer(); schedule(); });
    }
    openDrawer(e.id, true); return;
  }
  if (t.id === 'ackBtn') {
    const e = selEv, k = groupKey(e);
    if (state.acked.has(k)) {
      state.acked.delete(k);
      actionToast('Acknowledge undone', `${e.name} is back in the Priority queue.`, () => { state.acked.add(k); refreshDrawer(); schedule(); });
    } else {
      state.acked.add(k);
      actionToast('Marked as handled', `${e.name} from ${e.ip} was removed from the Priority queue.`, () => { state.acked.delete(k); refreshDrawer(); schedule(); });
    }
    openDrawer(e.id, true); return;
  }
  if (t.id === 'ipLogs') {
    const e = selEv; closeDrawer(); setIpFilter(e.ip); return;
  }
  const qEl = t.closest('[data-q]');
  if (qEl) { $('#q').value = qEl.dataset.q; state.f.q = qEl.dataset.q; flashViewbar(); return schedule(); }
  const cEl = t.closest('[data-country]');
  if (cEl) { $('#q').value = cEl.dataset.country; state.f.q = cEl.dataset.country; flashViewbar(); return schedule(); }
});
function refreshDrawer() { if (state.selected) openDrawer(state.selected, true); }
function setIpFilter(ip) {
  state.f.ip = ip;
  // make sure the IP's events are visible even if they're below the importance bar
  if (state.f.important && !state.events.some(e => e.ip === ip && e.score >= IMPORTANT)) {
    state.f.important = false; $('#imp').checked = false; $('#impWrap').classList.remove('on');
  }
  schedule();
  $('#rows').closest('.card').scrollIntoView({ behavior:'smooth', block:'start' });
}

let qTimer;
$('#q').addEventListener('input', e => { clearTimeout(qTimer); qTimer = setTimeout(() => { state.f.q = e.target.value; schedule(); }, 150); });
$('#imp').addEventListener('change', e => { state.f.important = e.target.checked; $('#impWrap').classList.toggle('on', e.target.checked); schedule(); });
$('#cat').addEventListener('change', e => { state.f.cat = e.target.value; schedule(); });
$('#sort').addEventListener('change', e => { state.f.sort = e.target.value; schedule(); });
$('#rate').addEventListener('change', e => { state.rate = +e.target.value; });
$('#toggleSim').addEventListener('click', () => setRunning(!state.running));
$('#clearAll').addEventListener('click', () => {
  if (!confirm('Clear all events, blocks and acknowledgements? This cannot be undone.')) return;
  state.blocked.clear(); state.f.ip = null;
  state.events = []; state.byId.clear(); state.ips.clear(); state.acked.clear();
  markers.forEach(m => dots.removeLayer(m)); markers.clear();
  if (arcLayer) arcLayer.clearLayers();
  lastBrief = 0;
  closeDrawer(); schedule();
});
document.querySelectorAll('.seg button[data-layer]').forEach(b => b.setAttribute('aria-pressed', String(!!state.layers[b.dataset.layer])));
document.querySelectorAll('.seg button[data-layer]').forEach(b => b.addEventListener('click', () => {
  const k = b.dataset.layer; state.layers[k] = !state.layers[k]; b.classList.toggle('on', state.layers[k]); b.setAttribute('aria-pressed', String(state.layers[k]));
  if (!map || k === 'follow') return;
  const layer = { heat, dots, arcs:arcLayer }[k];
  if (!layer) return;
  state.layers[k] ? layer.addTo(map) : map.removeLayer(layer);
  schedule(); // repaint the layer that was just turned back on
}));

const tip = $('#tip');
document.addEventListener('mousemove', ev => {
  const el = ev.target.closest && ev.target.closest('[data-tip]');
  if (!el || !el.dataset.tip) { tip.classList.remove('on'); return; }
  tip.textContent = el.dataset.tip;
  const r = tip.getBoundingClientRect();
  let x = ev.clientX + 12, y = ev.clientY + 14;
  if (x + r.width > innerWidth - 8) x = ev.clientX - r.width - 12;
  if (y + r.height > innerHeight - 8) y = ev.clientY - r.height - 12;
  tip.style.left = x + 'px'; tip.style.top = y + 'px'; tip.classList.add('on');
});

document.addEventListener('focusin', ev => {
  const el = ev.target.closest && ev.target.closest('[data-tip]');
  if (!el || !el.dataset.tip || !el.matches(':focus-visible')) { tip.classList.remove('on'); return; }
  tip.textContent = el.dataset.tip;
  const r = el.getBoundingClientRect(), tr = tip.getBoundingClientRect();
  tip.style.left = Math.max(8, Math.min(innerWidth - tr.width - 8, r.left)) + 'px';
  tip.style.top = (r.bottom + 6 + tr.height > innerHeight ? r.top - tr.height - 6 : r.bottom + 6) + 'px';
  tip.classList.add('on');
});
document.addEventListener('focusout', () => tip.classList.remove('on'));

const dlg = $('#ingest');
const status = m => { $('#ingestStatus').textContent = m; };
$('#openIngest').addEventListener('click', () => { status(''); dlg.showModal(); });
const syncIngestBtn = () => { $('#doIngest').disabled = !$('#ingestText').value.trim(); };
$('#ingestText').addEventListener('input', syncIngestBtn);
$('#closeIngest').addEventListener('click', () => dlg.close());
$('#loadSample').addEventListener('click', () => {
  const t = Date.now();
  $('#ingestText').value = JSON.stringify([
    { ts:new Date(t-60000).toISOString(), src_ip:'203.0.113.45', country:'NL', cve:'CVE-2026-1731', action:'allowed' },
    { ts:new Date(t-30000).toISOString(), src_ip:'198.51.100.12', country:'BR', name:'Credential stuffing on login', owasp:'A07', technique:'T1110', severity:'medium', action:'detected' },
    { ts:new Date(t).toISOString(), src_ip:'192.0.2.77', lat:37.57, lon:126.98, city:'Seoul', cve:'CVE-2026-0257', action:'blocked' },
  ], null, 2);
  syncIngestBtn();
});
$('#ingestFile').addEventListener('change', async e => {
  const f = e.target.files[0]; if (!f) return;
  $('#ingestText').value = await f.text(); syncIngestBtn(); status(`Loaded ${f.name} (${(f.size/1024).toFixed(1)} KB)`);
});
function parseLogs(text) {
  text = text.trim(); if (!text) return [];
  try { const v = JSON.parse(text); return Array.isArray(v) ? v : [v]; } catch {}
  const out = [];
  for (const line of text.split(/\r?\n/)) { const l = line.trim(); if (!l) continue; try { out.push(JSON.parse(l)); } catch { throw new Error(`Could not parse line: ${l.slice(0,80)}`); } }
  return out;
}
$('#doIngest').addEventListener('click', () => {
  try {
    const list = parseLogs($('#ingestText').value);
    if (!list.length) return status('No events to ingest.');
    if ($('#pauseOnIngest').checked) setRunning(false);
    const { added, widened } = ingestEvents(list), n = added.length;
    status(`Ingested ${plural(n, 'event')}.${widened ? ' Time range switched to "All" because some events are older than the previous range.' : ''}`);
    actionToast(`${plural(n, 'event')} ingested`, widened ? 'Time range switched to "All" so the older events are visible.' : 'See them in the threat log and on the map.');
  } catch (err) { status(err.message); }
});
let ws = null;
$('#wsBtn').addEventListener('click', () => {
  if (ws) { ws.close(); return; }
  const url = $('#wsUrl').value.trim(); if (!url) return status('Enter a ws:// or wss:// URL.');
  try { ws = new WebSocket(url); } catch (err) { return status(err.message); }
  status('Connecting…');
  ws.onopen = () => { status(`Connected to ${url}`); $('#wsBtn').textContent = 'Disconnect'; if ($('#pauseOnIngest').checked) setRunning(false); $('#liveLabel').textContent = 'Live · WebSocket'; $('#live').classList.remove('paused'); };
  ws.onmessage = m => { try { ingest(JSON.parse(m.data)); } catch {} };
  ws.onerror = () => status('WebSocket error.');
  ws.onclose = () => { status('Disconnected.'); $('#wsBtn').textContent = 'Connect'; ws = null; setRunning(state.running); };
});

$('#toasts').addEventListener('click', ev => { const t = ev.target.closest('.toast[data-id]'); if (t) { openDrawer(t.dataset.id); t.remove(); } });
$('#win').addEventListener('change', e => { state.f.win = +e.target.value; lastBrief = 0; schedule(); });
$('#target').innerHTML = Object.entries(TARGETS).map(([k, t]) => `<option value="${k}">${esc(t.name)}</option>`).join('');
$('#target').value = state.target;
$('#target').addEventListener('change', e => { state.target = e.target.value; store.set('target', state.target); placeTarget(); });
$('#sound').addEventListener('click', () => {
  state.sound = !state.sound;
  const b = $('#sound'); b.setAttribute('aria-pressed', state.sound); b.textContent = state.sound ? 'Alert sound: on' : 'Alert sound: off';
  beep();
});
function applyCalm(on) {
  state.calm = on; store.set('calm', on);
  document.documentElement.classList.toggle('calm', on);
  $('#calm').checked = on;
  if (on && arcLayer) arcLayer.clearLayers();
}
$('#calm').addEventListener('change', e => applyCalm(e.target.checked));
applyCalm(state.calm);
// Stats card tabs (one panel visible at a time; arrow keys switch tabs)
const TABS = ['spark', 'cty', 'owasp', 'cve'];
function selectTab(k, focus) {
  for (const t of TABS) {
    const on = t === k, b = $('#tab-' + t);
    b.setAttribute('aria-selected', String(on)); b.tabIndex = on ? 0 : -1; $('#pane-' + t).hidden = !on;
  }
  if (focus) $('#tab-' + k).focus();
  store.set('statTab', k);
}
document.querySelectorAll('.tabs [role=tab]').forEach(b => {
  const k = b.id.slice(4);
  b.addEventListener('click', () => selectTab(k));
  b.addEventListener('keydown', ev => {
    if (ev.key !== 'ArrowRight' && ev.key !== 'ArrowLeft') return;
    ev.preventDefault();
    const i = TABS.indexOf(k);
    selectTab(TABS[(i + (ev.key === 'ArrowRight' ? 1 : TABS.length - 1)) % TABS.length], true);
  });
});
selectTab(TABS.includes(store.get('statTab', 'spark')) ? store.get('statTab', 'spark') : 'spark');
const settings = $('#settings');
$('#openSettings').addEventListener('click', () => settings.showModal());
$('#closeSettings').addEventListener('click', () => settings.close());
$('#briefBtn').addEventListener('click', () => { const li = $('#queue li[data-id]'); if (li) openDrawer(li.dataset.id); });
const help = $('#help');

let surfaceColor = '#11161d';
const THEMES = ['slate', 'graphite', 'light'];
function applyTheme(t) {
  if (!THEMES.includes(t)) t = 'slate'; // older saved themes (midnight, neon, ocean) fall back to Slate
  document.documentElement.dataset.theme = t;
  store.set('theme', t);
  document.querySelectorAll('.themes button').forEach(b => b.setAttribute('aria-pressed', b.dataset.theme === t));
  surfaceColor = getComputedStyle(document.documentElement).getPropertyValue('--surface').trim() || surfaceColor;
  setBasemap();
  schedule();
}
document.querySelectorAll('.themes button').forEach(b => b.addEventListener('click', () => applyTheme(b.dataset.theme)));
applyTheme(store.get('theme', matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'slate'));
$('#openHelp').addEventListener('click', () => help.showModal());
$('#closeHelp').addEventListener('click', () => help.close());

window.cviem = { ingest, state };

/* =====================================================================
   Boot
   ===================================================================== */
initMap();
seed();
render();
setRunning(true);
setInterval(renderSpark, 15000);
const tickClock = () => { $('#clock').textContent = hms(Date.now()); };
tickClock(); setInterval(tickClock, 1000);
if (!store.get('seenHelp', false)) { store.set('seenHelp', true); setTimeout(() => help.showModal(), 700); }
