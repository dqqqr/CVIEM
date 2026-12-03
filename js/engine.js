// CVIEM - helpers, app state, event building & priority scoring, simulated feed, filtering.
'use strict';

/* =====================================================================
   Helpers
   ===================================================================== */
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const rint = (a,b) => a + Math.floor(Math.random()*(b-a+1));
const pick = a => a[Math.floor(Math.random()*a.length)];
const wpick = (a, w = x => x.weight) => { let r = Math.random()*a.reduce((s,x)=>s+w(x),0); for (const x of a) { r -= w(x); if (r <= 0) return x; } return a[a.length-1]; };
const pad = n => String(n).padStart(2,'0');
const hms = t => { const d = new Date(t); return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
const tier = s => s >= 85 ? 'critical' : s >= 70 ? 'high' : s >= 45 ? 'medium' : 'low';
const plural = (n, w, p = w + 's') => `${n.toLocaleString()} ${n === 1 ? w : p}`;
const num = v => { const n = parseFloat(v); return Number.isFinite(n) ? n : null; };
// Log fields like "false" or "0" must not count as true.
const bool = v => typeof v === 'string' ? /^(true|yes|y|1)$/i.test(v.trim()) : !!v;

function randIp() {
  const bad = new Set([0,10,100,127,169,172,192,198,203,224]);
  let a; do { a = rint(1,223); } while (bad.has(a));
  return `${a}.${rint(0,255)}.${rint(0,255)}.${rint(1,254)}`;
}

/* =====================================================================
   State
   ===================================================================== */
const MAX_EVENTS = 3000;
const state = {
  events: [], byId: new Map(), ips: new Map(),
  blocked: new Set(), acked: new Set(),
  running: true, rate: 1200, seq: 0, lastSeenId: 0, selected: null,
  f: { q:'', important:true, cat:'all', sort:'score', ip:null, win:1800000 },
  layers: { arcs:true, heat:true, dots:false, follow:false },
  target: TARGETS[store.get('target', 'sg')] ? store.get('target', 'sg') : 'sg',
  sound: false, wave: null, calm: !!store.get('calm', false),
};

/* =====================================================================
   Event building / scoring
   ===================================================================== */
function normOwasp(v) {
  if (!v) return null;
  const m = String(v).toUpperCase().match(/A(\d{1,2})/);
  if (!m) return null;
  const k = 'A' + pad(+m[1]);
  return OWASP[k] ? k : null;
}
function normAction(v) {
  v = String(v || '').toLowerCase();
  if (/allow|pass|accept|success/.test(v)) return 'allowed';
  if (/block|deny|drop|reject/.test(v)) return 'blocked';
  return 'detected';
}
function toTs(v) {
  if (v == null || v === '') return Date.now();
  if (typeof v === 'number') return v < 1e12 ? v*1000 : v;
  const t = Date.parse(v); return Number.isFinite(t) ? t : Date.now();
}

function scoreEvent(ev, prior) {
  const parts = [];
  if (ev.cvss != null) parts.push([`CVSS ${ev.cvss.toFixed(1)} base score × 6`, ev.cvss*6]);
  else parts.push([`Severity baseline (${ev.sev})`, SEV_BASE[ev.sev] ?? 30]);
  if (ev.kev) parts.push(['On CISA KEV list (exploited in the wild)', 15]);
  if (ev.ransomware) parts.push(['Used in ransomware campaigns (CISA)', 5]);
  if (ev.owasp) { const r = OWASP[ev.owasp].rank; parts.push([`OWASP ${ev.owasp} - ranked #${r} of 10`, (11-r)*1.5]); }
  if (prior > 0) parts.push([`Repeat source - ${prior} earlier hit${prior>1?'s':''}`, Math.min(10, prior)]);
  if (ev.action === 'allowed') parts.push(['Request was NOT blocked', 8]);
  else if (ev.action === 'blocked') parts.push(['Blocked at the edge', -10]);
  const total = Math.max(0, Math.min(100, Math.round(parts.reduce((s,p)=>s+p[1],0))));
  return { total, parts };
}

function buildEvent(r) {
  const cveIn = r.cve ? String(r.cve).toUpperCase().trim() : null;
  const cat = (r.threatKey && CATALOG[r.threatKey]) || (cveIn && CATALOG_BY_CVE[cveIn]) || null;
  const ip = String(r.src_ip || r.ip || 'unknown');
  const ev = {
    id: ++state.seq,
    ts: toTs(r.ts),
    ip,
    name: String(r.name || r.signature_name || cat?.name || (cveIn ? `Exploit attempt ${cveIn}` : 'Unclassified event')),
    cve: cveIn || cat?.cve || null,
    cvss: num(r.cvss) ?? cat?.cvss ?? null,
    kev: r.kev != null ? bool(r.kev) : !!cat?.kev,
    ransomware: r.ransomware != null ? bool(r.ransomware) : !!cat?.ransomware,
    owasp: normOwasp(r.owasp) || cat?.owasp || null,
    tech: r.technique || r.tech ? String(r.technique || r.tech).toUpperCase() : (cat?.tech || null),
    sev: String(r.severity || cat?.sev || 'medium').toLowerCase(),
    method: r.method || cat?.method || '',
    path: r.path || cat?.path || '',
    port: r.port ?? cat?.port ?? '',
    sig: r.signature || cat?.sig || '',
    desc: r.description || cat?.desc || '',
    action: state.blocked.has(ip) ? 'blocked' : normAction(r.action),
    dropped: state.blocked.has(ip),
    cat,
    sim: !!r._sim,
  };
  let lat = num(r.lat), lon = num(r.lon ?? r.lng);
  const cc = r.country && String(r.country).length === 2 ? String(r.country).toUpperCase() : (r.cc || null);
  const known = state.ips.get(ip);
  if ((lat == null || lon == null) && known && known.lat != null) { lat = known.lat; lon = known.lon; }
  if ((lat == null || lon == null) && cc && Object.hasOwn(CENTROIDS, cc)) { lat = CENTROIDS[cc].lat + (Math.random()-.5)*2; lon = CENTROIDS[cc].lon + (Math.random()-.5)*2; }
  if (lat == null || lon == null) lat = lon = null; // half a coordinate is no location
  ev.lat = lat; ev.lon = lon;
  ev.cc = cc || known?.cc || null;
  ev.country = r.country_name || (cc && Object.hasOwn(CENTROIDS, cc) && CENTROIDS[cc].country) || (r.country && String(r.country).length > 2 ? r.country : null) || known?.country || ev.cc || 'Unknown';
  ev.city = r.city || known?.city || '';
  ev.net = r.net || r.asn || known?.net || '';

  const prior = known ? known.count : 0;
  const sc = scoreEvent(ev, prior);
  ev.score = sc.total; ev.parts = sc.parts; ev.tier = tier(ev.score);
  return ev;
}

function addEvent(ev) {
  state.events.push(ev); state.byId.set(ev.id, ev);
  let s = state.ips.get(ev.ip);
  if (!s) { s = { ip:ev.ip, lat:ev.lat, lon:ev.lon, cc:ev.cc, country:ev.country, city:ev.city, net:ev.net, count:0, first:ev.ts, last:ev.ts, maxScore:0 }; state.ips.set(ev.ip, s); }
  s.count++; s.last = Math.max(s.last, ev.ts); s.first = Math.min(s.first, ev.ts); s.maxScore = Math.max(s.maxScore, ev.score);
  if (s.lat == null && ev.lat != null) { s.lat = ev.lat; s.lon = ev.lon; }
  if (state.events.length > MAX_EVENTS) {
    const old = state.events.splice(0, state.events.length - MAX_EVENTS);
    old.forEach(o => state.byId.delete(o.id));
  }
}

function ingestEvents(input) {
  const list = Array.isArray(input) ? input : [input];
  const added = [];
  for (const r of list) { if (r && typeof r === 'object') { const e = buildEvent(r); addEvent(e); added.push(e); } }
  let widened = false;
  if (added.length) { widened = revealIngested(added); live(added.slice(-15)); schedule(); }
  return { added, widened };
}
function ingest(input) { return ingestEvents(input).added.length; }
// Ingested logs can be older than the selected time window. Switch to "All" so they don't silently disappear.
function revealIngested(added) {
  const win = state.f.win, now = Date.now();
  if (!win || !added.some(e => now - e.ts > win)) return false;
  state.f.win = 0; $('#win').value = '0'; lastBrief = 0; flashViewbar();
  return true;
}

/* =====================================================================
   Simulation
   ===================================================================== */
const PROFILES = [
  {tag:'scan', weight:.42}, {tag:'exploit', weight:.18}, {tag:'brute', weight:.18}, {tag:'web', weight:.22},
];
function makeAttacker(c = wpick(CITIES), profile = wpick(PROFILES).tag) {
  return {
    ip: randIp(), city:c.city, country:c.country, cc:c.cc,
    lat: c.lat + (Math.random()-.5)*1.6, lon: c.lon + (Math.random()-.5)*1.6,
    net: pick(NETS), weight: Math.random() < .15 ? rint(6,12) : rint(1,4), profile,
  };
}
const attackers = Array.from({length:72}, () => makeAttacker());

// Surges: a coordinated wave from one country that shifts the map's hot spots.
const WAVES = [
  {tag:'exploit', label:'Exploit campaign', mult:.45, allow:.25},
  {tag:'brute', label:'Password-guessing wave', mult:.4, allow:.15},
  {tag:'scan', label:'Scanning storm', mult:.3, allow:.1},
  {tag:'web', label:'Web-app attack surge', mult:.45, allow:.2},
];
function updateWave(now) {
  if (state.wave && now > state.wave.until) { state.wave = null; updateWaveBadge(); }
  if (state.wave || Math.random() > .012) return;
  const kind = pick(WAVES);
  const home = wpick(CITIES);
  const cities = CITIES.filter(c => c.cc === home.cc);
  const crew = Array.from({length:rint(3,6)}, () => makeAttacker(pick(cities), kind.tag));
  attackers.push(...crew);
  if (attackers.length > 140) attackers.splice(0, attackers.length - 140);
  state.wave = { ...kind, cc:home.cc, country:home.country, crew, until: now + rint(25,60)*1000 };
  updateWaveBadge();
  infoToast(`${kind.label} started`, `A burst of coordinated traffic is coming from ${home.country}. Watch the map.`);
}
function updateWaveBadge() {
  const w = state.wave;
  $('#waveBadge').innerHTML = w ? `<span class="wave-badge">SURGE · ${esc(w.label)} · ${esc(w.country)}</span>` : '';
}

function simEvent(ts, forced) {
  const w = state.wave;
  const inWave = !forced && w && Math.random() < .7;
  const a = forced || (inWave ? pick(w.crew) : wpick(attackers));
  const pool = THREATS.filter(t => t.tags.includes(inWave ? w.tag : a.profile));
  const t = Math.random() < .88 ? pick(pool) : pick(THREATS);
  const allow = inWave ? w.allow : .15;
  const r = Math.random();
  return buildEvent({
    _sim:true, threatKey:t.key, ts, src_ip:a.ip, lat:a.lat, lon:a.lon,
    cc:a.cc, country_name:a.country, city:a.city, net:a.net,
    action: r < allow ? 'allowed' : r < allow + .3 ? 'detected' : 'blocked',
  });
}

function seed() {
  const now = Date.now();
  const n = 260;
  const times = Array.from({length:n}, () => now - Math.random()*30*60*1000).sort((x,y)=>x-y);
  for (const t of times) addEvent(simEvent(t));
  state.lastSeenId = state.seq;
}

let simTimer = null;
function tick() {
  if (!state.running) return;
  const now = Date.now();
  updateWave(now);
  const burst = Math.random() < .06;   // short burst from one source
  const a = burst ? wpick(attackers) : null;
  const n = burst ? rint(4,9) : rint(1,3);
  const fresh = [];
  for (let i = 0; i < n; i++) { const e = simEvent(now, a); addEvent(e); fresh.push(e); }
  live(fresh);
  schedule();
  simTimer = setTimeout(tick, state.rate * (state.wave ? state.wave.mult : 1) * (0.6 + Math.random()*0.8));
}
function setRunning(on) {
  state.running = on;
  clearTimeout(simTimer);
  $('#toggleSim').textContent = on ? 'Pause' : 'Resume';
  $('#toggleSim').setAttribute('aria-pressed', String(!on));
  const wsLive = ws && ws.readyState === 1;
  $('#live').classList.toggle('paused', !on && !wsLive);
  $('#liveLabel').textContent = on ? 'Live · simulated data' : (wsLive ? 'Live · WebSocket' : 'Feed paused');
  if (on) simTimer = setTimeout(tick, 300);
}

/* =====================================================================
   Filtering
   ===================================================================== */
function matchCat(e, cat) {
  switch (cat) {
    case 'cve': return !!e.cve;
    case 'kev': return !!e.kev;
    case 'owasp': return !!e.owasp;
    case 'net': return !e.owasp;
    default: return true;
  }
}
function viewEvents() {
  const now = Date.now();
  return state.events.filter(e => passesView(e, now));
}
function passesView(e, now = Date.now()) {
  const { q, important, cat, win } = state.f;
  const qq = q.trim().toLowerCase();
  if (win && now - e.ts > win) return false;
  if (important && e.score < IMPORTANT) return false;
  if (!matchCat(e, cat)) return false;
  if (qq) {
    const hay = `${e.ip} ${e.name} ${e.cve||''} ${e.owasp||''} ${e.owasp?OWASP[e.owasp].name:''} ${e.country} ${e.city} ${e.cc||''} ${e.tech||''} ${e.tier}`.toLowerCase();
    if (!hay.includes(qq)) return false;
  }
  return true;
}
