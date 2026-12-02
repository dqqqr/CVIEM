// CVIEM - Leaflet map, heatmap, attack arcs, live effects and toasts.
'use strict';

/* =====================================================================
   Map
   ===================================================================== */
let map = null, heat = null, dots = null, tiles = null;
const markers = new Map();
const basemapUrl = shade => `https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_${shade}_Gray_Base/MapServer/tile/{z}/{y}/{x}`;
function setBasemap() {
  if (!map) return;
  const url = basemapUrl(document.documentElement.dataset.theme === 'light' ? 'Light' : 'Dark');
  if (tiles && tiles._url === url) return;
  if (tiles) map.removeLayer(tiles);
  tiles = L.tileLayer(url, { attribution:'Tiles &copy; Esri &mdash; Esri, HERE, Garmin, &copy; OpenStreetMap contributors', maxZoom:16 }).addTo(map);
  tiles.bringToBack();
}
function initMap() {
  if (!window.L) {
    $('#map').innerHTML = '<div class="map-fallback">Map library could not load (are you offline?).<br>Logs, scoring and mitigation still work.</div>';
    return;
  }
  map = L.map('map', { worldCopyJump:true, minZoom:2, maxZoom:10 }).setView([25, 20], 2);
  setBasemap();
  if (L.heatLayer) {
    // Volume heatmap: every attack counts 1; yellow = few, deep red = the most.
    // maxZoom:2 stops leaflet.heat from down-weighting points at world zoom.
    heat = L.heatLayer([], { radius:30, blur:24, maxZoom:2, max:4, minOpacity:.35,
      gradient:{ .2:'#ffe9a0', .4:'#ffc53d', .58:'#ff8a4c', .75:'#ff4d5e', .9:'#e0102e', 1:'#8b0018' } }).addTo(map);
  } else {
    $('#mapNote').textContent = 'heatmap unavailable - showing source dots instead';
    state.layers.dots = true;
    const db = document.querySelector('.seg button[data-layer="dots"]');
    db.classList.add('on'); db.setAttribute('aria-pressed', 'true');
  }
  dots = L.layerGroup();
  if (state.layers.dots) dots.addTo(map);
  map.on('click', hotspotPopup);
  map.createPane('arcs').style.zIndex = 450;
  arcRenderer = L.svg({ pane:'arcs', padding:.5 });
  arcLayer = L.layerGroup().addTo(map);
  placeTarget();
}

// Click anywhere on the heatmap: summarise the attackers within ~45px of the click.
function hotspotPopup(ev) {
  const near = new Map();
  for (const e of viewEvents()) {
    if (e.lat == null) continue;
    if (map.latLngToContainerPoint([e.lat, e.lon]).distanceTo(ev.containerPoint) > 45) continue;
    const r = near.get(e.ip) || { ip:e.ip, place:e.city || e.country, country:e.country, n:0, max:0 };
    r.n++; r.max = Math.max(r.max, e.score); near.set(e.ip, r);
  }
  if (!near.size) return;
  const rows = [...near.values()].sort((a, b) => b.n - a.n);
  const total = rows.reduce((s, r) => s + r.n, 0);
  const places = [...new Set(rows.map(r => r.place))].slice(0, 3).join(', ');
  L.popup({ maxWidth:320 }).setLatLng(ev.latlng).setContent(`
    <div class="pop-title">${total} attack${total > 1 ? 's' : ''} from this area</div>
    <div class="pop-sub">${esc(places)} · ${rows.length} IP${rows.length > 1 ? 's' : ''}</div>
    ${rows.slice(0, 5).map(r => `<div class="pop-row">
        <span class="mono">${esc(r.ip)}</span><span class="num muted">${r.n}×</span>${sevBadge(tier(r.max))}
        <button class="btn sm js-filter-ip" data-ip="${esc(r.ip)}">Logs</button></div>`).join('')}
    ${rows.length > 5 ? `<div class="note">+${rows.length - 5} more</div>` : ''}`).openOn(map);
}

/* ---------- attack arcs ---------- */
let arcRenderer = null, arcLayer = null, targetMarker = null, activeArcs = 0, lastFollow = 0, homeTimer = null;
function placeTarget() {
  if (!map) return;
  const t = TARGETS[state.target];
  if (targetMarker) targetMarker.remove();
  targetMarker = L.marker([t.lat, t.lon], {
    icon: L.divIcon({ className:'', html:'<div class="target"></div>', iconSize:[16,16], iconAnchor:[8,8] }),
    keyboard:false, zIndexOffset:1000,
  }).bindTooltip(`Your network · ${esc(t.name)}`, { direction:'top', offset:[0,-8] }).addTo(map);
}
function curve(a, b) {
  const [la1, lo1] = a, [la2, lo2] = b;
  const dx = la2 - la1, dy = lo2 - lo1;
  const cx = (la1 + la2) / 2 - dy * .22, cy = (lo1 + lo2) / 2 + dx * .22;   // perpendicular bow
  const pts = [];
  for (let i = 0; i <= 40; i++) {
    const t = i / 40, u = 1 - t;
    pts.push([Math.max(-80, Math.min(80, u*u*la1 + 2*u*t*cx + t*t*la2)), u*u*lo1 + 2*u*t*cy + t*t*lo2]);
  }
  return pts;
}
function ripple(ll, color, kind) {
  if (!arcLayer) return;
  const m = L.marker(ll, { icon: L.divIcon({ className:'', html:`<span class="ripple ${kind}" style="--c:${color}"></span>`, iconSize:[0,0] }),
    interactive:false, keyboard:false }).addTo(arcLayer);
  setTimeout(() => m.remove(), 1300);
}
function fireArc(e) {
  if (!map || motionOff() || !state.layers.arcs || e.lat == null || activeArcs >= 16) return;
  const t = TARGETS[state.target];
  const pts = curve([e.lat, e.lon], [t.lat, t.lon]);
  const color = TIER_COLOR[e.tier];
  const w = e.tier === 'critical' ? 3 : e.tier === 'high' ? 2.4 : 1.6;
  const base = L.polyline(pts, { renderer:arcRenderer, color, weight:w * .6, opacity:.4, interactive:false }).addTo(arcLayer);
  const comet = L.polyline(pts, { renderer:arcRenderer, color, weight:w + 1, opacity:1, lineCap:'round', interactive:false }).addTo(arcLayer);
  const len = comet._path.getTotalLength() || 1;
  const dur = 900 + Math.min(1500, len * 1.6);
  base._path.style.strokeDasharray = len;
  base._path.animate([{ strokeDashoffset: len }, { strokeDashoffset: 0 }], { duration:dur, easing:'ease-in', fill:'forwards' });
  comet._path.style.strokeDasharray = `30 ${len + 30}`;
  comet._path.animate([{ strokeDashoffset: 30 }, { strokeDashoffset: -len }], { duration:dur, easing:'ease-in', fill:'forwards' });
  ripple([e.lat, e.lon], color, 'src');
  activeArcs++;
  setTimeout(() => {
    comet.remove();
    ripple([t.lat, t.lon], color, 'hit');
    base._path.animate([{ opacity:.4 }, { opacity:0 }], { duration:700, fill:'forwards' });
    setTimeout(() => { base.remove(); activeArcs--; }, 700);
  }, dur);
}
function followCritical(e) {
  if (!map || !state.layers.follow || e.lat == null) return;
  const now = Date.now();
  if (now - lastFollow < 8000) return;
  lastFollow = now;
  map.flyTo([e.lat, e.lon], 4, { duration:1.2 });
  clearTimeout(homeTimer);
  homeTimer = setTimeout(() => state.layers.follow && map.flyTo([25, 20], 2, { duration:1.2 }), 4500);
}

/* ---------- live effects: ticker, HUD, toasts ---------- */
function live(list) {
  if (!list.length) return;
  const now = Date.now();
  const shown = list.filter(e => passesView(e, now));
  shown.slice(-8).forEach((e, i) => setTimeout(() => fireArc(e), i * 160));
  const crit = list.filter(e => e.tier === 'critical');
  if (crit.length) { const e = crit[crit.length - 1]; toast(e); followCritical(e); }
}
let lastToast = 0, audioCtx = null;
function toast(e) {
  const now = Date.now(); if (now - lastToast < 2500) return; lastToast = now;
  showToast(`<div class="t1">${sevBadge(e.tier)}<span class="num">score ${e.score}</span><span class="num end">${hms(e.ts)}</span></div>
    <div class="t2">${esc(e.name)}</div>
    <div class="t3"><span class="mono">${esc(e.ip)}</span> · ${esc(e.country)}${e.cve ? ' · ' + esc(e.cve) : ''} · ${e.action === 'allowed' ? '<b class="through">got through</b>' : esc(e.action)}</div>`,
    TIER_COLOR[e.tier], e.id);
  beep();
  const tile = $('#kCrit').closest('.kpi'); tile.classList.add('bump-crit'); setTimeout(() => tile.classList.remove('bump-crit'), 900);
}
function infoToast(title, body) {
  showToast(`<div class="t1"><span class="sev" style="--c:var(--accent)">Surge</span></div><div class="t2">${esc(title)}</div><div class="t3">${esc(body)}</div>`, 'var(--accent)', null);
}
function actionToast(title, body, undo) {
  showToast(`<div class="t1"><span class="sev" style="--c:var(--good)">Selesai</span></div><div class="t2">${esc(title)}</div><div class="t3">${esc(body)}</div>${undo ? '<button class="btn undo">Undo</button>' : ''}`, 'var(--good)', null, undo);
}
// At most MAX_TOASTS show at once; older ones fold into a single "+N more" toast.
const MAX_TOASTS = 3;
let moreCount = 0, moreEl = null, moreTimer = null;
function bumpMore() {
  const box = $('#toasts');
  moreCount++;
  if (!moreEl || !moreEl.isConnected) {
    moreEl = document.createElement('div');
    moreEl.className = 'toast more'; moreEl.style.setProperty('--c', 'var(--text-2)');
    moreEl.title = 'Click to clear all notifications';
    moreEl.addEventListener('click', ev => {
      ev.stopPropagation();
      box.querySelectorAll('.toast').forEach(t => t.remove());
      clearTimeout(moreTimer); moreCount = 0; moreEl = null;
    });
    moreEl.addEventListener('mouseenter', () => clearTimeout(moreTimer));
    moreEl.addEventListener('mouseleave', () => { moreTimer = setTimeout(dropMore, 2500); });
  }
  moreEl.innerHTML = `<div class="t2">+${moreCount} more notification${moreCount > 1 ? 's' : ''}</div><div class="t3">Click to clear all</div>`;
  box.append(moreEl); // last child = top of the column-reverse stack
  clearTimeout(moreTimer); moreTimer = setTimeout(dropMore, 6000);
}
function dropMore() {
  if (!moreEl) return;
  const el = moreEl; moreEl = null; moreCount = 0;
  el.classList.add('out'); setTimeout(() => el.remove(), 300);
}
function showToast(html, color, id, undo) {
  const box = $('#toasts');
  const live = () => box.querySelectorAll('.toast:not(.more):not(.out)');
  while (live().length >= MAX_TOASTS) { const old = live(); old[old.length - 1].remove(); bumpMore(); }
  const el = document.createElement('div');
  el.className = 'toast'; el.style.setProperty('--c', color);
  if (id) el.dataset.id = id;
  el.innerHTML = html + '<span class="life"></span>';
  box.prepend(el);
  const kill = () => { el.classList.add('out'); setTimeout(() => el.remove(), 300); };
  let timer = setTimeout(kill, 6000);
  if (undo) el.querySelector('.undo').addEventListener('click', ev => { ev.stopPropagation(); undo(); kill(); });
  el.addEventListener('mouseenter', () => { clearTimeout(timer); el.querySelector('.life').style.animationPlayState = 'paused'; });
  el.addEventListener('mouseleave', () => {
    clearTimeout(timer); timer = setTimeout(kill, 2500);
    const life = el.querySelector('.life'); life.style.animation = 'none'; void life.offsetWidth; life.style.animation = 'life 2.5s linear forwards';
  });
}
function beep() {
  if (!state.sound) return;
  try {
    audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
    const o = audioCtx.createOscillator(), g = audioCtx.createGain(), t = audioCtx.currentTime;
    o.type = 'sine'; o.frequency.setValueAtTime(880, t); o.frequency.exponentialRampToValueAtTime(660, t + .2);
    g.gain.setValueAtTime(.0001, t); g.gain.exponentialRampToValueAtTime(.15, t + .02); g.gain.exponentialRampToValueAtTime(.0001, t + .25);
    o.connect(g).connect(audioCtx.destination); o.start(t); o.stop(t + .26);
  } catch {}
}
function popupHtml(s, n, maxScore) {
  return `<div class="pop">
    <div class="mono pop-title">${esc(s.ip)}</div>
    <div class="pop-sub">${esc([s.city, s.country].filter(Boolean).join(', '))}${s.net ? ' · ' + esc(s.net) : ''}</div>
    <div class="pop-row">${n} event${n>1?'s':''} in view · max score <b>${maxScore}</b> ${sevBadge(tier(maxScore))}</div>
    ${state.blocked.has(s.ip) ? '<div class="through">Blocked</div>' : ''}
    <button class="btn sm js-filter-ip" data-ip="${esc(s.ip)}">Show logs from this IP</button>
  </div>`;
}
function renderMap(view) {
  if (!map) return;
  if (heat) {
    const pts = [];
    const cells = new Map();
    const slice = view.length > 2500 ? view.slice(-2500) : view;
    for (const e of slice) {
      if (e.lat == null) continue;
      pts.push([e.lat, e.lon, 1]);
      const k = Math.round(e.lat / 4) + ':' + Math.round(e.lon / 4);
      cells.set(k, (cells.get(k) || 0) + 1);
    }
    // Scale so the busiest area is always full red, whatever the volume.
    heat.options.max = Math.max(4, ...cells.values()) * .55;
    heat.setLatLngs(pts);
  }
  const per = new Map();
  for (const e of view) {
    if (e.lat == null) continue;
    const p = per.get(e.ip) || { n:0, max:0 };
    p.n++; p.max = Math.max(p.max, e.score); per.set(e.ip, p);
  }
  for (const [ip, m] of markers) if (!per.has(ip)) { dots.removeLayer(m); markers.delete(ip); }
  for (const [ip, p] of per) {
    const s = state.ips.get(ip);
    const radius = 4 + Math.min(12, Math.sqrt(p.n) * 2);
    const style = { radius, color:surfaceColor, weight:2, fillColor:TIER_COLOR[tier(p.max)], fillOpacity:.9 };
    let m = markers.get(ip);
    if (!m) {
      m = L.circleMarker([s.lat, s.lon], style).bindPopup(popupHtml(s, p.n, p.max));
      m.on('mouseover', () => m.openPopup());
      dots.addLayer(m); markers.set(ip, m);
    } else {
      m.setStyle(style); m.setRadius(radius);
      if (!m.isPopupOpen()) m.setPopupContent(popupHtml(s, p.n, p.max));
    }
  }
}
