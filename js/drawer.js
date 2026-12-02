// CVIEM - event detail panel: mitigation, score breakdown, classification.
'use strict';

/* =====================================================================
   Detail drawer
   ===================================================================== */
function mitigationFor(e) {
  const now = [], later = [];
  if (e.cat) { now.push(...e.cat.now); later.push(...(e.cat.later || [])); }
  if (e.owasp) later.push(...OWASP[e.owasp].fix);
  if (!now.length) {
    if (e.cve) now.push(`Look up ${e.cve} in the vendor advisory and NVD and apply the fixed version.`, 'Confirm whether the targeted asset runs the affected product/version.');
    else now.push('Confirm the targeted service is expected to be exposed.');
  }
  if (!state.blocked.has(e.ip) && e.score >= IMPORTANT) now.push(`Block or rate-limit source ${e.ip} at the edge while you investigate.`);
  if (e.action === 'allowed') now.unshift('This request was NOT blocked - check the target host for signs of compromise first.');
  if (e.kev) now.push('KEV-listed: treat as actively exploited and patch now. If the host was exposed, collect forensic data before patching (see the CISA KEV notes).');
  if (e.ransomware) now.push('Used in ransomware campaigns: confirm your backups are offline, recent and restorable.');
  return { now, later: [...new Set(later)] };
}

let drawerReturn = null;
function openDrawer(id, refresh) {
  const e = state.byId.get(+id);
  if (!e) return;
  if (!refresh && !state.selected) drawerReturn = document.activeElement;
  const keepId = refresh ? document.activeElement?.id : null;
  const openDetails = refresh ? [...$('#drawer').querySelectorAll('details[open]')].map(d => d.dataset.k) : [];
  state.selected = e.id;
  const s = state.ips.get(e.ip) || {};
  const mit = mitigationFor(e);
  const maxPart = Math.max(...e.parts.map(p => Math.abs(p[1])), 1);
  const c = TIER_COLOR[e.tier];
  const ow = e.owasp ? OWASP[e.owasp] : null;
  const techBase = e.tech ? e.tech.split('.')[0] : null;

  const blocked = state.blocked.has(e.ip), acked = state.acked.has(groupKey(e));
  const more = (k, title, hint, body) => `<details class="more" data-k="${k}"${openDetails.includes(k) ? ' open' : ''}><summary>${title}<span class="muted">${hint}</span></summary><div class="body">${body}</div></details>`;
  $('#drawer').innerHTML = `
    <div class="dr-head">
      <div><h3 id="drTitle">${esc(e.name)}</h3><div class="dr-meta">Event #${e.id} · ${new Date(e.ts).toLocaleDateString('en-GB', { day:'numeric', month:'short', year:'numeric' })} ${hms(e.ts)}${e.sim ? ' · simulated' : ''}</div></div>
      <button class="x" id="closeDrawer" aria-label="Close details (Esc)">${ICON.x}</button>
    </div>
    <div class="score-row">
      <div class="score-big num" style="--c:${c}">${e.score}</div>
      <div>${sevBadge(e.tier)}<div class="score-meta">${actionLabel(e)}</div><div class="score-meta note">priority score / 100</div></div>
    </div>
    <div class="dr-chips">
      ${e.cve ? `<span class="tag mono">${esc(e.cve)}</span><span class="tag num">CVSS ${e.cvss != null ? e.cvss.toFixed(1) : 'n/a'}</span>` : '<span class="tag">No CVE</span>'}
      ${e.kev ? '<span class="tag kev">CISA KEV</span>' : ''}${e.ransomware ? '<span class="tag kev">Ransomware</span>' : ''}
      ${ow ? `<span class="tag">${e.owasp}:2025 ${esc(ow.name)}</span>` : ''}${e.tech ? `<span class="tag">${esc(e.tech)}</span>` : ''}
    </div>
    <div class="plain" style="--c:${c}"><div class="k">Summary</div>${plainSummary(e)}</div>

    <div class="dr-sec now" style="--c:${c}"><h4>Mitigation - do now</h4><ol class="steps">${mit.now.map(x => `<li>${esc(x)}</li>`).join('')}</ol></div>

    ${more('why', `Why is the score ${e.score}?`, plural(e.parts.length, 'factor'), `
      <div class="why">
        ${e.parts.map(([l, p]) => `<div class="w"><span>${esc(l)}</span><span class="t"><i${p < 0 ? ' class="neg"' : ''} style="width:${Math.abs(p)/maxPart*100}%"></i></span><span class="p num">${p < 0 ? '&minus;' : '+'}${Math.round(Math.abs(p)*10)/10}</span></div>`).join('')}
        <div class="w total"><b>Total (maks. 100)</b><span></span><b class="p num">${e.score}</b></div>
      </div>`)}

    ${more('cls', 'Classification', 'CVE · OWASP · ATT&amp;CK', `
      <div class="cls">
        <div><div class="k">CVE</div>
          ${e.cve ? `<div class="v mono"><a href="https://nvd.nist.gov/vuln/detail/${esc(encodeURIComponent(e.cve))}" target="_blank" rel="noopener">${esc(e.cve)}</a></div>
            <div class="d">CVSS ${e.cvss != null ? e.cvss.toFixed(1) : 'n/a'}${e.kev ? ' · <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener">CISA KEV</a>' : ''}</div>`
            : '<div class="v muted">None</div><div class="d">Behavior-based detection</div>'}</div>
        <div><div class="k">OWASP Top 10</div>
          ${ow ? `<div class="v"><a href="${OWASP_URL}" target="_blank" rel="noopener">${e.owasp}:2025</a></div><div class="d">${esc(ow.name)}</div>`
               : '<div class="v muted">N/A</div><div class="d">Not a web-app category</div>'}</div>
        <div><div class="k">MITRE ATT&amp;CK</div>
          ${e.tech ? `<div class="v"><a href="https://attack.mitre.org/techniques/${esc(e.tech.split('.').map(encodeURIComponent).join('/'))}/" target="_blank" rel="noopener">${esc(e.tech)}</a></div><div class="d">${esc(ATTACK[techBase] || '')}</div>`
                   : '<div class="v muted">-</div>'}</div>
      </div>`)}

    ${more('src', 'Attack source', esc(e.ip), `
      <dl class="kv">
        <dt>IP address</dt><dd class="mono">${esc(e.ip)}${blocked ? ' <span class="tag kev">blocked</span>' : ''}</dd>
        <dt>Location</dt><dd>${esc([e.city, e.country].filter(Boolean).join(', ') || 'Unknown')}${e.lat != null ? ` <span class="muted num">(${e.lat.toFixed(2)}, ${e.lon.toFixed(2)})</span>` : ''}</dd>
        ${e.net ? `<dt>Network</dt><dd>${esc(e.net)}</dd>` : ''}
        <dt>Hits from this IP</dt><dd class="num">${s.count || 1} · first seen ${s.first ? hms(s.first) : '-'}</dd>
      </dl>`)}

    ${more('what', 'What happened', 'request &amp; signature', `
      <div class="desc">${esc(e.desc || 'No description.')}</div>
      ${(e.method || e.path || e.sig) ? `<div class="req mono">${esc(e.method)} ${esc(e.path)}${e.port ? ` <span class="muted">:${esc(e.port)}</span>` : ''}${e.sig ? `<div class="muted" style="margin-top:4px;font-family:var(--sans)">Signature: ${esc(e.sig)}</div>` : ''}</div>` : ''}`)}

    ${mit.later.length ? more('later', 'Hardening - prevent a repeat', plural(mit.later.length, 'step'), `<ul class="steps">${mit.later.map(x => `<li>${esc(x)}</li>`).join('')}</ul>`) : ''}

    <div class="dr-actions">
      <button class="btn ${blocked ? '' : 'danger'}" id="blockIp">${blocked ? 'Unblock ' + esc(e.ip) : 'Block ' + esc(e.ip)}</button>
      <button class="btn" id="ackBtn">${acked ? 'Undo acknowledge' : 'Acknowledge'}</button>
      <button class="btn" id="ipLogs">All logs from this IP</button>
    </div>
  `;
  $('#drawer').classList.add('on'); $('#drawer').setAttribute('aria-hidden', 'false'); $('#drawer').inert = false;
  $('#scrim').classList.add('on');
  if (refresh) { (keepId && document.getElementById(keepId) || $('#closeDrawer')).focus(); }
  else { $('#drawer').scrollTop = 0; $('#closeDrawer').focus(); }
  schedule();
}
function closeDrawer() {
  if (!state.selected) return;
  state.selected = null;
  $('#drawer').classList.remove('on'); $('#drawer').setAttribute('aria-hidden', 'true'); $('#drawer').inert = true;
  $('#scrim').classList.remove('on');
  // The table re-renders often, so find the same row again by its id if the old node is gone.
  let back = drawerReturn;
  if (back && !document.contains(back) && back.dataset && back.dataset.id) back = document.querySelector(`${back.tagName.toLowerCase()}[data-id="${back.dataset.id}"]`);
  if (back && document.contains(back)) back.focus(); else if (document.activeElement) document.activeElement.blur();
  drawerReturn = null;
  schedule();
}
// Keep keyboard focus inside the open drawer.
$('#drawer').addEventListener('keydown', ev => {
  if (ev.key !== 'Tab') return;
  const f = [...$('#drawer').querySelectorAll('button:not([disabled]),a[href],summary')];
  if (!f.length) return;
  const first = f[0], last = f[f.length - 1];
  if (ev.shiftKey && document.activeElement === first) { ev.preventDefault(); last.focus(); }
  else if (!ev.shiftKey && document.activeElement === last) { ev.preventDefault(); first.focus(); }
});
