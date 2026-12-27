#pragma once

#include <string>

namespace desktop {

inline const char* kEmbeddedUiPart1 = R"HTML(<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>VeilDNS Desktop</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 108 108'%3E%3Crect width='108' height='108' rx='22' fill='%230D0D0F'/%3E%3Cpath d='M54 22L80 31v23c0 15-10.5 27-26 33-15.5-6-26-18-26-33V31l26-9z' fill='%2318181D' stroke='%23fff' stroke-width='4' stroke-linejoin='round'/%3E%3Cpath d='M40.5 43.5L54 67.5l13.5-24' fill='none' stroke='%23fff' stroke-width='5.5' stroke-linecap='round' stroke-linejoin='round'/%3E%3Ccircle cx='40.5' cy='43.5' r='4.6' fill='%23E91E5A'/%3E%3Ccircle cx='67.5' cy='43.5' r='4.6' fill='%23E91E5A'/%3E%3Ccircle cx='54' cy='67.5' r='5.2' fill='%23E91E5A'/%3E%3C/svg%3E"/>
<style>
  :root {
    color-scheme: dark;
    --bg: #0D0D0F;
    --card: #1C1C20;
    --elev: #242429;
    --accent: #E91E5A;
    --blue: #0A84FF;
    --green: #34C759;
    --amber: #FF9F0A;
    --text: #FFFFFF;
    --sec: rgba(255,255,255,0.65);
    --border: rgba(255,255,255,0.08);
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
    padding: 10px 12px 66px;
    background-image: radial-gradient(circle at 50% 0%, rgba(233,30,90,0.12), transparent 55%);
  }
  .tnum { font-variant-numeric: tabular-nums; }
  .wrap { max-width: 640px; margin: 0 auto; }
  header {
    display: flex; align-items: center; justify-content: space-between;
    gap: 8px; margin-bottom: 10px; flex-wrap: wrap;
  }
  .brand { display: flex; align-items: center; gap: 8px; font-size: 16px; font-weight: 700; }
  .shield {
    width: 24px; height: 24px; border-radius: 7px; background: var(--card);
    border: 1px solid var(--border); display: grid; place-items: center; color: var(--accent);
    font-weight: 900; font-size: 13px;
  }
  .h-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .badge {
    font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 99px;
    background: rgba(52,199,89,0.15); color: var(--green);
  }
  .badge.warn { background: rgba(233,30,90,0.18); color: var(--accent); }
  .card {
    background: var(--card); border: 1px solid var(--border);
    border-radius: 13px; padding: 10px 12px; margin-bottom: 9px;
  }
  .card h3 { font-size: 12.5px; font-weight: 700; margin-bottom: 7px; color: #fff; }
  .row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  .grid2 { display: grid; grid-template-columns: repeat(2, minmax(0,1fr)); gap: 2px 10px; }
  .grid4 { display: grid; grid-template-columns: repeat(4, minmax(0,1fr)); gap: 7px; }
  .stat {
    background: var(--elev); border-radius: 9px; padding: 7px 9px;
  }
  .stat .lbl { font-size: 10.5px; color: var(--sec); margin-bottom: 1px; }
  .stat .val { font-size: 16px; font-weight: 700; }
  .kv { font-size: 12px; color: var(--sec); line-height: 1.45; }
  .ok { color: var(--green); font-weight: 600; }
  .err { color: var(--accent); font-weight: 600; }
  button {
    border: 0; border-radius: 8px; padding: 6px 10px; font-size: 12px;
    font-weight: 600; color: #fff; background: var(--elev); cursor: pointer;
    transition: opacity .15s ease;
  }
  button:hover { opacity: 0.9; }
  button:disabled { opacity: 0.45; cursor: default; }
  .btn-primary { background: var(--blue); }
  .btn-accent { background: var(--accent); }
  .btn-green { background: var(--green); color: #05160A; }
  select, input[type=text], textarea {
    width: 100%; background: #141418; color: #fff; border: 1px solid var(--border);
    border-radius: 8px; padding: 6px 8px; font-size: 12px; font-family: inherit;
  }
  textarea { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11.5px; resize: vertical; }
  label.chk {
    display: flex; align-items: center; gap: 6px; font-size: 12px; color: #eee;
    padding: 3px 0; cursor: pointer; user-select: none;
  }
  input[type=checkbox], input[type=radio] { accent-color: var(--accent); width: 14px; height: 14px; }
  .console {
    background: #0F0F13; border: 1px solid var(--border); border-radius: 9px;
    padding: 7px 9px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 11px; color: #D4D4DB; max-height: 125px; overflow-y: auto; line-height: 1.4;
    white-space: pre-wrap;
  }
  .srv-item {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    padding: 7px 10px; border-radius: 10px; cursor: pointer;
    border: 1px solid transparent;
    transition: background .12s ease, border-color .12s ease;
  }
  .srv-item:hover { background: rgba(255,255,255,0.05); }
  .srv-item.selected {
    background: rgba(233,30,90,0.14);
    border-color: rgba(233,30,90,0.55);
  }
  .srv-radio {
    width: 15px; height: 15px; border-radius: 50%; flex-shrink: 0;
    border: 2px solid rgba(255,255,255,0.35); display: grid; place-items: center;
  }
  .srv-item.selected .srv-radio {
    border-color: var(--accent);
  }
  .srv-item.selected .srv-radio::after {
    content: ""; width: 7px; height: 7px; border-radius: 50%; background: var(--accent);
  }
  .srv-meta { display: flex; flex-direction: column; min-width: 0; flex: 1; }
  .srv-url { font-size: 11px; color: var(--sec); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .lat { font-size: 11px; font-weight: 700; padding: 3px 7px; border-radius: 6px; white-space: nowrap; }
  .lat.good { background: rgba(52,199,89,0.16); color: var(--green); }
  .lat.mid { background: rgba(255,159,10,0.16); color: var(--amber); }
  .lat.bad { background: rgba(233,30,90,0.18); color: var(--accent); }
  .log-row {
    background: var(--elev); border-radius: 10px; padding: 9px 11px; margin-bottom: 8px;
  }
  .chip { font-size: 11px; padding: 4px 8px; border-radius: 6px; background: #141418; }
  .tabs {
    position: fixed; left: 50%; bottom: 10px; transform: translateX(-50%);
    display: flex; gap: 3px; padding: 4px; border-radius: 999px;
    background: #000; border: 1px solid rgba(255,255,255,0.12);
    box-shadow: 0 8px 22px rgba(0,0,0,0.6); width: min(340px, calc(100% - 20px));
  }
  .tab {
    flex: 1; background: transparent; color: rgba(255,255,255,0.72);
    border-radius: 999px; padding: 7px 10px; font-size: 11.5px; font-weight: 600;
  }
  .tab.active { background: rgba(233,30,90,0.2); color: var(--accent); }
  .toast {
    position: fixed; top: 14px; left: 50%; transform: translateX(-50%);
    background: rgba(0,0,0,0.92); border: 1px solid rgba(255,255,255,0.15);
    padding: 8px 16px; border-radius: 99px; font-size: 13px; font-weight: 600;
    display: none; z-index: 99;
  }
  .hidden { display: none !important; }
</style>
</head>
<body>
<div id="toast" class="toast"></div>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="shield" style="padding:2px;background:transparent;border:0;"><svg viewBox="0 0 108 108" width="24" height="24"><rect width="108" height="108" rx="22" fill="#0D0D0F"/><path d="M54 22L80 31v23c0 15-10.5 27-26 33-15.5-6-26-18-26-33V31l26-9z" fill="#18181D" stroke="#fff" stroke-width="4" stroke-linejoin="round"/><path d="M40.5 43.5L54 67.5l13.5-24" fill="none" stroke="#fff" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/><circle cx="40.5" cy="43.5" r="4.6" fill="#E91E5A"/><circle cx="67.5" cy="43.5" r="4.6" fill="#E91E5A"/><circle cx="54" cy="67.5" r="5.2" fill="#E91E5A"/></svg></div>
      <span>VeilDNS <span style="font-size:12px;color:var(--sec);font-weight:500;">Desktop 1.0</span></span>
    </div>
    <div class="h-actions">
      <button onclick="copyCfg()" id="btnCopyCfg">Копировать конфиг</button>
      <button onclick="pasteCfg()" id="btnPasteCfg">Вставить конфиг</button>
      <span id="adminBadge" class="badge">права</span>
    </div>
  </header>

  <!-- TAB 1: HOME / STATUS (SecureDNS-inspired) -->
  <section id="tab-home">
    <div class="card">
      <div class="row" style="margin-bottom:8px;">
        <h3 style="margin:0;" id="tStatusTitle">Текущее состояние</h3>
        <button onclick="restoreBrowserDoh()" style="font-size:12px;padding:5px 10px;">Вернуть DoH браузерам</button>
      </div>
      <div class="kv" id="statusLines"></div>
      <div class="grid4" style="margin-top:12px;">
        <div class="stat"><div class="lbl">Запросов</div><div class="val tnum" id="stTotal">0</div></div>
        <div class="stat"><div class="lbl">Реклама</div><div class="val tnum" style="color:var(--accent)" id="stAds">0</div></div>
        <div class="stat"><div class="lbl">AI-запросы</div><div class="val tnum" style="color:var(--blue)" id="stAi">0</div></div>
        <div class="stat"><div class="lbl">Anti-Leak / Кэш</div><div class="val tnum" style="color:var(--green)" id="stLeakCache">0 / 0</div></div>
      </div>
    </div>

    <div class="card">
      <h3>Сетевой адаптер</h3>
      <select id="adapterSel" onchange="saveFlags()"></select>
      <div class="grid2" style="margin-top:10px;">
        <label class="chk"><input type="checkbox" id="chkAdBlock" onchange="saveFlags()"> Блокировка рекламы</label>
        <label class="chk"><input type="checkbox" id="chkAiSplit" onchange="saveFlags()"> Раздельный AI DNS</label>
        <label class="chk"><input type="checkbox" id="chkAntiLeak" onchange="saveFlags()"> Блок IPv6/QUIC (AAAA/SVCB)</label>
        <label class="chk"><input type="checkbox" id="chkFrag" onchange="saveFlags()"> Резать ClientHello по 3 байта</label>
        <label class="chk"><input type="checkbox" id="chkVerifyTls" onchange="saveFlags()"> Проверять TLS-сертификат</label>
        <label class="chk"><input type="checkbox" id="chkQuicFw" onchange="saveFlags()"> Блок UDP:443 QUIC в Firewall</label>
        <label class="chk"><input type="checkbox" id="chkBrowserDoh" onchange="saveFlags()"> Откл. встроенный DoH браузеров</label>
        <label class="chk"><input type="checkbox" id="chkAutostart" onchange="saveFlags()"> Автозапуск с Windows</label>
        <label class="chk"><input type="checkbox" id="chkTray" onchange="saveFlags()"> Сворачивать в трей</label>
      </div>
      <div class="row" style="margin-top:12px;">
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn-primary" id="btnStart" onclick="toggleStart(true)">Включить защиту DNS</button>
          <button id="btnStop" onclick="toggleStart(false)">Отключить</button>
          <button onclick="runCheck()">Проверить</button>
          <button onclick="runPorts()">Тест портов</button>
        </div>
        <button onclick="clearCache()">Сбросить кэш</button>
      </div>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom:8px;">
        <h3 style="margin:0;">Журнал событий</h3>
        <div style="display:flex;gap:6px;">
          <button onclick="clearEvents()" style="padding:5px 10px;font-size:12px;">Очистить</button>
          <button onclick="saveEventsTxt()" style="padding:5px 10px;font-size:12px;">Сохранить (.txt)</button>
        </div>
      </div>
      <div id="eventConsole" class="console">Готово к работе.</div>
    </div>
  </section>

  <!-- TAB 2: DOMAINS & SERVERS -->
  <section id="tab-domains" class="hidden">
    <div class="card">
      <div class="row" style="margin-bottom:8px;">
        <h3 style="margin:0;">AI / SmartDNS сервер</h3>
        <button class="btn-primary" id="btnPing" onclick="pingAll()" style="padding:6px 11px;font-size:12px;">Проверить задержку</button>
      </div>
      <div id="aiServers"></div>
    </div>

    <div class="card">
      <h3>Основной DNS сервер</h3>
      <div id="defServers"></div>
    </div>

    <div class="card">
      <h3>AI-домены (*. автоматически)</h3>
      <textarea id="aiDomainsTxt" rows="6"></textarea>
      <h3 style="margin-top:10px;">Исключения (Whitelist)</h3>
      <textarea id="whitelistTxt" rows="3"></textarea>
      <h3 style="margin-top:10px;">Ручные правила AdBlock</h3>
      <textarea id="adRulesTxt" rows="3"></textarea>
      <button class="btn-accent" style="width:100%;margin-top:10px;" onclick="saveLists()">Сохранить правила</button>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom:6px;">
        <h3 style="margin:0;">AI-категории (v2fly)</h3>
        <button class="btn-primary" id="btnUpdAi" onclick="updateAiCats()" style="padding:6px 11px;font-size:12px;">Обновить AI-категории</button>
      </div>
      <div id="aiCats" class="grid2"></div>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom:6px;">
        <h3 style="margin:0;">Списки AdBlock</h3>
        <button id="btnUpdAd" onclick="updateAdLists()" style="padding:6px 11px;font-size:12px;">Обновить списки</button>
      </div>
      <div id="adLists"></div>
    </div>
  </section>

  <!-- TAB 3: LIVE LOGS & SETTINGS -->
  <section id="tab-logs" class="hidden">
    <div class="card">
      <div class="row">
        <label class="chk"><input type="checkbox" id="chkLogging" onchange="saveFlags()"> Вести журнал DNS</label>
        <div style="display:flex;gap:8px;align-items:center;">
          <span class="kv" id="ramText">RAM: 0.0 MB</span>
          <button onclick="clearLogs()" style="padding:5px 10px;font-size:12px;">Очистить</button>
        </div>
      </div>
    </div>
    <div id="dnsLogs"></div>
  </section>
</div>

<nav class="tabs">
  <button class="tab active" onclick="switchTab('home', this)">Главная</button>
  <button class="tab" onclick="switchTab('domains', this)">Домены</button>
  <button class="tab" onclick="switchTab('logs', this)">Журнал</button>
</nav>
)HTML";

inline const char* kEmbeddedUiPart2 = R"HTML(
<script>
let currentTab = 'home';
let latencies = {};
let lastState = null;

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  setTimeout(() => { el.style.display = 'none'; }, 2400);
}

function switchTab(name, btn) {
  currentTab = name;
  document.querySelectorAll('section').forEach(s => s.classList.add('hidden'));
  document.getElementById('tab-' + name).classList.remove('hidden');
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  pollStatus();
}

async function api(path, method='GET', body=null) {
  const opt = { method, headers: {} };
  if (body !== null) {
    opt.headers['Content-Type'] = 'application/json';
    opt.body = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const r = await fetch(path, opt);
  return r.json();
}

function latBadge(id) {
  if (!(id in latencies)) return '';
  const ms = latencies[id];
  if (ms < 0) return '<span class="lat bad tnum">ERR</span>';
  const cls = ms < 250 ? 'good' : (ms < 600 ? 'mid' : 'bad');
  return `<span class="lat ${cls} tnum">${ms} ms</span>`;
}

function renderServers(data) {
  const cfg = data.config || {};
  const aiEl = document.getElementById('aiServers');
  aiEl.innerHTML = data.aiUpstreams.map(u => {
    const sel = cfg.aiUpstreamId === u.id;
    return `
    <div class="srv-item ${sel ? 'selected' : ''}" onclick="selectUpstream('ai','${u.id}')">
      <div class="srv-radio"></div>
      <div class="srv-meta"><span>${u.name}</span><span class="srv-url">${u.endpoint}</span></div>
      ${latBadge(u.id)}
    </div>`;
  }).join('');

  const defEl = document.getElementById('defServers');
  defEl.innerHTML = data.defaultUpstreams.map(u => {
    const sel = cfg.defaultUpstreamId === u.id;
    return `
    <div class="srv-item ${sel ? 'selected' : ''}" onclick="selectUpstream('def','${u.id}')">
      <div class="srv-radio"></div>
      <div class="srv-meta"><span>${u.name}</span></div>
      ${latBadge(u.id)}
    </div>`;
  }).join('');
}

async function loadInitial() {
  const data = await api('/api/state?includeLogs=0');
  lastState = data;
  const c = data.config;

  document.getElementById('chkAdBlock').checked = c.adBlockEnabled;
  document.getElementById('chkAiSplit').checked = c.aiSplitEnabled;
  document.getElementById('chkAntiLeak').checked = c.antiLeakEnabled;
  document.getElementById('chkFrag').checked = c.tlsFragmentEnabled;
  document.getElementById('chkVerifyTls').checked = c.verifyTlsCert;
  document.getElementById('chkQuicFw').checked = c.blockQuicFirewall;
  document.getElementById('chkBrowserDoh').checked = c.disableBrowserDoh;
  document.getElementById('chkAutostart').checked = c.autostart;
  document.getElementById('chkTray').checked = c.minimizeToTray;
  document.getElementById('chkLogging').checked = c.loggingEnabled;

  document.getElementById('aiDomainsTxt').value = (c.aiDomains || []).join('\n');
  document.getElementById('whitelistTxt').value = (c.whitelistDomains || []).join('\n');
  document.getElementById('adRulesTxt').value = (c.customAdBlockRules || []).join('\n');

  const sel = document.getElementById('adapterSel');
  sel.innerHTML = (data.adapters || []).map(a =>
    `<option value="${a.alias}" ${a.alias===c.selectedAdapter?'selected':''}>${a.alias} — ${a.description}</option>`
  ).join('');

  document.getElementById('aiCats').innerHTML = (c.aiCategories || []).map(cat =>
    `<label class="chk"><input type="checkbox" ${cat.enabled?'checked':''} onchange="toggleCat('${cat.id}',this.checked)"> ${cat.name}</label>`
  ).join('');

  document.getElementById('adLists').innerHTML = (c.adBlockLists || []).map(l =>
    `<label class="chk"><input type="checkbox" ${l.enabled?'checked':''} onchange="toggleAdList('${l.id}',this.checked)"> ${l.name}</label>`
  ).join('');

  renderServers(data);
  applyStatusView(data);
}

function applyStatusView(data) {
  const ab = document.getElementById('adminBadge');
  ab.textContent = data.isAdmin ? 'права ✓' : 'без прав';
  ab.className = data.isAdmin ? 'badge' : 'badge warn';

  const st = data.stats;
  document.getElementById('stTotal').textContent = st.totalQueries;
  document.getElementById('stAds').textContent = st.adsBlocked;
  document.getElementById('stAi').textContent = st.aiRouted;
  document.getElementById('stLeakCache').textContent = st.antiLeakBlocked + ' / ' + st.cacheHits;
  document.getElementById('ramText').textContent = 'RAM: ' + (st.memoryBytes / (1024*1024)).toFixed(1) + ' MB';

  const proxyTxt = data.running
    ? `<span class="ok">работает на 127.0.0.1:53${data.ipv6 ? ' + [::1]:53' : ''} ✓</span>`
    : `<span class="err">остановлен</span>`;
  const dohTxt = data.browserDohDisabled
    ? `<span class="ok">отключён политикой (трафик идёт через VeilDNS ✓)</span>`
    : `активен (стандартный)`;
  document.getElementById('statusLines').innerHTML =
    `Прокси: ${proxyTxt}<br>` +
    `Браузеры (DoH): ${dohTxt}<br>` +
    `Кэш: ${st.cacheEntries} зап. | Домены AdBlock: ${st.domainCount} | AI: ${st.aiDomainCount}`;

  const evEl = document.getElementById('eventConsole');
  evEl.textContent = (data.events && data.events.length) ? data.events.join('\n') : 'Готово к работе.';
  evEl.scrollTop = evEl.scrollHeight;

  if (currentTab === 'logs') {
    const box = document.getElementById('dnsLogs');
    box.innerHTML = (data.logs || []).map(l => `
      <div class="log-row">
        <div class="row">
          <strong style="font-size:13px;">${l.domain}</strong>
          <span class="tnum" style="font-size:11px;color:var(--sec);">${l.qtypeLabel} • ${l.actionLabel}</span>
        </div>
        <div style="display:flex;gap:6px;margin-top:6px;">
          <button class="chip" onclick="quickRule(0,'${l.domain}')">В белый</button>
          <button class="chip" onclick="quickRule(1,'${l.domain}')">В AI</button>
          <button class="chip" onclick="quickRule(2,'${l.domain}')">В блок</button>
        </div>
      </div>`).join('');
  }
}

async function pollStatus() {
  if (currentTab === 'domains') return; // Zero background polling on Domains tab
  try {
    const inc = currentTab === 'logs' ? 1 : 0;
    const data = await api('/api/state?includeLogs=' + inc);
    lastState = data;
    applyStatusView(data);
  } catch (_) {}
}

async function saveFlags() {
  const body = {
    selectedAdapter: document.getElementById('adapterSel').value,
    adBlockEnabled: document.getElementById('chkAdBlock').checked,
    aiSplitEnabled: document.getElementById('chkAiSplit').checked,
    antiLeakEnabled: document.getElementById('chkAntiLeak').checked,
    tlsFragmentEnabled: document.getElementById('chkFrag').checked,
    verifyTlsCert: document.getElementById('chkVerifyTls').checked,
    blockQuicFirewall: document.getElementById('chkQuicFw').checked,
    disableBrowserDoh: document.getElementById('chkBrowserDoh').checked,
    autostart: document.getElementById('chkAutostart').checked,
    minimizeToTray: document.getElementById('chkTray').checked,
    loggingEnabled: document.getElementById('chkLogging').checked
  };
  await api('/api/flags', 'POST', body);
  toast('Настройки сохранены');
  pollStatus();
}

async function selectUpstream(kind, id) {
  await api('/api/upstream', 'POST', { kind, id });
  loadInitial();
}

async function toggleStart(on) {
  const r = await api(on ? '/api/start' : '/api/stop', 'POST');
  toast(r.message || (on ? 'Запущено' : 'Остановлено'));
  pollStatus();
}

async function runCheck() {
  toast('Проверка...');
  const r = await api('/api/diagnose', 'POST');
  toast(r.message);
  pollStatus();
}

async function runPorts() {
  toast('Тест портов...');
  await api('/api/test_ports', 'POST');
  pollStatus();
}

async function clearCache() { await api('/api/clear_cache', 'POST'); toast('Кэш очищен'); pollStatus(); }
async function clearLogs() { await api('/api/clear_logs', 'POST'); pollStatus(); }
async function clearEvents() { await api('/api/clear_events', 'POST'); pollStatus(); }
async function restoreBrowserDoh() { const r = await api('/api/restore_browser_doh', 'POST'); toast(r.message); pollStatus(); }
async function saveEventsTxt() { const r = await api('/api/save_events', 'POST'); toast(r.message); }

async function pingAll() {
  const btn = document.getElementById('btnPing');
  btn.disabled = true; btn.textContent = 'Проверка...';
  const r = await api('/api/ping', 'POST');
  latencies = r.latencies || {};
  btn.disabled = false; btn.textContent = 'Проверить задержку';
  if (lastState) renderServers(lastState);
}

async function saveLists() {
  await api('/api/lists', 'POST', {
    aiDomains: document.getElementById('aiDomainsTxt').value,
    whitelistDomains: document.getElementById('whitelistTxt').value,
    customAdBlockRules: document.getElementById('adRulesTxt').value
  });
  toast('Правила сохранены');
}

async function toggleCat(id, enabled) {
  await api('/api/toggle_ai_cat', 'POST', { id, enabled });
}
async function toggleAdList(id, enabled) {
  await api('/api/toggle_ad_list', 'POST', { id, enabled });
}

async function updateAiCats() {
  const btn = document.getElementById('btnUpdAi');
  btn.disabled = true; btn.textContent = '...';
  const r = await api('/api/update_ai_categories', 'POST');
  btn.disabled = false; btn.textContent = 'Обновить AI-категории';
  toast('AI-категории обновлены: ' + r.count);
}

async function updateAdLists() {
  const btn = document.getElementById('btnUpdAd');
  btn.disabled = true; btn.textContent = '...';
  const r = await api('/api/update_ad_lists', 'POST');
  btn.disabled = false; btn.textContent = 'Обновить списки';
  toast('AdBlock обновлён: ' + r.count);
}

async function quickRule(listType, domain) {
  await api('/api/quick_rule', 'POST', { listType, domain });
  toast('Правило добавлено: ' + domain);
}

async function copyCfg() { await api('/api/copy_config', 'POST'); toast('Конфиг скопирован'); }
async function pasteCfg() {
  const r = await api('/api/paste_config', 'POST');
  toast(r.ok ? 'Конфиг применён' : 'Неверный формат конфига');
  if (r.ok) loadInitial();
}

if (window.outerWidth > 720 || window.outerHeight > 700) {
  try { window.resizeTo(676, 656); } catch (_) {}
}
loadInitial();
setInterval(pollStatus, 1800);
</script>
</body>
</html>
)HTML";

inline std::string embeddedUiHtml() {
    std::string out;
    out.reserve(24576);
    out.append(kEmbeddedUiPart1);
    out.append(kEmbeddedUiPart2);
    return out;
}

} // namespace desktop
