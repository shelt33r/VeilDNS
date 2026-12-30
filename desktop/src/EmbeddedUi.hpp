#pragma once

#include <string>

namespace desktop {

inline const char* kEmbeddedUiPart1 = R"HTML(<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>VeilDNS Desktop</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 1024 1024'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='270' y1='512' x2='754' y2='512' gradientUnits='userSpaceOnUse'%3E%3Cstop offset='0' stop-color='%23FF2D55'/%3E%3Cstop offset='.45' stop-color='%23FF6B81'/%3E%3Cstop offset='1' stop-color='%23FFB3C1'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='1024' height='1024' rx='224' fill='%230D0D0F'/%3E%3Cpath d='M499.1,247.2 Q512,242.5 524.9,247.2 L712.9,316 Q737.5,325 737.5,351.2 L737.5,507.2 Q737.5,515 734.4,522.2 L674,660.8 Q670,670 662,676 L534.4,770.9 Q512,787.5 489.6,770.9 L362,676 Q354,670 350,660.8 L289.6,522.2 Q286.5,515 286.5,507.2 L286.5,351.2 Q286.5,325 311.1,316 Z' fill='none' stroke='url(%23g)' stroke-width='32' stroke-linecap='round' stroke-linejoin='round'/%3E%3Cpath d='M512,260 L512,770' stroke='url(%23g)' stroke-width='20' stroke-linejoin='round'/%3E%3Cpath d='M412.5,605 L412.5,400 M367.5,450 L412.5,397.5 L457.5,450' fill='none' stroke='url(%23g)' stroke-width='27' stroke-linecap='round' stroke-linejoin='round'/%3E%3Cg fill='url(%23g)' fill-opacity='.76'%3E%3Cpath d='M525,287 L617.8,323.6 L525,352.1 Z'/%3E%3Cpath d='M663.4,341.6 L697.5,355 L697.5,409.1 L525,462.1 L525,384.1 Z'/%3E%3Cpath d='M697.5,441.1 L697.5,510 L692.9,520.5 L525,572.1 L525,494.1 Z'/%3E%3Cpath d='M676.8,557.5 L637.5,647.5 L525,735 L525,604.1 Z'/%3E%3C/g%3E%3C/svg%3E"/>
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
  .chip {
    font-size: 11px; padding: 4px 8px; border-radius: 6px; background: #141418;
    border: 1px solid transparent; transition: background .12s ease, border-color .12s ease;
  }
  .chip.active-white {
    background: rgba(52,199,89,0.2); color: var(--green); border-color: rgba(52,199,89,0.55); opacity: 1;
  }
  .chip.active-ai {
    background: rgba(10,132,255,0.22); color: #5AC8FA; border-color: rgba(10,132,255,0.55); opacity: 1;
  }
  .chip.active-block {
    background: rgba(233,30,90,0.22); color: var(--accent); border-color: rgba(233,30,90,0.55); opacity: 1;
  }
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
)HTML";

inline const char* kEmbeddedUiPart1b = R"HTML(
<body>
<div id="toast" class="toast"></div>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="shield" style="padding:2px;background:transparent;border:0;"><svg viewBox="0 0 1024 1024" width="24" height="24"><defs><linearGradient id="vg" x1="270" y1="512" x2="754" y2="512" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#FF2D55"/><stop offset=".45" stop-color="#FF6B81"/><stop offset="1" stop-color="#FFB3C1"/></linearGradient></defs><rect width="1024" height="1024" rx="224" fill="#0D0D0F"/><path d="M499.1,247.2 Q512,242.5 524.9,247.2 L712.9,316 Q737.5,325 737.5,351.2 L737.5,507.2 Q737.5,515 734.4,522.2 L674,660.8 Q670,670 662,676 L534.4,770.9 Q512,787.5 489.6,770.9 L362,676 Q354,670 350,660.8 L289.6,522.2 Q286.5,515 286.5,507.2 L286.5,351.2 Q286.5,325 311.1,316 Z" fill="none" stroke="url(#vg)" stroke-width="32" stroke-linecap="round" stroke-linejoin="round"/><path d="M512,260 L512,770" stroke="url(#vg)" stroke-width="20" stroke-linejoin="round"/><path d="M412.5,605 L412.5,400 M367.5,450 L412.5,397.5 L457.5,450" fill="none" stroke="url(#vg)" stroke-width="27" stroke-linecap="round" stroke-linejoin="round"/><g fill="url(#vg)" fill-opacity=".76"><path d="M525,287 L617.8,323.6 L525,352.1 Z"/><path d="M663.4,341.6 L697.5,355 L697.5,409.1 L525,462.1 L525,384.1 Z"/><path d="M697.5,441.1 L697.5,510 L692.9,520.5 L525,572.1 L525,494.1 Z"/><path d="M676.8,557.5 L637.5,647.5 L525,735 L525,604.1 Z"/></g></svg></div>
      <span>VeilDNS <span style="font-size:12px;color:var(--sec);font-weight:500;">Desktop 1.0</span></span>
    </div>
    <div class="h-actions">
      <button onclick="toggleLang()" id="btnLang" title="Language">EN</button>
      <button onclick="copyCfg()" id="btnCopyCfg" data-i18n="copyCfg">Копировать конфиг</button>
      <button onclick="pasteCfg()" id="btnPasteCfg" data-i18n="pasteCfg">Вставить конфиг</button>
      <span id="adminBadge" class="badge">права</span>
    </div>
  </header>

  <!-- TAB 1: HOME / STATUS (SecureDNS-inspired) -->
  <section id="tab-home">
    <div class="card">
      <div class="row" style="margin-bottom:8px;">
        <h3 style="margin:0;" id="tStatusTitle" data-i18n="statusTitle">Текущее состояние</h3>
        <button onclick="restoreBrowserDoh()" data-i18n="restoreDoh" style="font-size:12px;padding:5px 10px;">Вернуть DoH браузерам</button>
      </div>
      <div class="kv" id="statusLines"></div>
      <div class="grid4" style="margin-top:12px;">
        <div class="stat"><div class="lbl" data-i18n="stTotalLbl">Запросов</div><div class="val tnum" id="stTotal">0</div></div>
        <div class="stat"><div class="lbl" data-i18n="stAdsLbl">Реклама</div><div class="val tnum" style="color:var(--accent)" id="stAds">0</div></div>
        <div class="stat"><div class="lbl" data-i18n="stAiLbl">AI-запросы</div><div class="val tnum" style="color:var(--blue)" id="stAi">0</div></div>
        <div class="stat"><div class="lbl" data-i18n="stLeakLbl">Anti-Leak / Кэш</div><div class="val tnum" style="color:var(--green)" id="stLeakCache">0 / 0</div></div>
      </div>
    </div>

    <div class="card">
      <h3 data-i18n="adapterTitle">Сетевой адаптер</h3>
      <select id="adapterSel" onchange="saveFlags()"></select>
      <div class="grid2" style="margin-top:10px;">
        <label class="chk"><input type="checkbox" id="chkAdBlock" onchange="saveFlags()"> <span data-i18n="chkAdBlock">Блокировка рекламы</span></label>
        <label class="chk"><input type="checkbox" id="chkAiSplit" onchange="saveFlags()"> <span data-i18n="chkAiSplit">Раздельный AI DNS</span></label>
        <label class="chk"><input type="checkbox" id="chkAntiLeak" onchange="saveFlags()"> <span data-i18n="chkAntiLeak">Блок IPv6/QUIC (AAAA/SVCB)</span></label>
        <label class="chk"><input type="checkbox" id="chkFrag" onchange="saveFlags()"> <span data-i18n="chkFrag">Резать ClientHello по 3 байта</span></label>
        <label class="chk"><input type="checkbox" id="chkVerifyTls" onchange="saveFlags()"> <span data-i18n="chkVerifyTls">Проверять TLS-сертификат</span></label>
        <label class="chk"><input type="checkbox" id="chkQuicFw" onchange="saveFlags()"> <span data-i18n="chkQuicFw">Блок UDP:443 QUIC в Firewall</span></label>
        <label class="chk"><input type="checkbox" id="chkBrowserDoh" onchange="saveFlags()"> <span data-i18n="chkBrowserDoh">Откл. встроенный DoH браузеров</span></label>
        <label class="chk"><input type="checkbox" id="chkWebRtc" onchange="saveFlags()"> <span data-i18n="chkWebRtc">Защита от утечки WebRTC</span></label>
        <label class="chk"><input type="checkbox" id="chkRebind" onchange="saveFlags()"> <span data-i18n="chkRebind">Защита от DNS Rebinding</span></label>
        <label class="chk"><input type="checkbox" id="chkAutostart" onchange="saveFlags()"> <span data-i18n="chkAutostart">Автозапуск с Windows</span></label>
        <label class="chk"><input type="checkbox" id="chkTray" onchange="saveFlags()"> <span data-i18n="chkTray">Сворачивать в трей</span></label>
      </div>
      <div class="row" style="margin-top:12px;">
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn-primary" id="btnStart" onclick="toggleStart(true)" data-i18n="btnStart">Включить защиту DNS</button>
          <button id="btnStop" onclick="toggleStart(false)" data-i18n="btnStop">Отключить</button>
          <button onclick="runCheck()" data-i18n="btnCheck">Проверить</button>
          <button onclick="runPorts()" data-i18n="btnPorts">Тест портов</button>
        </div>
        <button onclick="clearCache()" data-i18n="btnClearCache">Сбросить кэш</button>
      </div>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom:6px;">
        <h3 style="margin:0;">Cloudflare WARP (WireGuard)</h3>
        <span id="warpBadge" class="badge warn">Отключён</span>
      </div>
      <div class="grid2" style="align-items:center;">
        <label class="chk"><input type="checkbox" id="chkWarpEnabled" onchange="saveFlags()"> <span data-i18n="chkWarp">Включить WARP (MTU 1280)</span></label>
        <select id="warpModeSel" onchange="saveFlags()">
          <option value="split" data-i18n="warpOptSplit">Split — только AI/зарубежные домены</option>
          <option value="global" data-i18n="warpOptFull">Global — весь трафик системы</option>
          <option value="warp_only" data-i18n="warpOptOnly">WARP Only — без Split-DNS</option>
        </select>
      </div>
      <div class="grid2" style="align-items:center;margin-top:6px;">
        <select id="wgProviderSel" onchange="saveFlags()">
          <option value="warp" data-i18n="wgProvWarp">Cloudflare WARP</option>
          <option value="custom" data-i18n="wgProvCustom">Custom WireGuard (.conf)</option>
        </select>
        <label class="btn-like" style="font-size:12px;cursor:pointer;text-align:center;">
          <span data-i18n="btnLoadWgConf">Загрузить .conf</span>
          <input type="file" accept=".conf,.txt" style="display:none;" onchange="loadWgConfFile(this)">
        </label>
      </div>
      <div id="customWgBox" class="hidden" style="margin-top:8px;">
        <textarea id="wgConfTxt" rows="4" placeholder="[Interface]&#10;PrivateKey = ...&#10;Address = 10.0.0.2/32&#10;[Peer]&#10;PublicKey = ...&#10;Endpoint = host:51820&#10;AllowedIPs = 0.0.0.0/0"></textarea>
        <div class="row" style="margin-top:6px;">
          <button class="btn-primary" onclick="importWgConf()" data-i18n="btnImportWg">Импортировать WireGuard .conf</button>
        </div>
      </div>
      <div class="kv" id="warpInfo" style="margin-top:6px;"></div>
      <div class="row" style="margin-top:8px;">
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="chip" onclick="setQuickWarp('off')" data-i18n="warpOff">Выкл</button>
          <button class="chip" onclick="setQuickWarp('split')">Split</button>
          <button class="chip" onclick="setQuickWarp('global')">Global</button>
          <button id="btnWarpRegen" onclick="regenerateWarp()" data-i18n="btnWarpRegen">Обновить ключи</button>
          <button id="btnDiag" onclick="runDiagnostics()" data-i18n="btnDiag">Диагностика</button>
          <button class="btn-primary hidden" id="btnInstallWintun" onclick="installWintun()" data-i18n="btnInstallWintun">Скачать wintun.dll</button>
        </div>
      </div>
      <div class="kv" id="diagOut" style="margin-top:6px;"></div>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom:6px;">
        <h3 style="margin:0;" data-i18n="aiCatsTitle">AI-категории (v2fly)</h3>
        <button class="btn-primary" id="btnUpdAiHome" onclick="updateAiCats()" data-i18n="btnUpdAi" style="padding:5px 11px;font-size:12px;">Обновить AI-категории</button>
      </div>
      <div class="kv" id="aiLastUpdatedLbl" style="color:var(--sec);font-size:12px;">—</div>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom:6px;">
        <h3 style="margin:0;" data-i18n="ruleTesterTitle">Проверка правила</h3>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        <input id="testDomainInput" placeholder="chatgpt.com" style="flex:1;" onkeydown="if(event.key==='Enter') testDomain()">
        <select id="testQtypeSel" style="width:92px;">
          <option value="1">A</option>
          <option value="28">AAAA</option>
          <option value="65">HTTPS</option>
          <option value="255">ANY</option>
        </select>
        <button onclick="testDomain()" data-i18n="btnTest">Проверить</button>
      </div>
      <div class="kv" id="testDomainOut" style="margin-top:6px;"></div>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom:8px;">
        <h3 style="margin:0;" data-i18n="eventsTitle">Журнал событий</h3>
        <div style="display:flex;gap:6px;">
          <button onclick="clearEvents()" data-i18n="btnClear" style="padding:5px 10px;font-size:12px;">Очистить</button>
          <button onclick="saveEventsTxt()" data-i18n="btnSaveTxt" style="padding:5px 10px;font-size:12px;">Сохранить (.txt)</button>
        </div>
      </div>
      <div id="eventConsole" class="console"></div>
    </div>
  </section>

  <!-- TAB 2: DOMAINS & SERVERS -->
  <section id="tab-domains" class="hidden">
    <div class="card">
      <div class="row" style="margin-bottom:8px;">
        <h3 style="margin:0;" data-i18n="aiServerTitle">AI / SmartDNS сервер</h3>
        <button class="btn-primary" id="btnPing" onclick="pingAll()" data-i18n="btnPing" style="padding:6px 11px;font-size:12px;">Проверить задержку</button>
      </div>
      <div id="aiServers"></div>
    </div>

    <div class="card">
      <h3 data-i18n="defServerTitle">Основной DNS сервер</h3>
      <div id="defServers"></div>
    </div>

    <div class="card">
      <h3 data-i18n="aiDomainsTitle">AI-домены (*. автоматически)</h3>
      <textarea id="aiDomainsTxt" rows="6"></textarea>
      <h3 style="margin-top:10px;" data-i18n="whitelistTitle">Исключения (Whitelist)</h3>
      <textarea id="whitelistTxt" rows="3"></textarea>
      <h3 style="margin-top:10px;" data-i18n="adRulesTitle">Ручные правила AdBlock</h3>
      <textarea id="adRulesTxt" rows="3"></textarea>
      <button class="btn-accent" style="width:100%;margin-top:10px;" onclick="saveLists()" data-i18n="btnSaveRules">Сохранить правила</button>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom:6px;">
        <h3 style="margin:0;" data-i18n="aiCatsTitle">AI-категории (v2fly)</h3>
        <button class="btn-primary" id="btnUpdAi" onclick="updateAiCats()" data-i18n="btnUpdAi" style="padding:6px 11px;font-size:12px;">Обновить AI-категории</button>
      </div>
      <div id="aiCats" class="grid2"></div>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom:6px;">
        <h3 style="margin:0;" data-i18n="adListsTitle">Списки AdBlock</h3>
        <button id="btnUpdAd" onclick="updateAdLists()" data-i18n="btnUpdAd" style="padding:6px 11px;font-size:12px;">Обновить списки</button>
      </div>
      <div id="adLists"></div>
    </div>
  </section>

  <!-- TAB 3: LIVE LOGS & SETTINGS -->
  <section id="tab-logs" class="hidden">
    <div class="card">
      <div class="row">
        <label class="chk"><input type="checkbox" id="chkLogging" onchange="saveFlags()"> <span data-i18n="chkLogging">Вести журнал DNS</span></label>
        <div style="display:flex;gap:8px;align-items:center;">
          <span class="kv" id="ramText">RAM: 0.0 MB</span>
          <button onclick="clearLogs()" data-i18n="btnClear" style="padding:5px 10px;font-size:12px;">Очистить</button>
        </div>
      </div>
    </div>
    <div id="dnsLogs"></div>
  </section>
</div>

<nav class="tabs">
  <button class="tab active" onclick="switchTab('home', this)" data-i18n="tabHome">Главная</button>
  <button class="tab" onclick="switchTab('domains', this)" data-i18n="tabDomains">Домены</button>
  <button class="tab" onclick="switchTab('logs', this)" data-i18n="tabLogs">Журнал</button>
</nav>
)HTML";

inline const char* kEmbeddedUiPart2 = R"HTML(
<script>
let currentTab = 'home';
let currentLang = 'ru';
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

function escHtml(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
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
  document.getElementById('chkWebRtc').checked = !!c.blockWebRtcLeak;
  document.getElementById('chkRebind').checked = c.dnsRebindingProtection !== false;
  document.getElementById('chkAutostart').checked = c.autostart;
  document.getElementById('chkTray').checked = c.minimizeToTray;
  document.getElementById('chkLogging').checked = c.loggingEnabled;
  document.getElementById('chkWarpEnabled').checked = !!c.warpEnabled;
  document.getElementById('warpModeSel').value = c.warpRoutingMode || 'split';
  document.getElementById('wgProviderSel').value = c.wgProvider || 'warp';
  document.getElementById('customWgBox').classList.toggle('hidden', (c.wgProvider || 'warp') !== 'custom');
  currentLang = (c.language === 'en') ? 'en' : 'ru';
  applyLang();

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
  ab.textContent = data.isAdmin ? t('adminOk') : t('adminNo');
  ab.className = data.isAdmin ? 'badge' : 'badge warn';

  const st = data.stats;
  document.getElementById('stTotal').textContent = st.totalQueries;
  document.getElementById('stAds').textContent = st.adsBlocked;
  document.getElementById('stAi').textContent = st.aiRouted;
  document.getElementById('stLeakCache').textContent = st.antiLeakBlocked + ' / ' + st.cacheHits;
  document.getElementById('ramText').textContent = 'RAM: ' + (st.memoryBytes / (1024*1024)).toFixed(1) + ' MB';

  const bindIp = data.listenIpv4 || '127.0.0.1';
  const proxyTxt = data.running
    ? `<span class="ok">${t('proxyOn')} ${escHtml(bindIp)}:53${data.ipv6 ? ' + [::1]:53' : ''} ✓</span>`
    : `<span class="err">${t('proxyOff')}</span>`;
  const dohTxt = data.browserDohDisabled
    ? `<span class="ok">${t('dohOff')}</span>`
    : t('dohOn');
  const w = data.warp || {};
  let warpLine = '';
  if (w.enabled) {
    const ws = w.connected
      ? `<span class="ok">${t('warpConn')} (${escHtml(w.mode)})</span>`
      : (w.running ? `<span style="color:var(--amber);font-weight:600;">${t('warpConnecting')}</span>` : `<span class="err">${t('proxyOff')}</span>`);
    warpLine = `<br>WARP: ${ws}`;
  }
  const statusHtml =
    `${t('lblProxy')}: ${proxyTxt}<br>` +
    `${t('lblDoh')}: ${dohTxt}<br>` +
    `${t('lblCache')}: ${st.cacheEntries} | AdBlock: ${st.domainCount} | AI: ${st.aiDomainCount}` +
    warpLine;
  const statusEl = document.getElementById('statusLines');
  if (statusEl.dataset.sig !== statusHtml) {
    statusEl.innerHTML = statusHtml;
    statusEl.dataset.sig = statusHtml;
  }
  const aiUpdEl = document.getElementById('aiLastUpdatedLbl');
  if (aiUpdEl) {
    const dt = (data.aiLastUpdated || '').trim();
    aiUpdEl.textContent = dt ? (t('aiUpdatedLbl') + ': ' + dt) : t('aiNeverUpdated');
  }
  renderWarp(w);

  const evEl = document.getElementById('eventConsole');
  const nextEv = (data.events && data.events.length) ? data.events.join('\n') : t('ready');
  if (evEl.textContent !== nextEv) {
    const atBottom = (evEl.scrollHeight - evEl.scrollTop - evEl.clientHeight) < 24;
    evEl.textContent = nextEv;
    if (atBottom) evEl.scrollTop = evEl.scrollHeight;
  }

  if (currentTab === 'logs') {
    const box = document.getElementById('dnsLogs');
    const logs = data.logs || [];
    const cfg = data.config || {};
    const wlSet = new Set((cfg.whitelistDomains || []).map(normDomain));
    const aiSet = new Set((cfg.aiDomains || []).map(normDomain));
    const blkSet = new Set((cfg.customAdBlockRules || []).map(normDomain));
    const listOf = d => {
      const nd = normDomain(d);
      if (wlSet.has(nd)) return 0;
      if (aiSet.has(nd)) return 1;
      if (blkSet.has(nd)) return 2;
      return -1;
    };
    const sig = logs.map(l => `${l.timestamp || ''}|${l.domain}|${l.qtypeLabel}|${l.actionLabel}|${listOf(l.domain)}`).join(';');
    if (box.dataset.sig !== sig) {
      box.dataset.sig = sig;
      box.innerHTML = logs.map(l => {
        const safeDom = escHtml(l.domain);
        const jsDom = escHtml(JSON.stringify(String(l.domain || '')));
        const cur = listOf(l.domain);
        const cls = (idx, activeCls) => cur === idx ? `chip ${activeCls}` : 'chip';
        const lbl = (idx, key) => cur === idx ? `${t(key)} ✓` : t(key);
        const dis = idx => cur === idx ? 'disabled' : '';
        return `
      <div class="log-row">
        <div class="row">
          <strong style="font-size:13px;">${safeDom}</strong>
          <span class="tnum" style="font-size:11px;color:var(--sec);">${escHtml(l.qtypeLabel)} • ${escHtml(l.actionLabel)}</span>
        </div>
        <div style="display:flex;gap:6px;margin-top:6px;">
          <button class="${cls(0,'active-white')}" ${dis(0)} onclick="quickRule(0,${jsDom})">${lbl(0,'chipWhite')}</button>
          <button class="${cls(1,'active-ai')}" ${dis(1)} onclick="quickRule(1,${jsDom})">${lbl(1,'chipAi')}</button>
          <button class="${cls(2,'active-block')}" ${dis(2)} onclick="quickRule(2,${jsDom})">${lbl(2,'chipBlock')}</button>
        </div>
      </div>`;
      }).join('');
    }
  }
}

async function pollStatus() {
  if (document.hidden || currentTab === 'domains') return; // Zero background polling when hidden or on Domains tab
  try {
    const inc = currentTab === 'logs' ? 1 : 0;
    const data = await api('/api/state?includeLogs=' + inc);
    lastState = data;
    applyStatusView(data);
  } catch (_) {}
}

async function saveFlags() {
  const body = {
    language: currentLang,
    selectedAdapter: document.getElementById('adapterSel').value,
    adBlockEnabled: document.getElementById('chkAdBlock').checked,
    aiSplitEnabled: document.getElementById('chkAiSplit').checked,
    antiLeakEnabled: document.getElementById('chkAntiLeak').checked,
    tlsFragmentEnabled: document.getElementById('chkFrag').checked,
    verifyTlsCert: document.getElementById('chkVerifyTls').checked,
    blockQuicFirewall: document.getElementById('chkQuicFw').checked,
    disableBrowserDoh: document.getElementById('chkBrowserDoh').checked,
    blockWebRtcLeak: document.getElementById('chkWebRtc').checked,
    dnsRebindingProtection: document.getElementById('chkRebind').checked,
    autostart: document.getElementById('chkAutostart').checked,
    minimizeToTray: document.getElementById('chkTray').checked,
    loggingEnabled: document.getElementById('chkLogging').checked,
    warpEnabled: document.getElementById('chkWarpEnabled').checked,
    wgProvider: document.getElementById('wgProviderSel').value,
    warpRoutingMode: document.getElementById('warpModeSel').value
  };
  document.getElementById('customWgBox').classList.toggle('hidden', body.wgProvider !== 'custom');
  await api('/api/flags', 'POST', body);
  toast(t('saved'));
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
  const b1 = document.getElementById('btnUpdAi');
  const b2 = document.getElementById('btnUpdAiHome');
  if (b1) { b1.disabled = true; b1.textContent = '...'; }
  if (b2) { b2.disabled = true; b2.textContent = '...'; }
  const r = await api('/api/update_ai_categories', 'POST');
  if (b1) { b1.disabled = false; b1.textContent = t('btnUpdAi'); }
  if (b2) { b2.disabled = false; b2.textContent = t('btnUpdAi'); }
  const el = document.getElementById('aiLastUpdatedLbl');
  if (el && r.aiLastUpdated) el.textContent = t('aiUpdatedLbl') + ': ' + r.aiLastUpdated;
  toast(t('btnUpdAi') + ': ' + (r.count || 0));
}

async function updateAdLists() {
  const btn = document.getElementById('btnUpdAd');
  btn.disabled = true; btn.textContent = '...';
  const r = await api('/api/update_ad_lists', 'POST');
  btn.disabled = false; btn.textContent = t('btnUpdAd');
  toast(t('btnUpdAd') + ': ' + (r.count || 0));
}

function normDomain(d) {
  return String(d || '').trim().replace(/\.+$/, '').toLowerCase();
}

async function quickRule(listType, domain) {
  const r = await api('/api/quick_rule', 'POST', { listType, domain });
  if (!r || !r.ok) return;
  if (lastState && lastState.config) {
    lastState.config.whitelistDomains = r.whitelistDomains || [];
    lastState.config.aiDomains = r.aiDomains || [];
    lastState.config.customAdBlockRules = r.customAdBlockRules || [];
  }
  const aiTxt = document.getElementById('aiDomainsTxt');
  const wlTxt = document.getElementById('whitelistTxt');
  const adTxt = document.getElementById('adRulesTxt');
  if (aiTxt) aiTxt.value = (r.aiDomains || []).join('\n');
  if (wlTxt) wlTxt.value = (r.whitelistDomains || []).join('\n');
  if (adTxt) adTxt.value = (r.customAdBlockRules || []).join('\n');
  if (lastState) applyStatusView(lastState);
  const catName = listType === 0 ? t('chipWhite') : (listType === 1 ? t('chipAi') : t('chipBlock'));
  if (r.status === 'exists') toast(`${domain}: ${t('ruleExists')} (${catName})`);
  else if (r.status === 'moved') toast(`${domain} → ${catName} ✓`);
  else toast(`+ ${domain} → ${catName}`);
}

async function copyCfg() { await api('/api/copy_config', 'POST'); toast(t('copyCfg') + ' ✓'); }
async function pasteCfg() {
  const r = await api('/api/paste_config', 'POST');
  toast(r.ok ? (t('saved') + ' ✓') : 'Invalid config');
  if (r.ok) loadInitial();
}
)HTML";

inline const char* kEmbeddedUiPart3 = R"HTML(
function fmtBytes(b) {
  if (!b || b < 1024) return (b || 0) + ' B';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
  return (b / 1048576).toFixed(2) + ' MB';
}

function renderWarp(w) {
  const badge = document.getElementById('warpBadge');
  const info = document.getElementById('warpInfo');
  const btnInstall = document.getElementById('btnInstallWintun');
  if (!badge || !info) return;

  btnInstall.classList.toggle('hidden', !!w.wintun);

  if (!w.wintun) {
    badge.textContent = t('warpNoWintun');
    badge.className = 'badge warn';
  } else if (w.connected) {
    badge.textContent = t('warpConn');
    badge.className = 'badge';
  } else if (w.running) {
    badge.textContent = t('warpConnecting');
    badge.className = 'badge warn';
  } else if (w.enabled) {
    badge.textContent = t('warpWaiting');
    badge.className = 'badge warn';
  } else {
    badge.textContent = t('warpOff');
    badge.className = 'badge warn';
  }

  let lines = [];
  if (!w.wintun) {
    lines.push(`<span class="err">${t('wintunMissing')}</span>`);
  } else {
    lines.push(`Wintun: <span class="ok">${t('wintunOk')}</span> | ${t('warpKeys')}: ${w.registered ? '✓' : t('warpKeysAuto')}`);
  }
  if (w.enabled || w.running) {
    lines.push(`Endpoint: ${escHtml(w.endpoint || '—')} | IP: ${escHtml(w.assignedIpv4 || '—')} | ${t('warpRoutes')}: ${w.splitRoutes || 0}`);
    lines.push(`${t('warpTraffic')}: ↑ ${fmtBytes(w.txBytes)} / ↓ ${fmtBytes(w.rxBytes)}`);
  } else {
    lines.push(t('warpZeroOv'));
  }
  if (w.lastError) {
    lines.push(`<span class="err">${escHtml(w.lastError)}</span>`);
  }
  const warpHtml = lines.join('<br>');
  if (info.dataset.sig !== warpHtml) {
    info.innerHTML = warpHtml;
    info.dataset.sig = warpHtml;
  }
}

async function loadWgConfFile(input) {
  const f = input.files && input.files[0];
  if (!f) return;
  const txt = await f.text();
  document.getElementById('wgProviderSel').value = 'custom';
  document.getElementById('customWgBox').classList.remove('hidden');
  document.getElementById('wgConfTxt').value = txt;
  await importWgConf();
}

async function importWgConf() {
  const conf = document.getElementById('wgConfTxt').value.trim();
  if (!conf) { toast('Empty .conf'); return; }
  const r = await api('/api/warp/import_conf', 'POST', { conf });
  toast(r.ok ? (`WireGuard OK: ${r.endpoint}`) : (r.message || 'Import error'));
  pollStatus();
}

async function regenerateWarp() {
  const btn = document.getElementById('btnWarpRegen');
  btn.disabled = true; btn.textContent = '...';
  const r = await api('/api/warp/regenerate', 'POST');
  btn.disabled = false; btn.textContent = t('btnWarpRegen');
  toast(r.ok ? (t('warpKeysOk') + (r.colo ? ' (' + r.colo + ')' : '')) : (r.message || 'WARP error'));
  pollStatus();
}

async function setQuickWarp(mode) {
  const chk = document.getElementById('chkWarpEnabled');
  const sel = document.getElementById('warpModeSel');
  if (mode === 'off') {
    chk.checked = false;
  } else {
    chk.checked = true;
    sel.value = mode;
  }
  await saveFlags();
  pollStatus();
}

async function runDiagnostics() {
  const out = document.getElementById('diagOut');
  out.textContent = '...';
  const r = await api('/api/diagnostics', 'POST');
  const md = r.magicDnsReachable ? `OK (${r.magicDnsLatencyMs} ms)` : 'UNREACHABLE';
  const dns = r.dnsRunning ? 'ON' : 'OFF';
  const v6 = r.ipv6Listening ? 'ON' : 'OFF';
  const adm = r.isAdmin ? 'YES' : 'NO';
  out.textContent = `MagicDNS 217.144.190.216:443: ${md} | DNS: ${dns} | IPv6: ${v6} | Admin: ${adm}` + (r.warpError ? ` | WARP: ${r.warpError}` : '');
}

async function testDomain() {
  const dom = (document.getElementById('testDomainInput').value || '').trim();
  const qtype = parseInt(document.getElementById('testQtypeSel').value || '1', 10);
  const out = document.getElementById('testDomainOut');
  if (!dom) { out.textContent = ''; return; }
  const r = await api('/api/test_domain', 'POST', { domain: dom, qtype });
  out.textContent = r.ok ? `${dom} → ${r.result}` : 'Error';
}

async function installWintun() {
  const btn = document.getElementById('btnInstallWintun');
  btn.disabled = true; btn.textContent = '...';
  const r = await api('/api/warp/install_wintun', 'POST');
  btn.disabled = false; btn.textContent = t('btnInstallWintun');
  toast(r.ok ? t('wintunInstalled') : (r.message || 'Install error'));
  pollStatus();
}
)HTML";

inline const char* kEmbeddedUiPart4 = R"HTML(
const I18N = {
  ru: {
    copyCfg: 'Копировать конфиг', pasteCfg: 'Вставить конфиг',
    statusTitle: 'Текущее состояние', restoreDoh: 'Вернуть DoH браузерам',
    stTotalLbl: 'Запросов', stAdsLbl: 'Реклама', stAiLbl: 'AI-запросы', stLeakLbl: 'Anti-Leak / Кэш',
    adapterTitle: 'Сетевой адаптер',
    chkAdBlock: 'Блокировка рекламы', chkAiSplit: 'Раздельный AI DNS',
    chkAntiLeak: 'Блок IPv6/QUIC (AAAA/SVCB)', chkFrag: 'Резать ClientHello по 3 байта',
    chkVerifyTls: 'Проверять TLS-сертификат', chkQuicFw: 'Блок UDP:443 QUIC в Firewall',
    chkBrowserDoh: 'Откл. встроенный DoH браузеров', chkWebRtc: 'Защита от утечки WebRTC', chkRebind: 'Защита от DNS Rebinding', chkAutostart: 'Автозапуск с Windows',
    wgProvWarp: 'Cloudflare WARP', wgProvCustom: 'Свой WireGuard (.conf)', btnLoadWgConf: 'Загрузить .conf', btnImportWg: 'Импортировать WireGuard .conf',
    chkTray: 'Сворачивать в трей',
    btnStart: 'Включить защиту DNS', btnStop: 'Отключить',
    btnCheck: 'Проверить', btnPorts: 'Тест портов', btnClearCache: 'Сбросить кэш',
    chkWarp: 'Включить WARP (MTU 1280)',
    warpOptSplit: 'Split — только AI/зарубежные домены', warpOptFull: 'Global — весь трафик системы', warpOptOnly: 'WARP Only — без Split-DNS',
    btnWarpRegen: 'Обновить ключи', btnInstallWintun: 'Скачать wintun.dll',
    eventsTitle: 'Журнал событий', btnClear: 'Очистить', btnSaveTxt: 'Сохранить (.txt)',
    aiServerTitle: 'AI / SmartDNS сервер', btnPing: 'Проверить задержку',
    defServerTitle: 'Основной DNS сервер',
    aiDomainsTitle: 'AI-домены (*. автоматически)', whitelistTitle: 'Исключения (Whitelist)',
    adRulesTitle: 'Ручные правила AdBlock', btnSaveRules: 'Сохранить правила',
    aiCatsTitle: 'AI-категории (v2fly)', btnUpdAi: 'Обновить AI-категории',
    adListsTitle: 'Списки AdBlock', btnUpdAd: 'Обновить списки',
    chkLogging: 'Вести журнал DNS',
    tabHome: 'Главная', tabDomains: 'Домены', tabLogs: 'Журнал',
    adminOk: 'права ✓', adminNo: 'без прав',
    lblProxy: 'Прокси', lblDoh: 'Браузеры (DoH)', lblCache: 'Кэш',
    proxyOn: 'работает на', proxyOff: 'остановлен',
    dohOff: 'отключён политикой (трафик идёт через VeilDNS ✓)', dohOn: 'активен (стандартный)',
    ready: 'Готово к работе.', saved: 'Настройки сохранены',
    chipWhite: 'В белый', chipAi: 'В AI', chipBlock: 'В блок', ruleExists: 'уже в списке',
    warpNoWintun: 'Нет wintun.dll', warpConn: 'Подключён ✓',
    warpConnecting: 'Подключение...', warpWaiting: 'Ожидает запуска', warpOff: 'Отключён',
    wintunMissing: 'wintun.dll не найден — нажмите «Скачать wintun.dll».',
    wintunOk: 'установлен ✓', warpKeys: 'Ключи', warpKeysAuto: 'создадутся при запуске',
    warpRoutes: 'Маршрутов', warpTraffic: 'Трафик',
    warpZeroOv: 'Выключен (zero-overhead: нет сокета, адаптера и keepalive).',
    warpKeysOk: 'Ключи WARP обновлены', wintunInstalled: 'wintun.dll установлен',
    btnDiag: 'Диагностика', ruleTesterTitle: 'Проверка правила', btnTest: 'Проверить',
    aiUpdatedLbl: 'Обновлено', aiNeverUpdated: 'Ещё не обновлялось'
  },
  en: {
    copyCfg: 'Copy config', pasteCfg: 'Paste config',
    statusTitle: 'Current status', restoreDoh: 'Restore browser DoH',
    stTotalLbl: 'Queries', stAdsLbl: 'Ads', stAiLbl: 'AI queries', stLeakLbl: 'Anti-Leak / Cache',
    adapterTitle: 'Network adapter',
    chkAdBlock: 'Ad blocking', chkAiSplit: 'Split AI DNS',
    chkAntiLeak: 'Block IPv6/QUIC (AAAA/SVCB)', chkFrag: 'Fragment ClientHello (3 B)',
    chkVerifyTls: 'Verify TLS certificate', chkQuicFw: 'Block UDP:443 QUIC in Firewall',
    chkBrowserDoh: 'Disable browser built-in DoH', chkWebRtc: 'WebRTC Leak Protection', chkRebind: 'DNS Rebinding Protection', chkAutostart: 'Launch with Windows',
    wgProvWarp: 'Cloudflare WARP', wgProvCustom: 'Custom WireGuard (.conf)', btnLoadWgConf: 'Load .conf', btnImportWg: 'Import WireGuard .conf',
    chkTray: 'Minimize to tray',
    btnStart: 'Enable DNS protection', btnStop: 'Disable',
    btnCheck: 'Diagnose', btnPorts: 'Port test', btnClearCache: 'Clear cache',
    chkWarp: 'Enable WARP (MTU 1280)',
    warpOptSplit: 'Split — AI / foreign domains only', warpOptFull: 'Global — all system traffic', warpOptOnly: 'WARP Only — no Split-DNS',
    btnWarpRegen: 'Regenerate keys', btnInstallWintun: 'Download wintun.dll',
    eventsTitle: 'Event log', btnClear: 'Clear', btnSaveTxt: 'Save (.txt)',
    aiServerTitle: 'AI / SmartDNS server', btnPing: 'Check latency',
    defServerTitle: 'Default DNS server',
    aiDomainsTitle: 'AI domains (*. automatic)', whitelistTitle: 'Whitelist',
    adRulesTitle: 'Custom AdBlock rules', btnSaveRules: 'Save rules',
    aiCatsTitle: 'AI categories (v2fly)', btnUpdAi: 'Update AI categories',
    adListsTitle: 'AdBlock lists', btnUpdAd: 'Update lists',
    chkLogging: 'Enable DNS query log',
    tabHome: 'Home', tabDomains: 'Domains', tabLogs: 'Logs',
    adminOk: 'admin ✓', adminNo: 'no admin',
    lblProxy: 'Proxy', lblDoh: 'Browsers (DoH)', lblCache: 'Cache',
    proxyOn: 'listening on', proxyOff: 'stopped',
    dohOff: 'disabled by policy (routed via VeilDNS ✓)', dohOn: 'active (default)',
    ready: 'Ready.', saved: 'Settings saved',
    chipWhite: 'Whitelist', chipAi: 'AI', chipBlock: 'Block', ruleExists: 'already listed',
    warpNoWintun: 'No wintun.dll', warpConn: 'Connected ✓',
    warpConnecting: 'Connecting...', warpWaiting: 'Waiting to start', warpOff: 'Disabled',
    wintunMissing: 'wintun.dll not found — click "Download wintun.dll".',
    wintunOk: 'installed ✓', warpKeys: 'Keys', warpKeysAuto: 'auto-created on start',
    warpRoutes: 'Routes', warpTraffic: 'Traffic',
    warpZeroOv: 'Disabled (zero-overhead: no socket, adapter, or keepalives).',
    warpKeysOk: 'WARP keys updated', wintunInstalled: 'wintun.dll installed',
    btnDiag: 'Diagnostics', ruleTesterTitle: 'Rule tester', btnTest: 'Test',
    aiUpdatedLbl: 'Last updated', aiNeverUpdated: 'Not updated yet'
  }
};

function t(k) {
  const dict = I18N[currentLang] || I18N.ru;
  return dict[k] || I18N.ru[k] || k;
}

function applyLang() {
  document.documentElement.lang = currentLang;
  document.getElementById('btnLang').textContent = currentLang === 'ru' ? 'EN' : 'RU';
  document.querySelectorAll('[data-i18n]').forEach(el => {
    el.textContent = t(el.getAttribute('data-i18n'));
  });
  if (lastState) applyStatusView(lastState);
}

async function toggleLang() {
  currentLang = currentLang === 'ru' ? 'en' : 'ru';
  applyLang();
  await saveFlags();
}

if (window.outerWidth > 720 || window.outerHeight > 700) {
  try { window.resizeTo(676, 656); } catch (_) {}
}
document.addEventListener('visibilitychange', () => { if (!document.hidden) pollStatus(); });
loadInitial();
setInterval(pollStatus, 1800);
</script>
</body>
</html>
)HTML";

inline std::string embeddedUiHtml() {
    std::string out;
    out.reserve(40960);
    out.append(kEmbeddedUiPart1);
    out.append(kEmbeddedUiPart1b);
    out.append(kEmbeddedUiPart2);
    out.append(kEmbeddedUiPart3);
    out.append(kEmbeddedUiPart4);
    return out;
}

} // namespace desktop
