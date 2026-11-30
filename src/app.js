'use strict';
// BrokeSec Desktop: интерфейс и управление подключением.
(function () {
  const Core = window.BrokeCore;
  const T = window.__TAURI__;
  const invoke = T.core.invoke;
  const listen = T.event.listen;

  const REPO = 'karpik228/VPN-Windows';
  const DELAY_URL = 'http://connectivitycheck.gstatic.com/generate_204';
  const BUILTIN_ID = 'builtin';
  const BUILTIN_URLS = [
    'https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt',
    'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt',
    'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt'
  ].concat([1, 2, 3, 4, 5, 6, 7, 8, 9].map((i) => 'https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-' + i + '.txt'));

  // ---------- состояние ----------
  const store = {
    profiles: [], activeProfileId: '',
    subs: [], activeSubId: BUILTIN_ID,
    nodes: [], liveTags: [], lastSubUpdate: 0,
    cascade: false, ruSplit: true, selectedRelay: 'auto',
    procBypass: [], traffic: {}, route: { direct: 0, proxy: 0, blocked: 0 },
    settings: { log: true, discordOwn: true, autoUpdate: true, token: '' }
  };
  const st = {
    status: 'DISCONNECTED', error: '', down: 0, up: 0, total: 0, ping: -1, since: 0,
    activeRelay: '', delays: {}, testing: false, updatingSub: false, updatingRules: false,
    logs: [], paths: null, secret: '', rulesPresent: [], coreTags: [],
    version: '0.0.0', update: null, updating: false, checkingUpdate: false
  };
  let userStopped = false;
  let pollTimer = null; let pingTimer = null; let saveTimer = null;
  let lastTotals = null; const seenConn = new Map();
  let modal = null; let nodeQuery = ''; let nodeFilter = 'all'; let showAllDead = false;
  let pendingTraffic = 0;
  const hist = { down: new Array(60).fill(0), up: new Array(60).fill(0) };

  // ---------- утилиты ----------
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  function fmtBytes(b) {
    if (b >= 1073741824) return (b / 1073741824).toFixed(1) + ' ГБ';
    if (b >= 1048576) return Math.round(b / 1048576) + ' МБ';
    if (b >= 1024) return Math.round(b / 1024) + ' КБ';
    return '0 МБ';
  }
  function fmtSpeed(bps) { return (bps * 8 / 1e6).toFixed(1); }
  function fmtClock(ms) { const s = Math.max(0, Math.floor(ms / 1000)); const p = (n) => String(n).padStart(2, '0'); return p(Math.floor(s / 3600)) + ':' + p(Math.floor(s / 60) % 60) + ':' + p(s % 60); }
  function dayKey(offset) { const d = new Date(); d.setDate(d.getDate() - (offset || 0)); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); }
  function toast(text) {
    const el = $('toast'); el.textContent = text; el.classList.remove('hidden');
    clearTimeout(toast.t); toast.t = setTimeout(() => el.classList.add('hidden'), 3400);
  }
  function log(line) {
    if (!store.settings.log) return;
    const clean = String(line).replace(/\u001b\[[;\d]*m/g, '').trim();
    if (!clean) return;
    st.logs.push(clean);
    if (st.logs.length > 2000) st.logs.splice(0, st.logs.length - 2000);
    if (modal === 'logs') renderModal();
  }
  function activeProfile() { return store.profiles.find((p) => p.id === store.activeProfileId) || store.profiles[0] || null; }
  function randomSecret() { const a = new Uint8Array(16); crypto.getRandomValues(a); return Array.from(a, (x) => x.toString(16).padStart(2, '0')).join(''); }
  function nodeName(tag) { const n = store.nodes.find((x) => x.tag === tag); return n ? n.name : tag; }

  // ---------- хранилище ----------
  async function loadStore() {
    try {
      const raw = await invoke('store_read');
      if (raw) { const j = JSON.parse(raw); Object.assign(store, j); store.settings = Object.assign({ log: true, discordOwn: true, autoUpdate: true, token: '' }, j.settings || {}); }
    } catch (e) { /* первый запуск или повреждённый файл */ }
    // старая подписка по умолчанию мертва (404): заменяем встроенным пулом
    store.subs = (store.subs || []).filter((s) => s.id !== 'default_wl_sub' && s.url);
    if (store.activeSubId !== BUILTIN_ID && !store.subs.find((s) => s.id === store.activeSubId)) store.activeSubId = BUILTIN_ID;
    if (!store.route) store.route = { direct: 0, proxy: 0, blocked: 0 };
    if (!store.traffic) store.traffic = {};
    if (!Array.isArray(store.procBypass)) store.procBypass = [];
    if (!Array.isArray(store.liveTags)) store.liveTags = [];
  }
  function saveSoon() { clearTimeout(saveTimer); saveTimer = setTimeout(saveNow, 600); }
  async function saveNow() {
    flushTraffic();
    try { await invoke('store_write', { json: JSON.stringify(store) }); } catch (e) { log('Не удалось сохранить настройки: ' + e); }
  }
  function flushTraffic() {
    if (pendingTraffic <= 0) return;
    const k = dayKey(0);
    store.traffic[k] = (store.traffic[k] || 0) + pendingTraffic;
    pendingTraffic = 0;
    const keys = Object.keys(store.traffic).sort();
    if (keys.length > 40) keys.slice(0, keys.length - 40).forEach((x) => delete store.traffic[x]);
  }

  // ---------- сеть ----------
  function tokenFor(url) {
    const t = (store.settings.token || '').trim();
    if (!t) return null;
    return /^https:\/\/(raw\.githubusercontent\.com|api\.github\.com)\//.test(url) ? t : null;
  }
  async function httpGet(url, accept) {
    try { return await invoke('http_get', { url, token: tokenFor(url), accept: accept || null }); }
    catch (e) {
      const m = String(e);
      if (/HTTP 404/.test(m)) throw new Error('HTTP 404 (ссылки нет или репозиторий закрытый)');
      throw new Error(m);
    }
  }
  function mirrorOf(url) {
    const m = url.match(/^https:\/\/raw\.githubusercontent\.com\/([^/]+)\/([^/]+)\/(?:refs\/heads\/)?([^/]+)\/(.+)$/);
    return m ? 'https://cdn.jsdelivr.net/gh/' + m[1] + '/' + m[2] + '@' + m[3] + '/' + m[4] : null;
  }
  async function fetchText(url) {
    let last = null;
    for (const u of [url, mirrorOf(url)].filter(Boolean)) {
      try { return await httpGet(u); } catch (e) { last = e; }
    }
    throw last || new Error('нет ответа');
  }

  async function clash(method, path, body, timeoutMs) {
    const res = await invoke('clash', { secret: st.secret, method, path, body: body ? JSON.stringify(body) : null, timeoutMs: timeoutMs || 8000 });
    const status = res[0]; const text = res[1];
    let json = null; try { json = JSON.parse(text); } catch (_) { /* не JSON */ }
    return { status, json, text };
  }
  async function waitCore(maxMs) {
    const t0 = Date.now();
    while (Date.now() - t0 < maxMs) {
      if (!(await invoke('core_running'))) return false;
      try { const r = await clash('GET', '/version', null, 1500); if (r.status === 200) return true; } catch (_) { /* ядро ещё стартует */ }
      await sleep(400);
    }
    return false;
  }

  // ---------- подключение ----------
  async function connect() {
    if (st.status === 'CONNECTING') return;
    const profile = activeProfile();
    if (!profile && !(store.cascade && store.nodes.length)) { if (!profile) { openModal('add'); return; } }
    userStopped = false;
    st.status = 'CONNECTING'; st.error = ''; renderAll();
    try {
      st.rulesPresent = await invoke('ensure_rules', { force: false });
      if (store.ruSplit && st.rulesPresent.length < 3) log('Базы РФ скачаны не полностью: обход РФ может быть неполным');
      if (store.cascade && !store.nodes.length) {
        log('Узлов нет: загружаю подписку…');
        await updateSubscription(true);
        if (!store.nodes.length) throw new Error('Каскад включён, но узлов нет. Проверьте источник в «Узлы и подписки».');
      }
      st.secret = randomSecret();
      const cfg = Core.buildConfig({
        profile, nodes: store.nodes, cascade: store.cascade, ruSplit: store.ruSplit,
        selectedRelay: store.selectedRelay, preferredTags: store.liveTags,
        rulesDir: st.paths.rules, rules: st.rulesPresent,
        procBypass: store.procBypass, secret: st.secret,
        logEnabled: store.settings.log, discordOwn: store.settings.discordOwn
      });
      const special = new Set([Core.AUTO_TAG, 'proxy', 'own', 'direct', 'block', 'dns-out']);
      st.coreTags = cfg.outbounds.filter((o) => !special.has(o.tag)).map((o) => o.tag);
      log('Запуск ядра (' + (store.cascade ? 'каскад' : profile.name) + ')');
      await invoke('core_start', { config: JSON.stringify(cfg, null, 2) });
      const ready = await waitCore(20000);
      if (!ready) {
        const tail = st.logs.slice(-6).join('\n');
        await invoke('core_stop');
        throw new Error('Ядро не запустилось за 20 секунд.' + (tail ? '\n' + tail : '\n(журнал выключен: включите его в настройках и повторите)'));
      }
      st.status = 'CONNECTED'; st.since = Date.now(); st.down = 0; st.up = 0; st.total = 0; st.ping = -1; st.delays = {};
      hist.down.fill(0); hist.up.fill(0);
      lastTotals = null; seenConn.clear();
      startPollers();
      if (store.cascade) testNodes('quick');
    } catch (e) {
      st.status = 'ERROR'; st.error = String(e && e.message ? e.message : e);
      log('Ошибка: ' + st.error);
      stopPollers();
    }
    renderAll();
  }

  async function disconnect() {
    userStopped = true;
    stopPollers();
    try { await invoke('core_stop'); } catch (_) { /* уже остановлено */ }
    st.status = 'DISCONNECTED'; st.down = 0; st.up = 0; st.ping = -1; st.activeRelay = ''; st.since = 0;
    hist.down.fill(0); hist.up.fill(0);
    log('Отключено');
    await saveNow();
    renderAll();
  }
  async function reconnectIfNeeded() {
    if (st.status === 'CONNECTED') { await disconnect(); await sleep(400); await connect(); }
  }

  // ---------- опросы ядра ----------
  function startPollers() {
    stopPollers();
    pollTimer = setInterval(pollOnce, 1500);
    pingTimer = setInterval(pingOnce, 15000);
    setTimeout(pingOnce, 1500);
  }
  function stopPollers() { clearInterval(pollTimer); clearInterval(pingTimer); pollTimer = pingTimer = null; }
  let polling = false; let tick = 0;
  async function pollOnce() {
    if (polling || st.status !== 'CONNECTED') return;
    polling = true;
    try {
      const r = await clash('GET', '/connections', null, 2500);
      const j = r.json; if (!j) return;
      const dl = j.downloadTotal || 0; const ul = j.uploadTotal || 0; const now = Date.now();
      if (lastTotals) {
        const dt = Math.max(0.2, (now - lastTotals.t) / 1000);
        const dd = Math.max(0, dl - lastTotals.dl); const du = Math.max(0, ul - lastTotals.ul);
        st.down = dd / dt; st.up = du / dt; pendingTraffic += dd + du;
        hist.down.push(st.down); hist.up.push(st.up);
        if (hist.down.length > 60) { hist.down.shift(); hist.up.shift(); }
      }
      lastTotals = { dl, ul, t: now }; st.total = dl + ul;
      let d = 0; let p = 0; let b = 0; const alive = new Set();
      (j.connections || []).forEach((c) => {
        const id = c.id; alive.add(id);
        const bytes = (c.upload || 0) + (c.download || 0);
        const delta = Math.max(0, bytes - (seenConn.get(id) || 0)); seenConn.set(id, bytes);
        const chains = c.chains || [];
        if (chains.includes('block')) b += delta; else if (chains.includes('direct')) d += delta; else p += delta;
      });
      seenConn.forEach((_, k) => { if (!alive.has(k)) seenConn.delete(k); });
      store.route.direct += d; store.route.proxy += p; store.route.blocked += b;
      tick++;
      if (tick % 4 === 0) { await refreshActiveRelay(); saveSoon(); renderStats(); }
      renderHero(); renderTelemetry(); drawGraph();
    } catch (_) { /* ядро занято */ } finally { polling = false; }
  }
  async function pingOnce() {
    if (st.status !== 'CONNECTED') return;
    try {
      const r = await clash('GET', '/proxies/proxy/delay?url=' + encodeURIComponent(DELAY_URL) + '&timeout=5000', null, 7000);
      st.ping = r.json && r.json.delay > 0 ? r.json.delay : -1;
      renderTelemetry();
    } catch (_) { st.ping = -1; }
  }
  async function refreshActiveRelay() {
    if (!store.cascade) { st.activeRelay = ''; return; }
    try {
      const r = await clash('GET', '/proxies/proxy', null, 3000);
      let now = r.json && r.json.now;
      if (now === Core.AUTO_TAG) { const a = await clash('GET', '/proxies/' + Core.AUTO_TAG, null, 3000); now = a.json && a.json.now; }
      st.activeRelay = now || '';
      renderChain();
    } catch (_) { /* не критично */ }
  }

  // ---------- подписки и узлы ----------
  function currentSub() { return store.subs.find((s) => s.id === store.activeSubId) || null; }
  async function updateSubscription(silent) {
    st.updatingSub = true; renderCascade(); if (modal === 'nodes') renderModal();
    try {
      let nodes; const sub = currentSub();
      if (!sub) {
        const fails = [];
        const lists = await Promise.all(BUILTIN_URLS.map(async (u) => {
          try { return Core.parseSubscription(await fetchText(u)); } catch (e) { fails.push(String(e.message || e)); return []; }
        }));
        nodes = Core.mergeNodeLists(lists);
        log('Встроенный пул: источников ' + lists.filter((l) => l.length).length + ' из ' + BUILTIN_URLS.length + ', узлов ' + nodes.length);
        if (!nodes.length) throw new Error('Источники недоступны (' + (fails[0] || 'нет ответа') + ')');
      } else {
        nodes = Core.parseSubscription(await fetchText(sub.url));
        if (!nodes.length) throw new Error('В подписке нет поддерживаемых узлов');
      }
      store.nodes = nodes; store.lastSubUpdate = Date.now(); store.selectedRelay = 'auto'; st.delays = {};
      store.liveTags = [];
      await saveNow();
      if (!silent) toast('Загружено узлов: ' + nodes.length);
    } catch (e) {
      log('Ошибка подписки: ' + e.message);
      if (!silent) toast('Ошибка подписки: ' + e.message);
      throw e;
    } finally { st.updatingSub = false; renderCascade(); if (modal === 'nodes') renderModal(); }
  }

  async function testNodes(mode) {
    if (st.status !== 'CONNECTED' || !store.cascade || st.testing) return;
    st.testing = true; renderCascade(); if (modal === 'nodes') renderModal();
    const all = st.coreTags.slice();
    const tags = mode === 'all' ? all : all.slice(0, 60);
    let idx = 0; let live = 0;
    const worker = async () => {
      while (idx < tags.length && st.status === 'CONNECTED') {
        const tag = tags[idx++];
        try {
          const r = await clash('GET', '/proxies/' + encodeURIComponent(tag) + '/delay?url=' + encodeURIComponent(DELAY_URL) + '&timeout=4500', null, 6500);
          const ms = r.json && r.json.delay > 0 ? r.json.delay : 0;
          st.delays[tag] = ms; if (ms > 0) live++;
        } catch (_) { st.delays[tag] = 0; }
        if (idx % 6 === 0 && modal === 'nodes') renderModal();
      }
    };
    await Promise.all(Array.from({ length: 8 }, worker));
    st.testing = false;
    const liveSorted = Object.keys(st.delays).filter((t) => st.delays[t] > 0).sort((a, b) => st.delays[a] - st.delays[b]).slice(0, 40);
    if (liveSorted.length) { store.liveTags = liveSorted; saveSoon(); }
    log('Проверка узлов: живых ' + live + ' из ' + tags.length);
    if (mode === 'all') toast('Живых узлов: ' + live);
    renderCascade(); renderChain(); if (modal === 'nodes') renderModal();
  }

  async function selectNode(tag) {
    store.selectedRelay = tag; saveSoon();
    if (st.status === 'CONNECTED' && store.cascade) {
      const name = tag === 'auto' ? Core.AUTO_TAG : tag;
      try {
        const r = await clash('PUT', '/proxies/proxy', { name });
        if (r.status >= 300) toast('Узел не принят ядром');
        await refreshActiveRelay();
      } catch (e) { toast('Не удалось переключить узел'); }
    }
    renderModal(); renderCascade(); renderChain();
  }

  // ---------- обновления приложения ----------
  function verParts(v) { return String(v).replace(/^v/i, '').split('.').map((x) => parseInt(x, 10) || 0); }
  function isNewer(a, b) { const x = verParts(a); const y = verParts(b); for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); } return false; }
  async function checkUpdate(manual) {
    if (st.checkingUpdate) return;
    st.checkingUpdate = true; if (modal === 'settings') renderModal();
    try {
      const body = await httpGet('https://api.github.com/repos/' + REPO + '/releases/latest', 'application/vnd.github+json');
      const j = JSON.parse(body);
      const asset = (j.assets || []).find((a) => /\.exe$/i.test(a.name));
      if (j.tag_name && asset && isNewer(j.tag_name, st.version)) {
        st.update = { tag: j.tag_name, url: asset.url, name: asset.name };
        if (manual) toast('Доступна версия ' + j.tag_name);
      } else { st.update = null; if (manual) toast('Установлена последняя версия'); }
    } catch (e) {
      if (manual) toast(/404/.test(String(e.message)) ? 'Релизов пока нет. Для закрытого репозитория добавьте токен в настройках' : 'Не удалось проверить: ' + e.message);
    }
    st.checkingUpdate = false; renderUpdate(); if (modal === 'settings') renderModal();
  }
  async function installUpdate() {
    if (!st.update || st.updating) return;
    st.updating = true; renderUpdate();
    try { await invoke('install_update', { url: st.update.url, token: (store.settings.token || '').trim() || null }); }
    catch (e) { toast('Не удалось обновить: ' + e); st.updating = false; renderUpdate(); }
  }

  // ---------- отрисовка ----------
  function renderAll() { renderHeader(); renderNotices(); renderHero(); renderTelemetry(); renderKey(); renderCascade(); renderRu(); renderStats(); renderUpdate(); drawGraph(); if (modal) renderModal(); }

  function renderHeader() {
    const on = st.status === 'CONNECTED';
    const label = { DISCONNECTED: 'ОТКЛЮЧЕНО', CONNECTING: 'ПОДКЛЮЧЕНИЕ', CONNECTED: 'ЗАЩИЩЕНО', ERROR: 'СБОЙ' }[st.status];
    $('statusChip').className = 'schip ' + st.status.toLowerCase();
    $('statusChip').innerHTML = '<i></i><span>' + label + '</span>' + (on ? '<b class="mono" id="clock">' + fmtClock(Date.now() - st.since) + '</b>' : '');
  }
  function renderUpdate() {
    const u = st.update;
    $('updPill').innerHTML = u ? `<button class="upd" data-action="install-update" ${st.updating ? 'disabled' : ''}><span class="pulse"></span>${st.updating ? 'Скачиваю…' : 'Обновить до ' + esc(u.tag)}</button>` : '';
  }

  function renderNotices() {
    let h = '';
    if (st.status === 'ERROR' && st.error) {
      h += `<div class="card red hud"><div class="eyebrow mono">СБОЙ ПОДКЛЮЧЕНИЯ</div><div class="errbox">${esc(st.error)}</div>
        <div class="steps"><div><b>1</b><span>Проверьте интернет без VPN</span></div>
        <div><b>2</b><span>Включите «Каскад»: он найдёт живой узел</span></div>
        <div><b>3</b><span>Откройте журнал, скопируйте и отправьте разработчику</span></div></div>
        <div class="row" style="margin-top:12px"><button class="btn primary grow" data-action="connect">Повторить</button><button class="btn ghost" data-action="copy-error">Копировать</button><button class="btn ghost" data-action="dismiss-error">Скрыть</button></div></div>`;
    }
    $('notices').innerHTML = h;
  }

  function renderHero() {
    const cls = st.status === 'CONNECTED' ? 'connected' : st.status === 'CONNECTING' ? 'connecting' : st.status === 'ERROR' ? 'error' : '';
    const title = { DISCONNECTED: 'ОТКЛЮЧЕНО', CONNECTING: 'ПОДКЛЮЧЕНИЕ…', CONNECTED: 'ЗАЩИЩЕНО', ERROR: 'СБОЙ' }[st.status];
    let sub = 'Нажмите, чтобы подключиться';
    if (st.status === 'CONNECTED') sub = '↓ ' + fmtSpeed(st.down) + ' · ↑ ' + fmtSpeed(st.up) + ' Мбит/с';
    if (st.status === 'CONNECTING') sub = 'Запускаю ядро sing-box';
    if (st.status === 'ERROR') sub = 'Подробности справа';
    const cur = '<svg width="24" height="30" viewBox="0 0 22 28" aria-hidden="true"><path d="M2 2 L2 22 L7.5 17 L11.5 26 L15 24.5 L11 15.5 L18.5 15.5 Z" fill="FILL" stroke="#050505" stroke-width="1.6" stroke-linejoin="round"/></svg>';
    $('hero').className = 'hero ' + cls + (store.cascade ? ' cascade' : '');
    if (!$('power')) {
      let ticks = ''; for (let i = 0; i < 60; i++) ticks += `<i style="transform:rotate(${i * 6}deg)"></i>`;
      $('hero').innerHTML = `<div class="power-wrap"><div class="ticks">${ticks}</div><div class="ring"></div><div class="ring r2"></div><div class="halo"></div>
        <button class="power" id="power" data-action="toggle" aria-label="Подключить или отключить">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v9"/><path d="M6.4 6.6a8 8 0 1 0 11.2 0"/></svg>
        </button><div class="stamp">БС</div>
        <div class="cursor a">${cur.replace('FILL', '#fff')}<span>anon</span></div>
        <div class="cursor b">${cur.replace('FILL', '#FF1E3C')}<span>ghost</span></div></div>
        <div class="status" id="statusText"></div>`;
    }
    $('statusText').innerHTML = esc(title) + '<small>' + esc(sub) + '</small>';
    renderChain();
  }
  function renderChain() {
    const el = $('chain'); if (!el) return;
    const p = activeProfile();
    const on = st.status === 'CONNECTED';
    let mid = p ? p.name : 'ключ';
    if (store.cascade) mid = st.activeRelay ? nodeName(st.activeRelay) : 'каскад';
    const live = liveNodesCount();
    el.className = 'chain' + (on ? ' on' : '');
    el.innerHTML = `<div class="cn"><small>ИСТОЧНИК</small><b>Этот ПК</b></div><div class="link"><i></i></div>
      <div class="cn mid"><small>${store.cascade ? 'КАСКАД' + (on && live ? ' · ' + live + ' живых' : '') : 'УЗЕЛ'}</small><b class="ell">${esc(mid)}</b></div><div class="link"><i></i></div>
      <div class="cn"><small>НАЗНАЧЕНИЕ</small><b>Интернет</b></div>`;
  }

  function renderTelemetry() {
    const on = st.status === 'CONNECTED';
    $('telemetry').innerHTML = [
      [on ? fmtSpeed(st.down) : '0.0', 'ВНИЗ · Мбит/с', ''],
      [on ? fmtSpeed(st.up) : '0.0', 'ВВЕРХ · Мбит/с', ''],
      [on && st.ping > 0 ? st.ping + ' мс' : '—', 'ПИНГ', st.ping > 0 && st.ping < 150 ? '' : 'red'],
      [on ? fmtBytes(st.total) : '0 МБ', 'ЗА СЕССИЮ', '']
    ].map((m) => `<div class="metric"><div class="v ${m[2]}">${esc(m[0])}</div><div class="l">${m[1]}</div></div>`).join('');
  }

  function renderKey() {
    const p = activeProfile();
    if (!p) {
      $('keyCard').innerHTML = `<div class="empty hud"><h3>Нужен ключ</h3>
        <p>Скопируйте ссылку hysteria2:// (или vless://, trojan://, vmess://, ss://) и нажмите «Вставить ключ»</p>
        <button class="btn primary block" data-action="open-add">Вставить ключ</button></div>`;
      return;
    }
    $('keyCard').innerHTML = `<div class="card hud"><div class="eyebrow mono">01 · КЛЮЧ</div><div class="row sb"><h3>Ваш сервер</h3>
      <div class="row"><button class="btn sm" data-action="open-add">+ Добавить</button>
      <button class="btn sm ghost" data-action="open-keys">Все (${store.profiles.length})</button></div></div>
      <div class="keyline"><div class="grow"><div class="n ell">${esc(p.name)}</div><div class="a ell">${esc(p.protocol)} · ${esc(p.server)}:${p.port}</div></div></div></div>`;
  }

  function liveNodesCount() { return store.nodes.filter((n) => st.delays[n.tag] > 0).length; }
  function subLabel() { const s = currentSub(); return s ? s.name : 'Встроенный пул (12 источников)'; }
  function renderCascade() {
    const live = liveNodesCount();
    const stamp = store.lastSubUpdate ? new Date(store.lastSubUpdate).toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' }) : 'не обновлялась';
    $('cascadeCard').innerHTML = `<div class="card hud ${store.cascade ? 'red' : ''}"><div class="eyebrow mono">02 · КАСКАД</div><h3>«Анти белые списки»</h3>
      <div class="hint">Берёт узлы из списка и сам переключается на живой</div>
      <div class="seg" style="margin-top:10px"><button class="${store.cascade ? '' : 'on'}" data-action="cascade-off">Выкл</button><button class="${store.cascade ? 'on' : ''}" data-action="cascade-on">Каскад</button></div>
      <div class="mono meta">${esc(subLabel())}<br>${store.nodes.length ? 'узлов ' + store.nodes.length + (st.status === 'CONNECTED' && store.cascade ? ' · живых ' + live : '') : 'узлы не загружены'} · ${esc(stamp)}</div>
      <div class="row" style="margin-top:10px"><button class="btn grow" data-action="open-nodes">Узлы и подписки</button>
      <button class="btn" data-action="update-sub" ${st.updatingSub ? 'disabled' : ''}>${st.updatingSub ? 'Загрузка…' : 'Обновить'}</button></div></div>`;
  }

  function renderRu() {
    $('ruCard').innerHTML = `<div class="card hud red"><div class="eyebrow mono">03 · МАРШРУТЫ</div><div class="row sb"><div class="grow"><h3>Умный обход для РФ</h3>
      <div class="hint">Российские сайты идут напрямую, остальное через узел${store.procBypass.length ? ' · процессов напрямую: ' + store.procBypass.length : ''}</div></div>
      <button class="sw ${store.ruSplit ? 'on' : ''}" data-action="toggle-ru" role="switch" aria-checked="${store.ruSplit}" aria-label="Умный обход для РФ"></button></div>
      <div class="row" style="margin-top:10px"><button class="btn grow" data-action="open-procs">Процессы напрямую (${store.procBypass.length})</button>
      <button class="btn" data-action="update-rules" ${st.updatingRules ? 'disabled' : ''}>${st.updatingRules ? 'Загрузка…' : 'Обновить базы'}</button></div></div>`;
  }

  function renderStats() {
    const week = []; const names = ['Вс', 'Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб'];
    for (let i = 6; i >= 0; i--) { const d = new Date(); d.setDate(d.getDate() - i); week.push([names[d.getDay()], (store.traffic[dayKey(i)] || 0) + (i === 0 ? pendingTraffic : 0)]); }
    const total = week.reduce((a, x) => a + x[1], 0); const max = Math.max(1, ...week.map((x) => x[1]));
    const r = store.route; const sum = r.direct + r.proxy + r.blocked; const rt = Math.max(1, sum);
    const pp = (r.proxy / rt) * 100; const dp = (r.direct / rt) * 100; const bp = sum > 0 ? Math.max(0, 100 - pp - dp) : 0;
    const grad = sum > 0 ? `conic-gradient(var(--red) 0 ${pp}%, #F2F2F2 ${pp}% ${pp + dp}%, #3A3A40 ${pp + dp}% 100%)` : 'conic-gradient(#111113 0 100%)';
    $('statsCard').innerHTML = `<div class="card hud"><div class="eyebrow mono">04 · СТАТИСТИКА</div><div class="hint" style="margin:0">Трафик за неделю</div>
      <div class="big">${esc(fmtBytes(total))}</div>
      <div class="bars">${week.map((w, i) => { const f = w[1] / max; return `<div class="${i === 6 ? 'today' : f > 0.6 ? 'hi' : ''}" style="height:${Math.max(3, Math.round(80 * f))}px"></div>`; }).join('')}</div>
      <div class="days">${week.map((w, i) => `<span class="${i === 6 ? 'today' : ''}">${w[0]}</span>`).join('')}</div>
      <div class="donut-row"><div class="donut" style="background:${grad}"></div><div class="legend">
      <div class="r"><i style="background:var(--red)"></i>Через узел<b>${Math.round(pp)}%</b></div>
      <div class="r"><i style="background:#F2F2F2"></i>Напрямую (РФ)<b>${Math.round(dp)}%</b></div>
      <div class="r"><i style="background:#3A3A40"></i>Заблокировано<b>${Math.round(bp)}%</b></div></div></div>
      <div class="hint" style="margin-top:10px">Распределение приблизительное: считается по живым соединениям</div></div>`;
  }

  // ---------- график скорости ----------
  function drawGraph() {
    const cv = $('graph'); if (!cv) return;
    const r = cv.getBoundingClientRect(); if (r.width < 10) return;
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    if (cv.width !== Math.round(r.width * dpr)) { cv.width = Math.round(r.width * dpr); cv.height = Math.round(r.height * dpr); }
    const ctx = cv.getContext('2d'); ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const W = r.width; const H = r.height; ctx.clearRect(0, 0, W, H);
    const peak = Math.max(125000, ...hist.down, ...hist.up) * 1.15;
    ctx.strokeStyle = 'rgba(255,255,255,.06)'; ctx.lineWidth = 1;
    for (let i = 1; i < 4; i++) { const y = Math.round((H / 4) * i) + .5; ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke(); }
    const line = (arr, color, fill) => {
      const n = arr.length; const dx = W / (n - 1);
      ctx.beginPath();
      arr.forEach((v, i) => { const x = i * dx; const y = H - 2 - (v / peak) * (H - 6); i ? ctx.lineTo(x, y) : ctx.moveTo(x, y); });
      ctx.strokeStyle = color; ctx.lineWidth = 1.6; ctx.lineJoin = 'round'; ctx.stroke();
      if (fill) { ctx.lineTo(W, H); ctx.lineTo(0, H); ctx.closePath(); const g = ctx.createLinearGradient(0, 0, 0, H); g.addColorStop(0, 'rgba(255,30,60,.35)'); g.addColorStop(1, 'rgba(255,30,60,0)'); ctx.fillStyle = g; ctx.fill(); }
    };
    line(hist.down, '#FF1E3C', true); line(hist.up, 'rgba(242,242,242,.85)', false);
    $('graphMax').textContent = fmtSpeed(peak) + ' Мбит/с';
  }

  // ---------- фон-сеть (канва) ----------
  const Net = (function () {
    const cv = $('net'); const ctx = cv.getContext('2d');
    let W = 0; let H = 0; let pts = []; let last = 0; const packets = [];
    function seed(n) { let s = 7; return () => { s = (s * 16807) % 2147483647; return (s - 1) / 2147483646; }; }
    function resize() {
      const r = cv.getBoundingClientRect(); const dpr = Math.min(2, window.devicePixelRatio || 1);
      W = r.width; H = r.height; cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr); ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const rnd = seed(); pts = Array.from({ length: Math.max(20, Math.round(W * H / 10000)) }, () => ({ x: rnd() * W, y: rnd() * H, vx: (rnd() - .5) * .18, vy: (rnd() - .5) * .18 }));
    }
    function center() {
      const p = $('power'); if (!p) return { x: W / 2, y: H * .35 };
      const a = p.getBoundingClientRect(); const b = cv.getBoundingClientRect();
      return { x: a.left + a.width / 2 - b.left, y: a.top + a.height / 2 - b.top };
    }
    function frame(ts) {
      requestAnimationFrame(frame);
      if (document.hidden || ts - last < 33 || W < 10) return; last = ts;
      const on = st.status === 'CONNECTED'; const busy = st.status === 'CONNECTING';
      const col = on || busy ? '255,30,60' : '150,150,160';
      ctx.clearRect(0, 0, W, H);
      pts.forEach((p) => { p.x += p.vx; p.y += p.vy; if (p.x < 0) p.x = W; if (p.x > W) p.x = 0; if (p.y < 0) p.y = H; if (p.y > H) p.y = 0; });
      for (let i = 0; i < pts.length; i++) {
        for (let j = i + 1; j < pts.length; j++) {
          const dx = pts[i].x - pts[j].x; const dy = pts[i].y - pts[j].y; const d = Math.sqrt(dx * dx + dy * dy);
          if (d < 120) { ctx.strokeStyle = 'rgba(' + col + ',' + ((1 - d / 120) * (on ? .22 : .1)).toFixed(3) + ')'; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(pts[i].x, pts[i].y); ctx.lineTo(pts[j].x, pts[j].y); ctx.stroke(); }
        }
        ctx.fillStyle = 'rgba(' + col + ',' + (on ? .7 : .35) + ')'; ctx.fillRect(pts[i].x - 1, pts[i].y - 1, 2, 2);
      }
      const c = center();
      if (on || busy) {
        const k = (ts / 2200) % 1;
        for (let i = 0; i < 3; i++) { const f = (k + i / 3) % 1; ctx.strokeStyle = 'rgba(255,30,60,' + (0.28 * (1 - f)).toFixed(3) + ')'; ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(c.x, c.y, 110 + f * 230, 0, Math.PI * 2); ctx.stroke(); }
      }
      if (on) {
        const rate = Math.min(0.9, 0.06 + (st.down + st.up) / 2_500_000);
        if (Math.random() < rate && packets.length < 40) { const p = pts[Math.floor(Math.random() * pts.length)]; packets.push({ x0: p.x, y0: p.y, t: 0, out: Math.random() < .3 }); }
        for (let i = packets.length - 1; i >= 0; i--) {
          const q = packets[i]; q.t += 0.022;
          if (q.t >= 1) { packets.splice(i, 1); continue; }
          const f = q.out ? q.t : 1 - q.t; const x = c.x + (q.x0 - c.x) * f; const y = c.y + (q.y0 - c.y) * f;
          ctx.fillStyle = q.out ? 'rgba(242,242,242,.9)' : 'rgba(255,60,80,.95)'; ctx.fillRect(x - 1.5, y - 1.5, 3, 3);
        }
      } else packets.length = 0;
    }
    window.addEventListener('resize', () => { resize(); drawGraph(); });
    setTimeout(resize, 50); requestAnimationFrame(frame);
    return { resize };
  })();

  // ---------- модальные окна ----------
  function openModal(name) { modal = name; if (name === 'nodes') { nodeQuery = ''; nodeFilter = 'all'; showAllDead = false; } renderModal(); }
  function closeModal() { modal = null; $('modal').classList.add('hidden'); $('modal').innerHTML = ''; }
  function sheet(title, body, footer) {
    return `<div class="sheet hud" role="dialog" aria-label="${esc(title)}"><header><h2 class="grow">${esc(title)}</h2><button class="btn sm ghost" data-action="close-modal">Закрыть</button></header><div class="body">${body}</div>${footer ? '<footer>' + footer + '</footer>' : ''}</div>`;
  }
  const sw = (on, action, label) => `<button class="sw ${on ? 'on' : ''}" data-action="${action}" role="switch" aria-checked="${on}" aria-label="${esc(label)}"></button>`;

  function renderModal() {
    if (!modal) return;
    const el = $('modal'); el.classList.remove('hidden');
    const keepScroll = el.querySelector('.body') ? el.querySelector('.body').scrollTop : 0;
    const activeId = document.activeElement && document.activeElement.id;
    let html = '';
    if (modal === 'add') {
      html = sheet('Добавить ключ', '<textarea id="keyInput" placeholder="hysteria2://пароль@сервер:443?sni=…#Имя" spellcheck="false"></textarea><div class="hint">Можно вставить несколько ссылок, каждую с новой строки</div>',
        '<button class="btn" data-action="paste-key">Вставить из буфера</button><button class="btn primary" data-action="save-key">Сохранить</button>');
    } else if (modal === 'keys') {
      html = sheet('Ключи (' + store.profiles.length + ')', store.profiles.map((p) => `<div class="node ${p.id === store.activeProfileId ? 'sel' : ''}" data-action="pick-key" data-id="${esc(p.id)}"><div class="grow"><div class="nm ell">${esc(p.name)}</div><div class="ad ell">${esc(p.protocol)} · ${esc(p.server)}:${p.port}</div></div><button class="btn sm ghost" data-action="del-key" data-id="${esc(p.id)}" aria-label="Удалить">✕</button></div>`).join('') || '<div class="hint">Ключей пока нет</div>',
        '<button class="btn primary" data-action="open-add">+ Добавить</button>');
    } else if (modal === 'logs') {
      const body = store.settings.log
        ? '<div class="logbox" id="logbox">' + esc(st.logs.slice(-600).join('\n') || 'Пока пусто') + '</div>'
        : '<div class="hint">Журнал выключен. Ядро ничего не пишет, приложение ничего не хранит. Включить: Настройки → «Вести журнал».</div>';
      html = sheet('Журнал', body, store.settings.log ? '<button class="btn" data-action="copy-logs">Копировать</button><button class="btn ghost" data-action="clear-logs">Очистить</button>' : '');
    } else if (modal === 'procs') {
      html = sheet('Процессы напрямую', '<div class="hint">Эти программы будут работать без VPN. Укажите имя exe-файла, например Telegram.exe или Steam.exe.</div><input type="text" id="procInput" placeholder="Имя процесса, например Steam.exe" autocomplete="off"><button class="btn primary" data-action="add-proc">Добавить</button><div class="chips">' +
        store.procBypass.map((n) => `<button class="chip on" data-action="del-proc" data-name="${esc(n)}">${esc(n)} ✕</button>`).join('') + '</div>');
    } else if (modal === 'nodes') {
      html = nodesSheet();
    } else if (modal === 'subs') {
      html = subsSheet();
    } else if (modal === 'settings') {
      html = settingsSheet();
    }
    el.innerHTML = html;
    const body = el.querySelector('.body'); if (body) body.scrollTop = keepScroll;
    if (modal === 'logs') { const lb = $('logbox'); if (lb && lb.parentElement) lb.parentElement.scrollTop = lb.parentElement.scrollHeight; }
    if (modal === 'add') { const ki = $('keyInput'); if (ki) ki.focus(); }
    if (modal === 'nodes' && activeId === 'nodeQ') { const q = $('nodeQ'); if (q) { q.focus(); q.setSelectionRange(q.value.length, q.value.length); } }
  }

  function settingsSheet() {
    const s = store.settings;
    const row = (title, hint, control) => `<div class="setrow"><div class="grow"><div class="nm">${title}</div><div class="hint">${hint}</div></div>${control}</div>`;
    const body =
      row('Вести журнал', 'Выкл: ядро не пишет события, приложение ничего не запоминает', sw(s.log, 'set-log', 'Вести журнал')) +
      row('Discord через мой ключ', 'В каскаде голос Discord идёт через ваш hysteria2-ключ: узлы белых списков часто не тянут UDP', sw(s.discordOwn, 'set-discord', 'Discord через мой ключ')) +
      row('Проверять обновления', 'При запуске и раз в 6 часов', sw(s.autoUpdate, 'set-autoupd', 'Проверять обновления')) +
      `<div class="setrow col"><div class="nm">Токен GitHub</div><div class="hint">Нужен только если подписка или репозиторий с релизами закрыты. Хранится на этом компьютере.</div><input type="text" id="tokenInput" style="-webkit-text-security:disc" placeholder="ghp_…  (необязательно)" value="${esc(s.token)}" autocomplete="off" spellcheck="false"></div>` +
      `<div class="setrow"><div class="grow"><div class="nm">Версия ${esc(st.version)}</div><div class="hint">${st.update ? 'Доступна ' + esc(st.update.tag) : 'Обновления берутся из Releases репозитория ' + esc(REPO)}</div></div>
        <button class="btn sm" data-action="check-update" ${st.checkingUpdate ? 'disabled' : ''}>${st.checkingUpdate ? 'Проверяю…' : 'Проверить'}</button></div>`;
    return sheet('Настройки', body, '<button class="btn ghost" data-action="open-subs">Подписки…</button><button class="btn primary" data-action="save-settings">Готово</button>');
  }

  function subsSheet() {
    const item = (id, name, sub, del) => `<div class="node ${store.activeSubId === id ? 'sel' : ''}" data-action="pick-sub" data-id="${esc(id)}"><div class="grow"><div class="nm ell">${esc(name)}</div><div class="ad ell">${esc(sub)}</div></div>${store.activeSubId === id ? '<span>✓</span>' : ''}${del ? `<button class="btn sm ghost" data-action="del-sub" data-id="${esc(id)}" aria-label="Удалить">✕</button>` : ''}</div>`;
    const body = item(BUILTIN_ID, 'Встроенный пул «Анти белые списки»', '12 источников: zieng2, igareck, rjsxrd', false) +
      store.subs.map((s) => item(s.id, s.name, s.url, true)).join('') +
      '<div class="sect">ДОБАВИТЬ СВОЮ ПОДПИСКУ</div><input type="text" id="subName" placeholder="Название (необязательно)" autocomplete="off"><input type="text" id="subUrl" placeholder="https://…" autocomplete="off" spellcheck="false"><button class="btn primary" data-action="add-sub">Добавить</button>';
    return sheet('Подписки', body, '');
  }

  function nodesSheet() {
    const live = store.nodes.filter((n) => st.delays[n.tag] > 0).sort((a, b) => st.delays[a.tag] - st.delays[b.tag]);
    const liveSet = new Set(live.map((n) => n.tag));
    const q = nodeQuery.trim().toLowerCase();
    const match = (n) => {
      if (q && !n.name.toLowerCase().includes(q) && !n.server.toLowerCase().includes(q)) return false;
      if (nodeFilter === 'reality') return Core.isReality(n);
      if (nodeFilter === 'vision') return Core.isVision(n);
      return true;
    };
    const shownLive = live.filter(match);
    const tested = Object.keys(st.delays).length > 0;
    const dead = nodeFilter === 'live' ? [] : store.nodes.filter((n) => !liveSet.has(n.tag) && match(n));
    const selAuto = store.selectedRelay === 'auto';
    const chip = (id, label) => `<button class="chip ${nodeFilter === id ? 'on' : ''}" data-action="node-filter" data-f="${id}">${label}</button>`;
    const canTest = st.status === 'CONNECTED' && store.cascade && !st.testing;
    let h = `<div class="mono meta" style="margin:0">Источник: ${esc(subLabel())} · <a href="#" data-action="open-subs">сменить</a></div>
      <input type="text" id="nodeQ" placeholder="Поиск по имени или адресу" value="${esc(nodeQuery)}" autocomplete="off">
      <div class="chips">${chip('all', 'Все ' + store.nodes.length)}${chip('live', 'Живые ' + live.length)}${chip('reality', 'Reality')}${chip('vision', 'Vision')}</div>
      <div class="row"><button class="btn sm grow" data-action="test-nodes" ${canTest ? '' : 'disabled'}>${st.testing ? 'Проверяю…' : 'Проверить все узлы'}</button>
      <button class="btn sm" data-action="update-sub" ${st.updatingSub ? 'disabled' : ''}>${st.updatingSub ? 'Загрузка…' : 'Обновить список'}</button></div>`;
    if (!(st.status === 'CONNECTED' && store.cascade)) h += '<div class="hint">Задержки появятся после подключения в режиме «Каскад»: узлы проверяются через ядро.</div>';
    h += `<div class="node ${selAuto ? 'sel' : ''}" data-action="pick-node" data-tag="auto"><div class="grow"><div class="nm">⚡ Авто (быстрейший узел)</div><div class="ad">${st.activeRelay && st.status === 'CONNECTED' ? 'Сейчас: ' + esc(nodeName(st.activeRelay)) : 'Автоматический выбор по задержке'}</div></div>${selAuto ? '<span>✓</span>' : ''}</div>`;
    h += shownLive.map((n) => {
      const ms = st.delays[n.tag]; const sel = store.selectedRelay === n.tag; const active = st.activeRelay === n.tag;
      return `<div class="node ${sel ? 'sel' : ''} ${active && !sel ? 'live' : ''}" data-action="pick-node" data-tag="${esc(n.tag)}"><span class="dot"></span><div class="grow"><div class="nm ell">${esc(n.name)}</div><div class="ad ell">${esc(n.protocol)} · ${esc(n.server)}:${n.port}</div><div class="bar"><i style="width:${Math.round(Math.max(8, 100 - Math.min(400, ms) / 4))}%"></i></div></div><div class="ms">${ms}<div class="ad">мс</div></div></div>`;
    }).join('');
    if (dead.length) {
      h += `<div class="sect">${tested ? 'НЕ ОТВЕЧАЮТ / НЕ ПРОВЕРЕНЫ' : 'НЕ ПРОВЕРЕНЫ'} · ${dead.length}</div>`;
      h += dead.slice(0, showAllDead ? 500 : 8).map((n) => `<div class="node dead"><span class="dot"></span><div class="grow"><div class="nm ell" style="color:var(--t3)">${esc(n.name)}</div></div><span class="ad" style="color:var(--red2)">${st.delays[n.tag] === 0 ? 'нет ответа' : '—'}</span></div>`).join('');
      if (!showAllDead && dead.length > 8) h += `<button class="btn ghost" data-action="show-dead">Показать ещё ${dead.length - 8}</button>`;
    }
    return sheet('Узлы и подписки', h, '');
  }

  // ---------- действия ----------
  async function pasteKeys() {
    try { const t = await navigator.clipboard.readText(); const ki = $('keyInput'); if (ki && t) ki.value = t; else toast('Буфер обмена пуст'); }
    catch (_) { toast('Нет доступа к буферу: вставьте ссылку вручную (Ctrl+V)'); }
  }
  function saveKeys() {
    const ki = $('keyInput'); if (!ki) return;
    try {
      const list = Core.parseKeys(ki.value);
      list.forEach((p) => { const dup = store.profiles.findIndex((x) => x.raw === p.raw); if (dup >= 0) store.profiles.splice(dup, 1); store.profiles.push(p); });
      store.activeProfileId = list[list.length - 1].id; saveSoon();
      toast('Сохранено ключей: ' + list.length); closeModal(); renderAll(); reconnectIfNeeded();
    } catch (e) { toast(e.message); }
  }
  function setSetting(key, val) { store.settings[key] = val; saveSoon(); }

  const actions = {
    toggle: () => (st.status === 'CONNECTED' || st.status === 'CONNECTING' ? disconnect() : connect()),
    connect: () => connect(),
    'dismiss-error': () => { st.status = 'DISCONNECTED'; st.error = ''; renderAll(); },
    'copy-error': () => { navigator.clipboard.writeText(st.error + (st.logs.length ? '\n\n' + st.logs.slice(-40).join('\n') : '')).then(() => toast('Скопировано'), () => toast('Не удалось скопировать')); },
    'open-add': () => openModal('add'), 'open-keys': () => openModal('keys'), 'open-logs': () => openModal('logs'),
    'open-nodes': () => openModal('nodes'), 'open-procs': () => openModal('procs'), 'open-settings': () => openModal('settings'),
    'open-subs': (el, ev) => { ev.preventDefault(); openModal('subs'); },
    'close-modal': () => closeModal(),
    'paste-key': () => pasteKeys(), 'save-key': () => saveKeys(),
    'pick-key': (el) => { store.activeProfileId = el.dataset.id; saveSoon(); closeModal(); renderAll(); reconnectIfNeeded(); },
    'del-key': (el, ev) => { ev.stopPropagation(); store.profiles = store.profiles.filter((p) => p.id !== el.dataset.id); if (!store.profiles.find((p) => p.id === store.activeProfileId)) store.activeProfileId = store.profiles[0] ? store.profiles[0].id : ''; saveSoon(); renderModal(); renderAll(); },
    'copy-logs': () => { navigator.clipboard.writeText(st.logs.join('\n')).then(() => toast('Журнал скопирован'), () => toast('Не удалось скопировать')); },
    'clear-logs': () => { st.logs = []; renderModal(); },
    'cascade-on': () => { if (!store.cascade) { store.cascade = true; saveSoon(); renderAll(); reconnectIfNeeded(); } },
    'cascade-off': () => { if (store.cascade) { store.cascade = false; saveSoon(); renderAll(); reconnectIfNeeded(); } },
    'update-sub': () => updateSubscription(false).then(() => reconnectIfNeeded()).catch(() => {}),
    'test-nodes': () => testNodes('all'),
    'pick-node': (el) => selectNode(el.dataset.tag),
    'node-filter': (el) => { nodeFilter = el.dataset.f; renderModal(); },
    'show-dead': () => { showAllDead = true; renderModal(); },
    'pick-sub': (el) => { store.activeSubId = el.dataset.id; store.nodes = []; store.liveTags = []; st.delays = {}; store.lastSubUpdate = 0; saveSoon(); renderAll(); updateSubscription(false).then(() => reconnectIfNeeded()).catch(() => {}); },
    'del-sub': (el, ev) => { ev.stopPropagation(); store.subs = store.subs.filter((s) => s.id !== el.dataset.id); if (store.activeSubId === el.dataset.id) store.activeSubId = BUILTIN_ID; saveSoon(); renderModal(); renderCascade(); },
    'add-sub': () => {
      const url = ($('subUrl').value || '').trim(); const name = ($('subName').value || '').trim();
      if (!/^https?:\/\/\S+$/i.test(url)) { toast('Нужна ссылка вида https://…'); return; }
      const id = 'sub_' + Date.now().toString(36);
      store.subs.push({ id, name: name || url.replace(/^https?:\/\//, '').slice(0, 40), url });
      saveSoon(); renderModal(); toast('Подписка добавлена: выберите её в списке');
    },
    'toggle-ru': () => { store.ruSplit = !store.ruSplit; saveSoon(); renderRu(); reconnectIfNeeded(); },
    'update-rules': async () => {
      st.updatingRules = true; renderRu();
      try { st.rulesPresent = await invoke('ensure_rules', { force: true }); toast('Базы РФ обновлены (' + st.rulesPresent.length + ' из 3)'); await reconnectIfNeeded(); }
      catch (e) { toast('Не удалось обновить базы: ' + e); }
      st.updatingRules = false; renderRu();
    },
    'add-proc': () => {
      const i = $('procInput'); const v = i ? i.value.trim() : '';
      if (!v) return;
      if (!/^[^\\/:*?"<>|]+$/.test(v)) { toast('Укажите только имя файла, без пути'); return; }
      if (!store.procBypass.includes(v)) store.procBypass.push(v);
      saveSoon(); renderModal(); renderRu(); reconnectIfNeeded();
    },
    'del-proc': (el) => { store.procBypass = store.procBypass.filter((n) => n !== el.dataset.name); saveSoon(); renderModal(); renderRu(); reconnectIfNeeded(); },
    'set-log': () => { setSetting('log', !store.settings.log); if (!store.settings.log) st.logs = []; renderModal(); reconnectIfNeeded(); },
    'set-discord': () => { setSetting('discordOwn', !store.settings.discordOwn); renderModal(); reconnectIfNeeded(); },
    'set-autoupd': () => { setSetting('autoUpdate', !store.settings.autoUpdate); renderModal(); },
    'save-settings': () => { const t = $('tokenInput'); if (t) setSetting('token', t.value.trim()); closeModal(); },
    'check-update': () => { const t = $('tokenInput'); if (t) store.settings.token = t.value.trim(); checkUpdate(true); },
    'install-update': () => installUpdate()
  };

  document.addEventListener('click', (ev) => {
    const el = ev.target.closest('[data-action]');
    if (!el) { if (ev.target === $('modal')) closeModal(); return; }
    const fn = actions[el.dataset.action];
    if (fn) fn(el, ev);
  });
  document.addEventListener('input', (ev) => { if (ev.target && ev.target.id === 'nodeQ') { nodeQuery = ev.target.value; renderModal(); } });
  document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape' && modal) closeModal(); });

  // ---------- старт ----------
  async function init() {
    await loadStore();
    try { st.paths = await invoke('paths'); } catch (e) { st.paths = { data: '', rules: '' }; }
    try { st.version = await T.app.getVersion(); } catch (_) { /* версия неизвестна */ }
    await listen('core-log', (e) => log(e.payload));
    await listen('core-exit', (e) => {
      if (userStopped) return;
      if (st.status === 'CONNECTED' || st.status === 'CONNECTING') {
        stopPollers(); st.status = 'ERROR';
        st.error = 'Ядро остановилось (код ' + e.payload + ').' + (st.logs.length ? '\n' + st.logs.slice(-8).join('\n') : '\nЖурнал выключен: включите его в настройках, чтобы увидеть причину.');
        renderAll();
      }
    });
    window.addEventListener('beforeunload', () => { flushTraffic(); try { invoke('store_write', { json: JSON.stringify(store) }); } catch (_) { /* закрытие */ } });
    setInterval(() => { const c = $('clock'); if (c && st.since) c.textContent = fmtClock(Date.now() - st.since); }, 1000);
    renderAll();
    log('BrokeSec Desktop ' + st.version + ' запущен');
    if (store.settings.autoUpdate) { setTimeout(() => checkUpdate(false), 4000); setInterval(() => { if (store.settings.autoUpdate) checkUpdate(false); }, 6 * 3600 * 1000); }
  }
  init();
})();
