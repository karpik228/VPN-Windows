'use strict';
// BrokeSec Desktop: интерфейс, WARP-каскад, 4 IP, реальный пинг, надёжное сохранение store.json.
(function () {
  const Core = window.BrokeCore;
  const T = window.__TAURI__;
  const invoke = T.core.invoke;
  const listen = T.event.listen;

  const REPO = 'karpik228/VPN-Windows';
  const DELAY_URL = 'https://www.gstatic.com/generate_204';
  const BUILTIN_ID = 'builtin';
  const SUB_STALE_MS = 6 * 3600 * 1000;
  const RULES_STALE_MS = 7 * 86400 * 1000;
  const BUILTIN_URLS = [
    'https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt',
    'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt',
    'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt'
  ].concat([1, 2, 3, 4, 5, 6, 7, 8, 9].map((i) => 'https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-' + i + '.txt'));
  const STEPS = ['Проверяю базы маршрутов', 'Загружаю узлы', 'Собираю туннель', 'Запускаю ядро', 'Проверяю связь'];
  const WARP_IP_RE = /\b((?:162\.159|188\.114)\.\d{1,3}\.\d{1,3}|(?:8\.6\.112|8\.47\.69)\.\d{1,3})(?::(\d{1,5}))?\b/;

  const DEFAULTS = {
    logLevel: 'info',
    discordOwn: false,
    autoUpdate: true,
    token: '',
    connectOnStart: false,
    closeToTray: true,
    autoReconnect: true,
    smartFallback: true,
    showIp: true,
    sendStatus: true
  };
  const store = {
    schemaVer: 2,
    profiles: [],
    activeProfileId: '',
    subs: [],
    activeSubId: BUILTIN_ID,
    nodes: [],
    liveTags: [],
    lastSubUpdate: 0,
    rulesTs: 0,
    cascadeMode: 'auto', // 'off' | 'auto' | 'on'
    cascadeModeUserSet: false,
    warpCascade: true,
    warpCascadeUserSet: false,
    ruSplit: true,
    selectedRelay: 'auto',
    protocol: 'auto', // единый ключ: 'auto' | 'hy2' | 'vless'
    procBypass: [],
    traffic: {},
    route: { direct: 0, proxy: 0, blocked: 0 },
    welcomed: false,
    settings: Object.assign({}, DEFAULTS)
  };
  const st = {
    status: 'DISCONNECTED',
    error: '',
    down: 0,
    up: 0,
    total: 0,
    ping: -1,
    measuringPing: false,
    since: 0,
    step: -1,
    stepText: '',
    progress: 0,
    notice: null,
    activeRelay: '',
    antiBsNodeIp: '',
    warpIp: '',
    activeProto: '',
    warpStatus: '',
    delays: {},
    testing: false,
    updatingSub: false,
    updatingRules: false,
    logs: [],
    coreTail: [],
    paths: null,
    secret: '',
    rulesPresent: [],
    coreTags: [],
    version: '0.0.0',
    update: null,
    updating: false,
    checkingUpdate: false,
    forceCascade: false,
    autostart: false,
    realIp: null,
    vpnIp: null,
    ipLoading: false,
    confirmReset: false
  };

  let storeLoaded = false;
  let storeCorrupted = false;
  let userStopped = false;
  let connecting = false;
  let resetting = false;
  let pollTimer = null;
  let pingTimer = null;
  let statusTimer = null;
  let saveTimer = null;
  let lastTotals = null;
  const seenConn = new Map();
  let modal = null;
  let lastModal = null;
  let nodeQuery = '';
  let nodeFilter = 'all';
  let showAllDead = false;
  let pendingTraffic = 0;
  let pingFails = 0;
  let recovering = false;
  let lastRecover = 0;
  const crashTimes = [];
  const hist = { down: new Array(60).fill(0), up: new Array(60).fill(0) };
  const shown = { down: 0, up: 0, total: 0 };
  const cursorDrag = { a: { x: 0, y: 0 }, b: { x: 0, y: 0 }, c: { x: 0, y: 0 } };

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
    const el = $('toast'); el.textContent = text; el.classList.remove('hidden'); el.classList.remove('show'); void el.offsetWidth; el.classList.add('show');
    clearTimeout(toast.t); toast.t = setTimeout(() => el.classList.add('hidden'), 3600);
  }
  let logRenderQueued = false;
  function log(line) {
    if (store.settings.logLevel === 'off') return;
    const clean = String(line).replace(/\u001b\[[;\d]*m/g, '').trim();
    if (!clean) return;
    st.logs.push(clean);
    if (st.logs.length > 2000) st.logs.splice(0, st.logs.length - 2000);
    if (modal === 'logs' && !logRenderQueued) { logRenderQueued = true; requestAnimationFrame(() => { logRenderQueued = false; if (modal === 'logs') renderModal(); }); }
  }
  function isCombo() { const p = activeProfile(); return !!(p && p.outs && p.outs.hy2 && p.outs.vless); }
  function activeProfile() { return store.profiles.find((p) => p.id === store.activeProfileId) || store.profiles[0] || null; }
  function effCascade() {
    if (!activeProfile()) return true;
    if (st.forceCascade) return true;
    return store.cascadeMode === 'on';
  }
  function effWarp() {
    return !effCascade() && !!store.warpCascade && !!activeProfile();
  }
  function randomSecret() { const a = new Uint8Array(16); crypto.getRandomValues(a); return Array.from(a, (x) => x.toString(16).padStart(2, '0')).join(''); }
  function nodeName(tag) { const n = store.nodes.find((x) => x.tag === tag); return n ? n.name : tag; }
  const cancelled = () => { const e = new Error('cancelled'); e.cancelled = true; return e; };
  function checkAbort() { if (userStopped) throw cancelled(); }

  // ---------- отказоустойчивое хранилище ----------
  async function loadStore() {
    let parsedOk = false;
    try {
      const raw = await invoke('store_read');
      if (raw && raw.trim()) {
        const j = JSON.parse(raw);
        Object.assign(store, j);
        const old = j.settings || {};
        store.settings = Object.assign({}, DEFAULTS, old);
        if (old.log === false && !old.logLevel) store.settings.logLevel = 'off';
        delete store.settings.log;
        parsedOk = true;
      }
    } catch (e) {
      storeCorrupted = true;
      log('Ошибка чтения store.json: ' + e);
    }

    if (parsedOk && (!store.schemaVer || store.schemaVer < 2)) {
      if (!store.cascadeMode) {
        store.cascadeMode = store.cascade === true ? 'on' : 'auto';
      }
      if (typeof store.warpCascade !== 'boolean') {
        store.warpCascade = true;
      }
      if (store.settings.logLevel === 'warn') {
        store.settings.logLevel = 'info';
      }
      delete store.cascade;
      store.schemaVer = 2;
    }

    if (!store.cascadeModeUserSet && !['off', 'auto', 'on'].includes(store.cascadeMode)) {
      store.cascadeMode = 'auto';
    }
    if (!store.warpCascadeUserSet && typeof store.warpCascade !== 'boolean') {
      store.warpCascade = true;
    }

    try {
      const rawNodes = await invoke('nodes_cache_read');
      if (rawNodes && rawNodes.trim()) {
        const parsedNodes = JSON.parse(rawNodes);
        if (Array.isArray(parsedNodes) && parsedNodes.length) {
          store.nodes = parsedNodes;
        }
      } else if (Array.isArray(store.nodes) && store.nodes.length) {
        await invoke('nodes_cache_write', { json: JSON.stringify(store.nodes) });
      }
    } catch (_) {}

    store.subs = (store.subs || []).filter((s) => s.id !== 'default_wl_sub' && s.url);
    if (store.activeSubId !== BUILTIN_ID && !store.subs.find((s) => s.id === store.activeSubId)) store.activeSubId = BUILTIN_ID;
    if (!store.route) store.route = { direct: 0, proxy: 0, blocked: 0 };
    if (!store.traffic) store.traffic = {};
    if (!['auto', 'hy2', 'vless'].includes(store.protocol)) store.protocol = 'auto';
    if (!Array.isArray(store.procBypass)) store.procBypass = [];
    if (!Array.isArray(store.liveTags)) store.liveTags = [];
    if (!Array.isArray(store.profiles)) store.profiles = [];
    if (!Array.isArray(store.nodes)) store.nodes = [];
    if (!['off', 'warn', 'info'].includes(store.settings.logLevel)) store.settings.logLevel = 'info';
    if (!store.settings.dOwnMigrated) { store.settings.discordOwn = false; store.settings.dOwnMigrated = true; }
    storeLoaded = true;
  }

  function saveSoon() { clearTimeout(saveTimer); saveTimer = setTimeout(saveNow, 600); }
  async function saveNow() {
    if (!storeLoaded || resetting || storeCorrupted) return;
    flushTraffic();
    try {
      const lightStore = Object.assign({}, store);
      delete lightStore.nodes;
      await invoke('store_write', { json: JSON.stringify(lightStore) });
    } catch (e) { log('Не удалось сохранить настройки: ' + e); }
  }
  async function saveNodesCache() {
    if (!storeLoaded || resetting) return;
    try { await invoke('nodes_cache_write', { json: JSON.stringify(store.nodes || []) }); } catch (_) {}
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
    let json = null; try { json = JSON.parse(text); } catch (_) {}
    return { status, json, text };
  }
  async function waitCore(maxMs) {
    const t0 = Date.now();
    while (Date.now() - t0 < maxMs) {
      if (userStopped) return false;
      if (!(await invoke('core_running'))) return false;
      try { const r = await clash('GET', '/version', null, 1500); if (r.status === 200) return true; } catch (_) {}
      await sleep(350);
    }
    return false;
  }

  // ---------- IP и логи WARP ----------
  async function lookupIp() {
    const tryOne = async (url, map) => { try { const j = JSON.parse(await httpGet(url)); return map(j); } catch (_) { return null; } };
    return (await tryOne('https://ipwho.is/', (j) => (j && j.success !== false && j.ip ? { ip: j.ip, cc: j.country_code || '', country: j.country || '', isp: (j.connection && j.connection.isp) || '' } : null)))
      || (await tryOne('https://ipinfo.io/json', (j) => (j && j.ip ? { ip: j.ip, cc: j.country || '', country: j.country || '', isp: j.org || '' } : null)));
  }
  async function refreshAntiBsIp() {
    if (!effCascade()) { st.antiBsNodeIp = ''; return; }
    const tag = st.activeRelay || (store.selectedRelay !== 'auto' ? store.selectedRelay : '');
    const node = store.nodes.find((n) => n.tag === tag);
    if (!node || !node.server) { st.antiBsNodeIp = ''; return; }
    try {
      const ip = await invoke('resolve_ipv4', { host: node.server });
      st.antiBsNodeIp = ip || node.server;
    } catch (_) { st.antiBsNodeIp = node.server; }
  }
  async function refreshIp(which) {
    if (!store.settings.showIp) { renderIp(); return; }
    st.ipLoading = true; renderIp();
    let info = null;
    for (let i = 0; i < 4 && !info; i++) { if (i) await sleep(1500); info = await lookupIp(); if (userStopped && which === 'vpn') break; }
    if (which === 'vpn') st.vpnIp = info; else st.realIp = info;
    await refreshAntiBsIp();
    st.ipLoading = false; renderIp();
  }
  // Готовый профиль WARP из пула (warp_pool.json рядом с интерфейсом): номер выбирается случайно один раз
  // и запоминается, чтобы устройство не менялось от запуска к запуску. Нет пула — ядро регистрирует WARP само.
  async function pickWarpProfile() {
    try {
      const res = await fetch('warp_pool.json', { cache: 'no-store' });
      if (!res.ok) return null;
      const pool = await res.json();
      if (!Array.isArray(pool) || !pool.length) return null;
      let idx = Number.isInteger(store.warpPoolIdx) ? store.warpPoolIdx : -1;
      if (idx < 0 || idx >= pool.length) { idx = Math.floor(Math.random() * pool.length); store.warpPoolIdx = idx; saveSoon(); }
      log('WARP: готовый профиль из пула #' + idx + ' (без регистрации)');
      return pool[idx];
    } catch (_) { return null; }
  }
  function noteCoreLogForWarp(line) {
    if (!effWarp()) return;
    const low = String(line || '').toLowerCase();
    // Строки про соединения пользователя (в них есть proxy-*-warp и чужие адреса) — не про точку WARP.
    if (/outbound connection|outbound packet|inbound|dns:|router:|connection:|monitoring:|proxy-(hy2|vless|warp|direct|auto)/.test(low)) return;
    const m = String(line || '').match(WARP_IP_RE);
    if (m && (low.includes('warp') || low.includes('endpoint') || m[1].startsWith('162.159.') || m[1].startsWith('188.114.'))) {
      const ep = m[2] ? (m[1] + ':' + m[2]) : m[1];
      if (ep !== st.warpIp) {
        st.warpIp = ep;
        renderIp();
        renderChain();
        if (st.status === 'CONNECTED') sendStatus();
      }
    }
    if (low.includes('warp')) {
      st.warpStatus = String(line).replace(/^.*\]\s*/, '').slice(0, 70);
      renderWarp();
    }
  }

  // ---------- подключение ----------
  function setStep(i, text) { st.step = i; st.stepText = text; st.progress = (i + 1) / STEPS.length; renderHero(); }

  async function connect() {
    if (connecting || st.status === 'CONNECTING') return;
    if (!effCascade() && !activeProfile()) { openModal('add'); return; }
    connecting = true; userStopped = false; st.status = 'CONNECTING'; st.error = ''; st.notice = null; st.progress = 0; st.step = 0; st.vpnIp = null; st.warpIp = ''; st.activeProto = ''; st.antiBsNodeIp = ''; st.warpStatus = effWarp() ? 'подключаю WARP…' : ''; renderAll();
    try {
      for (let attempt = 0; attempt < 2; attempt++) {
        const verdict = await connectOnce();
        if (verdict === 'fallback') continue;
        break;
      }
    } catch (e) {
      if (e && e.cancelled) { st.status = 'DISCONNECTED'; try { await invoke('core_stop'); } catch (_) {} } else {
        st.status = 'ERROR'; st.error = humanError(String(e && e.message ? e.message : e));
        log('Ошибка: ' + st.error);
        stopPollers();
        try { await invoke('core_stop'); } catch (_) {}
      }
    } finally { connecting = false; }
    renderAll();
    if (st.status === 'CONNECTED') onConnected();
  }

  function humanError(m) {
    if (/Не найдено ядро/.test(m)) return m + '\nПереустановите приложение: файл ядра отсутствует или удалён антивирусом.';
    if (/Access is denied|отказано в доступе|os error 5/i.test(m)) return m + '\nЗапустите BrokeSec от имени администратора.';
    return m;
  }

  async function connectOnce() {
    const profile = activeProfile();
    const useCascade = effCascade();
    const useWarp = effWarp();
    setStep(0, STEPS[0]);
    st.rulesPresent = await invoke('ensure_rules', { force: false });
    const stale = !store.rulesTs || Date.now() - store.rulesTs > RULES_STALE_MS;
    if (stale && store.ruSplit) {
      try { st.rulesPresent = await invoke('ensure_rules', { force: true }); store.rulesTs = Date.now(); saveSoon(); } catch (_) {}
    }
    checkAbort();
    if (store.ruSplit && st.rulesPresent.length < 3) log('Базы РФ скачаны не полностью: обход РФ может быть неполным');
    if (useCascade && (!store.nodes.length || Date.now() - store.lastSubUpdate > SUB_STALE_MS)) {
      setStep(1, STEPS[1]);
      try { await updateSubscription(true); } catch (e) { if (!store.nodes.length) throw new Error('Не удалось загрузить узлы: ' + e.message + '\nПроверьте интернет без VPN.'); }
      checkAbort();
    }
    if (useWarp) st.warpProfile = await pickWarpProfile();
    setStep(2, STEPS[2]);
    const special = new Set([Core.AUTO_TAG, 'proxy', 'proxy-direct', 'proxy-warp', 'proxy-auto', 'proxy-hy2', 'proxy-vless', 'proxy-hy2-direct', 'proxy-hy2-warp', 'proxy-vless-direct', 'proxy-vless-warp', 'own', 'direct', 'block', 'dns-out']);
    const build = () => {
      st.secret = randomSecret();
      const c = Core.buildConfig({
        profile,
        nodes: store.nodes,
        cascade: useCascade,
        warpCascade: useWarp,
        ruSplit: store.ruSplit,
        selectedRelay: store.selectedRelay,
        protocol: store.protocol,
        preferredTags: store.liveTags,
        rulesDir: st.paths.rules,
        rules: st.rulesPresent,
        procBypass: store.procBypass,
        secret: st.secret,
        logLevel: store.settings.logLevel,
        discordOwn: store.settings.discordOwn && !st.forceCascade,
        warpProfile: useWarp ? st.warpProfile : null
      });
      st.coreTags = c.outbounds.filter((o) => !special.has(o.tag)).map((o) => o.tag);
      return c;
    };
    setStep(3, STEPS[3]);
    log('Запуск ядра Hiddify (' + (useCascade ? 'каскад Анти-БС' : (useWarp ? 'WARP каскад -> ' + profile.name : profile.name)) + ')');
    let ready = false; let dropped = 0;
    for (let attempt = 0; attempt < 8 && !ready; attempt++) {
      const cfg = build();
      st.coreTail.length = 0;
      await invoke('core_start', { config: JSON.stringify(cfg, null, 2) });
      ready = await waitCore(20000);
      checkAbort();
      if (ready) break;
      try { await invoke('core_stop'); } catch (_) {}
      const m = st.coreTail.join('\n').match(/outbound\[(\d+)\]/);
      const badTag = m && cfg.outbounds[parseInt(m[1], 10)] ? cfg.outbounds[parseInt(m[1], 10)].tag : null;
      if (badTag && st.coreTags.includes(badTag) && dropped < 6) {
        dropped++; store.nodes = store.nodes.filter((n) => n.tag !== badTag); store.liveTags = store.liveTags.filter((t) => t !== badTag); saveNodesCache(); saveSoon();
        log('Узел отвергнут ядром и удалён из списка: ' + nodeName(badTag));
        continue;
      }
      if (attempt === 0) { log('Ядро не ответило, пробую ещё раз'); continue; }
      break;
    }
    if (!ready) {
      const tail = (store.settings.logLevel !== 'off' ? st.logs : st.coreTail).slice(-6).join('\n');
      throw new Error('Ядро не запустилось.' + (tail ? '\n' + tail : ''));
    }
    st.coreTail.length = 0;
    try { await invoke('core_forget_config'); } catch (_) {}
    st.status = 'CONNECTED'; st.since = Date.now(); st.down = 0; st.up = 0; st.total = 0; st.ping = -1; st.delays = {};
    shown.down = shown.up = shown.total = 0; pingFails = 0;
    hist.down.fill(0); hist.up.fill(0); lastTotals = null; seenConn.clear();
    setStep(4, STEPS[4]);
    startPollers();

    if (!useCascade) {
      let ok = false;
      for (let i = 0; i < 3 && !ok; i++) { ok = await probeLink(); if (!ok) await sleep(1200); checkAbort(); }
      if (!ok && (store.settings.smartFallback || store.cascadeMode === 'auto')) {
        log('Свой сервер не отвечает: включаю каскад Анти-БС на эту сессию');
        st.forceCascade = true;
        st.notice = { text: 'Ваш сервер не отвечает. Включён каскад Анти-БС: он подберёт рабочий узел сам.', ok: false };
        stopPollers(); await invoke('core_stop'); st.status = 'CONNECTING'; st.step = 0;
        return 'fallback';
      }
      if (!ok) st.notice = { text: 'Сервер не отвечает на проверку. Если сайты не открываются, включите каскад.', ok: false };
    } else {
      await probeLink();
      testNodes('quick');
    }
    return 'ok';
  }

  async function probeLink() {
    st.measuringPing = true;
    updateTelemetryText();
    try {
      let target = 'proxy';
      try {
        const pr = await clash('GET', '/proxies/proxy', null, 2000);
        let now = pr.json && pr.json.now;
        if (now === Core.AUTO_TAG) {
          const ar = await clash('GET', '/proxies/' + Core.AUTO_TAG, null, 2000);
          now = ar.json && ar.json.now;
        }
        if (now && now !== 'direct' && now !== 'block') target = now;
      } catch (_) {}
      const r = await clash('GET', '/proxies/' + encodeURIComponent(target) + '/delay?url=' + encodeURIComponent(DELAY_URL) + '&timeout=5000', null, 7000);
      if (r.json && r.json.delay > 0) {
        st.ping = r.json.delay;
        return true;
      }
      if (target !== 'proxy') {
        const fb = await clash('GET', '/proxies/proxy/delay?url=' + encodeURIComponent(DELAY_URL) + '&timeout=5000', null, 7000);
        if (fb.json && fb.json.delay > 0) {
          st.ping = fb.json.delay;
          return true;
        }
      }
    } catch (_) {}
    finally {
      st.measuringPing = false;
      updateTelemetryText();
    }
    return false;
  }

  function onConnected() {
    renderAll();
    setTimeout(() => refreshIp('vpn'), 1200);
    if (!store.welcomed && !document.hidden) setTimeout(() => { if (st.status === 'CONNECTED' && !modal) { store.welcomed = true; saveSoon(); openModal('welcome'); } }, 2200);
  }

  async function disconnect() {
    userStopped = true;
    stopPollers();
    try { await invoke('core_stop'); } catch (_) {}
    st.status = 'DISCONNECTED'; st.down = 0; st.up = 0; st.ping = -1; st.measuringPing = false; st.activeRelay = ''; st.antiBsNodeIp = ''; st.warpIp = ''; st.activeProto = ''; st.warpStatus = ''; st.since = 0; st.notice = null; st.vpnIp = null; st.step = -1;
    hist.down.fill(0); hist.up.fill(0);
    log('Отключено');
    await saveNow();
    renderAll();
    if (store.settings.showIp) refreshIp('real');
  }

  async function reconnectIfNeeded() {
    if (st.status !== 'CONNECTED') return;
    stopPollers();
    await connect();
  }

  // ---------- опросы и телеметрия панели ----------
  function startPollers() {
    stopPollers();
    pollTimer = setInterval(pollOnce, 1500);
    pingTimer = setInterval(pingOnce, 10000);
    statusTimer = setInterval(sendStatus, 30000);
    setTimeout(pingOnce, 1500);
    setTimeout(sendStatus, 2500);
  }
  function stopPollers() { clearInterval(pollTimer); clearInterval(pingTimer); clearInterval(statusTimer); pollTimer = pingTimer = statusTimer = null; }

  let netKind = 'unknown'; let netKindAt = 0;
  async function sendStatus() {
    if (st.status !== 'CONNECTED' || store.settings.sendStatus === false) return;
    const p = activeProfile();
    if (!p || !p.out || p.out.type !== 'hysteria2' || !p.out.password) return;
    const panelHost = String(p.server || '').trim().toLowerCase();
    if (!panelHost.includes('.') || /^[0-9.:]+$/.test(panelHost) || !/^[a-z0-9.-]+$/.test(panelHost)) return;
    if (Date.now() - netKindAt > 40000) {
      try { netKind = await invoke('net_type'); } catch (_) { netKind = 'unknown'; }
      netKindAt = Date.now();
    }
    const cascade = effCascade();
    const warp = effWarp();
    const mode = cascade ? 'cascade_bs' : (warp ? 'cascade_warp' : 'direct');
    const cascadeType = cascade ? 'anti_bs' : (warp ? 'warp' : 'direct');
    const relay = cascade ? (st.activeRelay ? nodeName(st.activeRelay) : '') : (warp ? (st.warpIp || 'WARP') : (p.name || ''));
    const build = String(st.version || '').split('.')[2];
    const base = String(st.version || '').split('.').slice(0, 2).join('.');
    const payload = {
      password: p.out.password,
      mode,
      cascade: cascade || warp,
      cascade_type: cascadeType,
      warp: warp && !cascade,
      network: netKind,
      client_version: 'BrokeSec Desktop ' + (base || st.version) + (build ? ' (#' + build + ')' : ''),
      relay: String(relay).replace(/ \(БС\)$/, '').trim(),
      platform: 'windows'
    };
    if (st.activeProto) payload.proto = st.activeProto;
    if (warp && st.warpIp) payload.warp_ip = st.warpIp;
    try { await invoke('send_telemetry', { host: panelHost, payload: JSON.stringify(payload) }); } catch (_) {}
  }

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
        if (hist.down.length > 60) hist.down.shift(); hist.up.shift();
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
      if (tick % 4 === 0) { await refreshActiveRelay(); await refreshActiveProto(); saveSoon(); renderStats(); }
      drawGraph();
    } catch (_) {} finally { polling = false; }
  }
  async function pingOnce() {
    if (st.status !== 'CONNECTED') return;
    const ok = await probeLink();
    if (!ok) { st.ping = -1; pingFails++; } else pingFails = 0;
    if (pingFails >= 3) { pingFails = 0; recover(); }
  }

  async function recover() {
    if (recovering || st.status !== 'CONNECTED' || Date.now() - lastRecover < 90000) return;
    recovering = true; lastRecover = Date.now();
    try {
      log('Связь пропала: восстанавливаю');
      if (effCascade()) {
        st.notice = { text: 'Связь пропала. Ищу рабочий узел…', ok: false }; renderNotices();
        await testNodes('quick');
        const best = Object.keys(st.delays).filter((t) => st.delays[t] > 0).sort((a, b) => st.delays[a] - st.delays[b])[0];
        if (best && store.selectedRelay !== 'auto') { await selectNode('auto'); }
        if (!best) { try { await updateSubscription(true); } catch (_) {} await reconnectIfNeeded(); }
        else { st.notice = { text: 'Связь восстановлена: переключился на живой узел.', ok: true }; renderNotices(); setTimeout(() => { if (st.notice && st.notice.ok) { st.notice = null; renderNotices(); } }, 6000); }
      } else if (store.settings.smartFallback || store.cascadeMode === 'auto') {
        st.forceCascade = true;
        st.notice = { text: 'Ваш сервер перестал отвечать. Перехожу на каскад Анти-БС.', ok: false };
        await reconnectIfNeeded();
      }
    } finally { recovering = false; }
  }

  // Переключение протокола на лету (без переподключения): меняем выбор селектора ядра.
  async function setProto(mode) {
    store.protocol = mode; saveSoon();
    st.activeProto = '';
    renderProto(); renderHeader();
    if (st.status !== 'CONNECTED' || effCascade() || !isCombo()) return;
    const name = mode === 'auto' ? 'proxy-auto' : 'proxy-' + mode;
    try {
      const r = await clash('PUT', '/proxies/proxy', { name });
      if (r.status >= 300) { toast('Протокол не принят ядром'); return; }
      await refreshActiveProto();
      await probeLink();
      refreshIp('vpn');
      toast(mode === 'auto' ? 'Протокол: авто' : 'Протокол: ' + protoName(mode));
    } catch (_) { toast('Не удалось переключить протокол'); }
  }

  // Единый ключ: какой протокол сейчас выбрал автовыбор (hy2 или vless).
  async function refreshActiveProto() {
    const p = activeProfile();
    if (effCascade() || !p || !p.outs || !p.outs.hy2 || !p.outs.vless) { if (st.activeProto) { st.activeProto = ''; } return; }
    try {
      const r = await clash('GET', '/proxies/proxy', null, 3000);
      let now = r.json && r.json.now;
      if (now === 'proxy-auto') { const a = await clash('GET', '/proxies/proxy-auto', null, 3000); now = a.json && a.json.now; }
      const proto = now === 'proxy-vless' ? 'vless' : (now === 'proxy-hy2' ? 'hy2' : '');
      if (proto && proto !== st.activeProto) {
        st.activeProto = proto;
        log('Протокол: ' + (proto === 'vless' ? 'VLESS Reality' : 'Hysteria 2'));
        renderChain(); renderHeader(); renderProto();
        if (st.status === 'CONNECTED') sendStatus();
      }
    } catch (_) {}
  }

  async function refreshActiveRelay() {
    if (!effCascade()) { st.activeRelay = ''; st.antiBsNodeIp = ''; return; }
    try {
      const r = await clash('GET', '/proxies/proxy', null, 3000);
      let now = r.json && r.json.now;
      if (now === Core.AUTO_TAG) { const a = await clash('GET', '/proxies/' + Core.AUTO_TAG, null, 3000); now = a.json && a.json.now; }
      const changed = (now || '') !== st.activeRelay;
      st.activeRelay = now || '';
      if (changed) await refreshAntiBsIp();
      renderChain();
      renderIp();
      if (changed && st.status === 'CONNECTED') sendStatus();
    } catch (_) {}
  }

  async function onCoreExit(code) {
    if (userStopped || connecting) return;
    if (st.status !== 'CONNECTED') return;
    stopPollers();
    const now = Date.now();
    crashTimes.push(now); while (crashTimes.length && now - crashTimes[0] > 300000) crashTimes.shift();
    const tail = st.logs.slice(-8).join('\n');
    log('Ядро остановилось, код ' + code);
    if (store.settings.autoReconnect && crashTimes.length <= 4) {
      const wait = [1500, 4000, 9000, 20000][crashTimes.length - 1] || 20000;
      st.status = 'CONNECTING'; st.step = 0; st.stepText = 'Ядро остановилось: переподключаюсь'; st.notice = { text: 'Ядро остановилось. Переподключаюсь автоматически…', ok: false }; renderAll();
      await sleep(wait);
      if (userStopped) return;
      st.status = 'DISCONNECTED'; connecting = false;
      await connect();
      return;
    }
    st.status = 'ERROR';
    st.error = 'Ядро остановилось (код ' + code + ') и не поднимается снова.' + (tail ? '\n' + tail : '\nЖурнал выключен: включите его в настройках, чтобы увидеть причину.');
    renderAll();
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
      store.nodes = nodes;
      store.lastSubUpdate = Date.now();
      store.selectedRelay = 'auto';
      if (!store.cascadeModeUserSet) store.cascadeMode = 'auto';
      st.delays = {};
      store.liveTags = store.liveTags.filter((t) => nodes.some((n) => n.tag === t));
      await saveNodesCache();
      await saveNow();
      if (!silent) toast('Загружено узлов: ' + nodes.length);
    } catch (e) {
      log('Ошибка подписки: ' + e.message);
      if (!silent) toast('Ошибка подписки: ' + e.message);
      throw e;
    } finally { st.updatingSub = false; renderCascade(); if (modal === 'nodes') renderModal(); }
  }

  async function testNodes(mode) {
    if (st.status !== 'CONNECTED' || !effCascade() || st.testing) return;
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
    if (st.status === 'CONNECTED' && effCascade()) {
      const name = tag === 'auto' ? Core.AUTO_TAG : tag;
      try {
        const r = await clash('PUT', '/proxies/proxy', { name });
        if (r.status >= 300) toast('Узел не принят ядром');
        await refreshActiveRelay();
        await probeLink();
        refreshIp('vpn');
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
      const assets = j.assets || [];
      const asset = assets.find((a) => /\.exe$/i.test(a.name));
      const sig = asset && assets.find((a) => a.name === asset.name + '.sig');
      if (j.tag_name && asset && isNewer(j.tag_name, st.version)) {
        st.update = { tag: j.tag_name, url: asset.url, sigUrl: sig ? sig.url : '', name: asset.name };
        if (manual) toast(sig ? 'Доступна версия ' + j.tag_name : 'Версия ' + j.tag_name + ' без подписи: установите вручную с GitHub');
      } else { st.update = null; if (manual) toast('Установлена последняя версия'); }
    } catch (e) {
      if (manual) toast(/404/.test(String(e.message)) ? 'Релизов пока нет' : 'Не удалось проверить: ' + e.message);
    }
    st.checkingUpdate = false; renderUpdate(); if (modal === 'settings') renderModal();
  }
  async function installUpdate() {
    if (!st.update || st.updating) return;
    if (!st.update.sigUrl) { toast('У релиза нет подписи: автоматическая установка запрещена'); return; }
    st.updating = true; renderUpdate();
    try { await invoke('install_update', { url: st.update.url, sigUrl: st.update.sigUrl, token: (store.settings.token || '').trim() || null }); }
    catch (e) { toast('Не удалось обновить: ' + e); st.updating = false; renderUpdate(); }
  }

  // ---------- отрисовка ----------
  function renderAll() {
    renderHeader();
    renderNotices();
    renderHero();
    renderTelemetry();
    renderIp();
    renderKey();
    renderProto();
    renderCascade();
    renderWarp();
    renderRu();
    renderStats();
    renderUpdate();
    drawGraph();
    if (modal) renderModal();
  }

  function renderHeader() {
    const on = st.status === 'CONNECTED';
    const label = { DISCONNECTED: 'ОТКЛЮЧЕНО', CONNECTING: 'ПОДКЛЮЧЕНИЕ', CONNECTED: 'ЗАЩИЩЕНО', ERROR: 'СБОЙ' }[st.status];
    const combo = isCombo() && !effCascade();
    const pn = combo ? (st.activeProto === 'vless' ? 'VLESS' : st.activeProto === 'hy2' ? 'HY2' : (store.protocol === 'vless' ? 'VLESS' : store.protocol === 'hy2' ? 'HY2' : 'АВТО')) : 'HY2';
    const modeTag = effCascade() ? 'HY2 • АНТИ-БС' : (effWarp() ? pn + ' • WARP' : pn + ' • ПРЯМОЙ');
    $('statusChip').className = 'schip ' + st.status.toLowerCase();
    $('statusChip').innerHTML = '<i></i><span>' + label + '</span><span class="modepill">' + modeTag + '</span>' + (on ? '<b class="mono" id="clock">' + fmtClock(Date.now() - st.since) + '</b>' : '');
  }
  function renderUpdate() {
    const u = st.update;
    $('updPill').innerHTML = u && u.sigUrl ? `<button class="upd" data-action="install-update" ${st.updating ? 'disabled' : ''}><span class="pulse"></span>${st.updating ? 'Скачиваю…' : 'Обновить до ' + esc(u.tag)}</button>` : '';
  }

  function renderNotices() {
    let h = '';
    if (st.status === 'ERROR' && st.error) {
      h += `<div class="card red hud"><div class="eyebrow mono">СБОЙ ПОДКЛЮЧЕНИЯ</div><div class="errbox">${esc(st.error)}</div>
        <div class="steps"><div><b>1</b><span>Нажмите «Повторить»: приложение само подберёт другой путь</span></div>
        <div><b>2</b><span>Проверьте интернет без VPN</span></div>
        <div><b>3</b><span>Если не помогло: «Копировать» и отправьте разработчику</span></div></div>
        <div class="row" style="margin-top:12px"><button class="btn primary grow" data-action="connect">Повторить</button><button class="btn ghost" data-action="copy-error">Копировать</button><button class="btn ghost" data-action="dismiss-error">Скрыть</button></div></div>`;
    } else if (st.notice) {
      h += `<div class="banner ${st.notice.ok ? 'ok' : ''}">${st.notice.ok ? '' : '<div class="spinner"></div>'}<div class="grow"><div class="t">${esc(st.notice.text)}</div></div><button class="btn sm ghost" data-action="dismiss-notice">Ок</button></div>`;
    }
    $('notices').innerHTML = h;
  }

  function applyCursorDragStyles() {
    ['a', 'b', 'c'].forEach((k) => {
      const el = document.querySelector('.cursor.' + k);
      if (!el) return;
      const d = cursorDrag[k];
      if (d.x !== 0 || d.y !== 0) {
        el.classList.add('moved');
        el.style.transform = `translate(${d.x}px, ${d.y}px)`;
      }
    });
  }

  function bindDraggableCursors() {
    document.querySelectorAll('.cursor[data-cursor]').forEach((el) => {
      if (el.dataset.dragBound) return;
      el.dataset.dragBound = '1';
      el.addEventListener('pointerdown', (ev) => {
        const key = el.dataset.cursor;
        if (!cursorDrag[key]) return;
        ev.preventDefault();
        el.setPointerCapture(ev.pointerId);
        el.classList.add('dragging');
        const baseX = cursorDrag[key].x;
        const baseY = cursorDrag[key].y;
        const downX = ev.clientX;
        const downY = ev.clientY;
        const onMove = (me) => {
          const dx = me.clientX - downX;
          const dy = me.clientY - downY;
          if (Math.abs(dx) > 2 || Math.abs(dy) > 2) el.classList.add('moved');
          const x = Math.max(-170, Math.min(170, baseX + dx));
          const y = Math.max(-95, Math.min(125, baseY + dy));
          cursorDrag[key] = { x, y };
          el.style.transform = `translate(${x}px, ${y}px)`;
        };
        const onUp = (ue) => {
          el.classList.remove('dragging');
          try { el.releasePointerCapture(ue.pointerId); } catch (_) {}
          el.removeEventListener('pointermove', onMove);
          el.removeEventListener('pointerup', onUp);
          el.removeEventListener('pointercancel', onUp);
        };
        el.addEventListener('pointermove', onMove);
        el.addEventListener('pointerup', onUp);
        el.addEventListener('pointercancel', onUp);
      });
    });
  }

  function renderHero() {
    const cls = st.status === 'CONNECTED' ? 'connected' : st.status === 'CONNECTING' ? 'connecting' : st.status === 'ERROR' ? 'error' : '';
    const title = { DISCONNECTED: 'ОТКЛЮЧЕНО', CONNECTING: 'ПОДКЛЮЧЕНИЕ…', CONNECTED: 'ЗАЩИЩЕНО', ERROR: 'СБОЙ' }[st.status];
    let sub = !activeProfile() ? 'Нажмите: подключимся автоматически' : 'Нажмите, чтобы подключиться';
    if (st.status === 'CONNECTED') sub = '↓ ' + fmtSpeed(st.down) + ' · ↑ ' + fmtSpeed(st.up) + ' Мбит/с';
    if (st.status === 'CONNECTING') sub = st.stepText || 'Запускаю…';
    if (st.status === 'ERROR') sub = 'Подробности справа';
    const cur = '<svg width="24" height="30" viewBox="0 0 22 28" aria-hidden="true"><path d="M2 2 L2 22 L7.5 17 L11.5 26 L15 24.5 L11 15.5 L18.5 15.5 Z" fill="FILL" stroke="#050505" stroke-width="1.6" stroke-linejoin="round"/></svg>';
    const prev = $('hero').dataset.state;
    $('hero').className = 'hero ' + cls + (effCascade() ? ' cascade' : '');
    $('hero').dataset.state = st.status;
    if (!$('power')) {
      let ticks = ''; for (let i = 0; i < 60; i++) ticks += `<i style="transform:rotate(${i * 6}deg)"></i>`;
      $('hero').innerHTML = `<div class="power-wrap"><div class="ticks">${ticks}</div><div class="ring"></div><div class="ring r2"></div><div class="halo"></div>
        <svg class="prog" viewBox="0 0 230 230" aria-hidden="true"><circle class="bg" cx="115" cy="115" r="104"/><circle class="arc" id="progArc" cx="115" cy="115" r="104" pathLength="100"/></svg>
        <button class="power" id="power" data-action="toggle" aria-label="Подключить или отключить">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v9"/><path d="M6.4 6.6a8 8 0 1 0 11.2 0"/></svg>
        </button><div class="stamp">БС</div>
        <div class="cursor a" data-cursor="a">${cur.replace('FILL', '#fff')}<span>anon</span></div>
        <div class="cursor b" data-cursor="b">${cur.replace('FILL', '#FF1E3C')}<span>ghost</span></div>
        <div class="cursor c" data-cursor="c">${cur.replace('FILL', '#FF1E3C')}<span>kbg</span></div></div>
        <div class="status" id="statusText"></div>`;
      bindDraggableCursors();
    }
    applyCursorDragStyles();
    $('statusText').innerHTML = esc(title) + '<small>' + esc(sub) + '</small>';
    const arc = $('progArc'); if (arc) arc.style.strokeDashoffset = String(100 - Math.round((st.status === 'CONNECTING' ? Math.max(0.06, st.progress) : st.status === 'CONNECTED' ? 1 : 0) * 100));
    if (prev && prev !== st.status && st.status === 'CONNECTED') burst('ok');
    if (prev && prev !== st.status && st.status === 'DISCONNECTED' && prev === 'CONNECTED') glitchTitle();
    renderChain();
  }
  function burst(kind) {
    const w = document.querySelector('.power-wrap'); if (!w) return;
    const b = document.createElement('span'); b.className = 'burst ' + kind; w.appendChild(b); setTimeout(() => b.remove(), 1100);
  }
  function glitchTitle() { const g = document.querySelector('.top .glitch'); if (!g) return; g.classList.remove('hit'); void g.offsetWidth; g.classList.add('hit'); }
  (function glitchLoop() {
    const next = 2600 + Math.random() * 4200;
    setTimeout(() => {
      if (!document.hidden && !(window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches)) {
        document.querySelectorAll('.glitch').forEach((g) => { g.classList.remove('hit'); void g.offsetWidth; g.classList.add('hit'); });
        if (Math.random() < 0.35) setTimeout(() => document.querySelectorAll('.glitch').forEach((g) => { g.classList.remove('hit'); void g.offsetWidth; g.classList.add('hit'); }), 620);
      }
      glitchLoop();
    }, next);
  })();

  function renderChain() {
    const el = $('chain'); if (!el) return;
    const p = activeProfile();
    const on = st.status === 'CONNECTED';
    const casc = effCascade();
    const warp = effWarp();
    const modeLabel = st.status === 'ERROR'
      ? 'СБОЙ ПОДКЛЮЧЕНИЯ'
      : (st.status === 'CONNECTING'
          ? 'ЗАПУСК КАНАЛА…'
          : (casc
              ? (on ? 'АКТИВНО: КАСКАД АНТИ-БС' : 'РЕЖИМ: КАСКАД АНТИ-БС')
              : (warp
                  ? (on ? 'АКТИВНО: ПРЯМОЕ + WARP КАСКАД' : 'РЕЖИМ: ПРЯМОЕ + WARP КАСКАД')
                  : (on ? 'АКТИВНО: ПРЯМОЕ ПОДКЛЮЧЕНИЕ' : 'РЕЖИМ: ПРЯМОЕ ПОДКЛЮЧЕНИЕ'))));
    let mid = 'прямое';
    if (casc) mid = st.activeRelay ? nodeName(st.activeRelay) : 'авто-подбор';
    else if (warp) mid = st.warpIp ? ('WARP · ' + st.warpIp) : 'WARP каскад';
    if (!casc && st.activeProto) mid += ' · ' + (st.activeProto === 'vless' ? 'VLESS' : 'Hy2');
    const live = liveNodesCount();
    const srv = p ? p.name : 'ключ не задан';

    el.className = 'chain' + (on ? ' on' : '') + (st.status === 'CONNECTING' ? ' wait' : '');
    el.innerHTML = `<div class="chain-wrap">
      <div class="chain-mode"><b>${esc(modeLabel)}</b><span>${on ? 'ONLINE' : 'IDLE'}</span></div>
      <div class="chain-row">
        <div class="cn"><small>ИСТОЧНИК</small><b>Этот ПК</b></div><div class="link"><i></i></div>
        <div class="cn mid"><small>${casc ? 'РЕЛЕЙ' + (on && live ? ' · ' + live + ' живых' : '') : (warp ? 'КАСКАД' : 'КАНАЛ')}</small><b class="ell">${esc(mid)}</b></div><div class="link"><i></i></div>
        <div class="cn"><small>СЕРВЕР</small><b class="ell">${esc(srv)}</b></div>
      </div>
    </div>`;
  }

  function renderIp() {
    const el = $('ipbox'); if (!el) return;
    if (!store.settings.showIp) { el.innerHTML = ''; el.classList.add('off'); return; }
    el.classList.remove('off');
    const on = st.status === 'CONNECTED';
    const casc = effCascade();
    const warp = effWarp();

    const oldTxt = st.realIp ? st.realIp.ip : (st.ipLoading && !on ? 'определение…' : '—');
    const curTxt = on ? (st.vpnIp ? st.vpnIp.ip : 'определение…') : '—';
    const bsTxt = casc ? (st.antiBsNodeIp || (on ? 'подбор…' : '—')) : 'не активен';
    const warpTxt = warp ? (st.warpIp || (on ? 'активен' : 'авто')) : 'не активен';

    const cell = (label, val, cc, hot, dim) => `
      <div class="ipcell ${hot ? 'hot' : ''} ${dim ? 'dim' : ''}" data-action="copy-ip" data-label="${esc(label)}" data-ip="${esc(val)}">
        <small>${esc(label)}</small>
        <div class="ipv"><b class="mono">${esc(val)}</b>${cc ? `<span class="cc">${esc(cc)}</span>` : ''}</div>
      </div>`;

    el.className = 'ipbox' + (on ? ' on' : '');
    el.innerHTML = `
      <div class="iphead">
        <span>IP-АДРЕСА МАРШРУТА</span>
        <button class="btn sm ghost" style="height:22px;padding:0 10px;font-size:10px" data-action="refresh-ips" ${st.ipLoading ? 'disabled' : ''}>${st.ipLoading ? 'Обновление…' : 'Обновить IP'}</button>
      </div>
      <div class="ipgrid">
        ${cell('СТАРЫЙ IP', oldTxt, st.realIp && st.realIp.cc, false, on)}
        ${cell('НЫНЕШНИЙ IP', curTxt, st.vpnIp && st.vpnIp.cc, on && !!st.vpnIp, false)}
        ${cell('УЗЕЛ АНТИ-БС', bsTxt, '', casc && !!st.antiBsNodeIp, !casc)}
        ${cell('WARP УЗЕЛ', warpTxt, '', warp && !!st.warpIp, !warp)}
      </div>`;
  }

  function renderTelemetry() {
    const t = $('telemetry');
    if (!t.dataset.built) {
      t.dataset.built = '1';
      t.innerHTML = [
        ['tvd', 'ВНИЗ · Мбит/с', ''],
        ['tvu', 'ВВЕРХ · Мбит/с', ''],
        ['tvp', 'ПИНГ (НАЖМИ)', 'measure-ping'],
        ['tvs', 'ЗА СЕССИЮ', '']
      ].map((m) => `<div class="metric ${m[2] ? 'clickable' : ''}" ${m[2] ? `data-action="${m[2]}"` : ''}><div class="v" id="${m[0]}">0</div><div class="l">${m[1]}</div></div>`).join('');
    }
    updateTelemetryText();
  }
  function updateTelemetryText() {
    const on = st.status === 'CONNECTED';
    const set = (id, text, red) => { const e = $(id); if (!e) return; if (e.textContent !== text) e.textContent = text; e.classList.toggle('red', !!red); };
    set('tvd', on ? fmtSpeed(shown.down) : '0.0');
    set('tvu', on ? fmtSpeed(shown.up) : '0.0');
    set('tvp', !on ? '—' : (st.measuringPing && st.ping <= 0 ? '…' : (st.ping > 0 ? st.ping + ' мс' : '—')), on && st.ping > 150);
    set('tvs', on ? fmtBytes(shown.total) : '0 МБ');
    const sub = document.querySelector('#statusText small');
    if (sub && on) sub.textContent = '↓ ' + fmtSpeed(shown.down) + ' · ↑ ' + fmtSpeed(shown.up) + ' Мбит/с';
  }

  let lastTween = 0;
  function tweenLoop(ts) {
    requestAnimationFrame(tweenLoop);
    if (document.hidden || ts - lastTween < 40) return; lastTween = ts;
    const ease = (cur, target) => (Math.abs(target - cur) < 1 ? target : cur + (target - cur) * 0.22);
    shown.down = ease(shown.down, st.status === 'CONNECTED' ? st.down : 0);
    shown.up = ease(shown.up, st.status === 'CONNECTED' ? st.up : 0);
    shown.total = ease(shown.total, st.status === 'CONNECTED' ? st.total : 0);
    updateTelemetryText();
  }

  function renderKey() {
    const p = activeProfile();
    if (!p) {
      $('keyCard').innerHTML = `<div class="empty hud"><div class="eyebrow mono">01 · СВОЙ КЛЮЧ</div><h3>Ключ не обязателен</h3>
        <p>Без ключа работает каскад из открытых списков. Свой сервер быстрее и надёжнее: скопируйте ссылку brokesec://, hysteria2:// или vless:// и нажмите Ctrl+V в любом месте окна.</p>
        <button class="btn block" data-action="open-add">Добавить ключ</button></div>`;
      return;
    }
    $('keyCard').innerHTML = `<div class="card hud"><div class="eyebrow mono">01 · КЛЮЧ</div><div class="row sb"><h3>Ваш сервер</h3>
      <div class="row"><button class="btn sm" data-action="open-add">+ Добавить</button>
      <button class="btn sm ghost" data-action="open-keys">Все (${store.profiles.length})</button></div></div>
      <div class="keyline"><div class="grow"><div class="n ell">${esc(p.name)}</div><div class="a ell">${esc(p.protocol)} · ${esc(p.server)}:${p.port}</div></div></div>
      ${isCombo() ? '<div class="hint" style="margin-top:8px">Единый ключ: два протокола в одной ссылке. Приложение само берёт тот, что работает лучше именно сейчас в вашей сети.</div>' : ''}</div>`;
  }

  // Карточка «Протокол»: только для единого ключа (Hysteria 2 + VLESS).
  function protoName(x) { return x === 'vless' ? 'VLESS Reality' : x === 'hy2' ? 'Hysteria 2' : ''; }
  function renderProto() {
    const root = $('protoCard'); if (!root) return;
    if (!isCombo()) { root.innerHTML = ''; return; }
    const cur = store.protocol; const idx = cur === 'auto' ? 0 : cur === 'hy2' ? 1 : 2;
    const on = st.status === 'CONNECTED';
    const now = on && st.activeProto ? ('Сейчас: ' + protoName(st.activeProto)) : (on ? 'Определяю протокол…' : 'Подключитесь, чтобы увидеть активный протокол');
    const tip = cur === 'auto'
      ? 'Авто: приложение само выбирает самый быстрый протокол и переключается при смене сети или блокировке'
      : (cur === 'hy2' ? 'Только Hysteria 2: максимальная скорость, но нужен открытый UDP' : 'Только VLESS Reality: маскируется под обычный сайт, работает там, где UDP закрыт');
    put('protoCard', `<div class="card hud ${on ? 'red' : ''}"><div class="eyebrow mono">02 · ПРОТОКОЛ</div><h3>Единый ключ</h3>
      <div class="hint">${esc(tip)}</div>
      ${seg(3, idx, `<button class="${idx === 0 ? 'on' : ''}" data-action="proto-auto">Авто</button><button class="${idx === 1 ? 'on' : ''}" data-action="proto-hy2">Hy2</button><button class="${idx === 2 ? 'on' : ''}" data-action="proto-vless">VLESS</button>`)}
      <div class="mono meta">${esc(now)}${effCascade() ? '<br>Сейчас включён каскад Анти-БС: выбор протокола вступит в силу после его отключения' : ''}</div></div>`);
  }

  function animatedRender(root, fn) {
    const segs = Array.from(root.querySelectorAll('.seg')).map((e) => e.style.getPropertyValue('--i'));
    const sws = Array.from(root.querySelectorAll('.sw')).map((e) => e.classList.contains('on'));
    fn();
    root.querySelectorAll('.seg').forEach((e, i) => { const t = e.style.getPropertyValue('--i'); if (segs[i] !== undefined && segs[i] !== '' && segs[i] !== t) { e.style.setProperty('--i', segs[i]); void e.offsetWidth; e.style.setProperty('--i', t); } });
    root.querySelectorAll('.sw').forEach((e, i) => { const t = e.classList.contains('on'); if (sws[i] !== undefined && sws[i] !== t) { e.classList.toggle('on', !t); void e.offsetWidth; e.classList.toggle('on', t); } });
  }
  function put(id, html) { const root = $(id); animatedRender(root, () => { root.innerHTML = html; }); }

  function liveNodesCount() { return store.nodes.filter((n) => st.delays[n.tag] > 0).length; }
  function subLabel() { const s = currentSub(); return s ? s.name : 'Встроенный пул (12 источников)'; }
  function seg(n, i, buttons) { return `<div class="seg" style="--n:${n};--i:${i}">${buttons}</div>`; }

  function renderCascade() {
    const live = liveNodesCount();
    const casc = effCascade();
    const mode = activeProfile() ? (st.forceCascade ? 'on' : store.cascadeMode) : 'on';
    const segIdx = mode === 'off' ? 0 : mode === 'auto' ? 1 : 2;
    const stamp = store.lastSubUpdate ? new Date(store.lastSubUpdate).toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' }) : 'ещё не загружались';
    put('cascadeCard', `<div class="card hud ${casc ? 'red' : ''}"><div class="eyebrow mono">03 · КАСКАД</div><h3>«Анти белые списки»</h3>
      <div class="hint">Авто: переключает на каскад при сбое сервера${activeProfile() ? '' : '. Без своего ключа включён всегда'}</div>
      ${seg(3, segIdx, `<button class="${segIdx === 0 ? 'on' : ''}" data-action="cascade-off">Выкл</button><button class="${segIdx === 1 ? 'on' : ''}" data-action="cascade-auto">Авто</button><button class="${segIdx === 2 ? 'on' : ''}" data-action="cascade-on">Каскад</button>`)}
      <div class="mono meta">${esc(subLabel())}<br>${store.nodes.length ? 'узлов ' + store.nodes.length + (st.status === 'CONNECTED' && casc ? ' · живых ' + live : '') : 'узлы подтянутся при подключении'} · ${esc(stamp)}</div>
      <div class="row" style="margin-top:10px"><button class="btn grow" data-action="open-nodes">Узлы и подписки</button>
      <button class="btn" data-action="update-sub" ${st.updatingSub ? 'disabled' : ''}>${st.updatingSub ? '<span class="mini-spin"></span>Загрузка' : 'Обновить'}</button></div>
      <div class="hint warn">Узлы из открытых списков чужие: не вводите пароли на сайтах без https.</div></div>`);
  }

  function renderWarp() {
    const casc = effCascade();
    const hint = casc
      ? 'Не требуется пока активен каскад Анти-БС · включится для прямого ключа'
      : (st.status === 'CONNECTED' && st.warpStatus
          ? ('Прячет адрес сервера · ' + st.warpStatus)
          : 'Прячет адрес сервера за Cloudflare (AmneziaWG + сканер)');
    put('warpCard', `<div class="card hud ${store.warpCascade && !casc ? 'red' : ''}"><div class="eyebrow mono">04 · WARP КАСКАД</div><div class="row sb"><div class="grow"><h3>Каскад через WARP</h3>
      <div class="hint">${esc(hint)}</div></div>
      <button class="sw ${store.warpCascade ? 'on' : ''}" data-action="toggle-warp" role="switch" aria-checked="${store.warpCascade}" aria-label="Каскад через WARP"></button></div></div>`);
  }

  function renderRu() {
    put('ruCard', `<div class="card hud red"><div class="eyebrow mono">05 · МАРШРУТЫ</div><div class="row sb"><div class="grow"><h3>Умный обход для РФ</h3>
      <div class="hint">Российские сайты идут напрямую, остальное через узел${store.procBypass.length ? ' · процессов напрямую: ' + store.procBypass.length : ''}</div></div>
      <button class="sw ${store.ruSplit ? 'on' : ''}" data-action="toggle-ru" role="switch" aria-checked="${store.ruSplit}" aria-label="Умный обход для РФ"></button></div>
      <div class="row" style="margin-top:10px"><button class="btn grow" data-action="open-procs">Процессы напрямую (${store.procBypass.length})</button>
      <button class="btn" data-action="update-rules" ${st.updatingRules ? 'disabled' : ''}>${st.updatingRules ? '<span class="mini-spin"></span>Загрузка' : 'Обновить базы'}</button></div></div>`);
  }

  function renderStats() {
    const week = []; const names = ['Вс', 'Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб'];
    for (let i = 6; i >= 0; i--) { const d = new Date(); d.setDate(d.getDate() - i); week.push([names[d.getDay()], (store.traffic[dayKey(i)] || 0) + (i === 0 ? pendingTraffic : 0)]); }
    const total = week.reduce((a, x) => a + x[1], 0); const max = Math.max(1, ...week.map((x) => x[1]));
    const r = store.route; const sum = r.direct + r.proxy + r.blocked; const rt = Math.max(1, sum);
    const pp = (r.proxy / rt) * 100; const dp = (r.direct / rt) * 100; const bp = sum > 0 ? Math.max(0, 100 - pp - dp) : 0;
    const grad = sum > 0 ? `conic-gradient(var(--red) 0 ${pp}%, #F2F2F2 ${pp}% ${pp + dp}%, #3A3A40 ${pp + dp}% 100%)` : 'conic-gradient(#111113 0 100%)';
    $('statsCard').innerHTML = `<div class="card hud"><div class="eyebrow mono">06 · СТАТИСТИКА</div><div class="hint" style="margin:0">Трафик за неделю</div>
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

  // ---------- фон-сеть ----------
  const Net = (function () {
    const cv = $('net'); const ctx = cv.getContext('2d');
    let W = 0; let H = 0; let pts = []; let last = 0; const packets = [];
    function seedRng() { let s = 7; return () => { s = (s * 16807) % 2147483647; return (s - 1) / 2147483646; }; }
    function resize() {
      const r = cv.getBoundingClientRect(); const dpr = Math.min(2, window.devicePixelRatio || 1);
      W = r.width; H = r.height; cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr); ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const rnd = seedRng(); pts = Array.from({ length: Math.max(20, Math.round(W * H / 10000)) }, () => ({ x: rnd() * W, y: rnd() * H, vx: (rnd() - .5) * .18, vy: (rnd() - .5) * .18 }));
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
        const k = (ts / (busy ? 1100 : 2200)) % 1;
        for (let i = 0; i < 3; i++) { const f = (k + i / 3) % 1; ctx.strokeStyle = 'rgba(255,30,60,' + (0.28 * (1 - f)).toFixed(3) + ')'; ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(c.x, c.y, 100 + f * 210, 0, Math.PI * 2); ctx.stroke(); }
      }
      if (on) {
        const rate = Math.min(0.9, 0.06 + (st.down + st.up) / 2500000);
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
  function openModal(name) { modal = name; if (name === 'nodes') { nodeQuery = ''; nodeFilter = 'all'; showAllDead = false; } if (name === 'settings') syncAutostart(); renderModal(); }
  function closeModal() { modal = null; lastModal = null; $('modal').classList.add('hidden'); $('modal').innerHTML = ''; }
  function sheet(title, body, footer) {
    return `<div class="sheet hud ${lastModal !== modal ? 'enter' : ''}" role="dialog" aria-label="${esc(title)}"><header><h2 class="grow">${esc(title)}</h2><button class="btn sm ghost" data-action="close-modal">Закрыть</button></header><div class="body">${body}</div>${footer ? '<footer>' + footer + '</footer>' : ''}</div>`;
  }
  const sw = (on, action, label) => `<button class="sw ${on ? 'on' : ''}" data-action="${action}" role="switch" aria-checked="${on}" aria-label="${esc(label)}"></button>`;

  function renderModal() {
    if (!modal) return;
    const el = $('modal'); el.classList.remove('hidden');
    const keepScroll = el.querySelector('.body') ? el.querySelector('.body').scrollTop : 0;
    const activeId = document.activeElement && document.activeElement.id;
    let html = '';
    if (modal === 'add') {
      html = sheet('Добавить ключ', '<textarea id="keyInput" placeholder="brokesec://… или hysteria2://пароль@сервер:443?sni=…#Имя" spellcheck="false"></textarea><div class="hint">Подходит единый ключ brokesec:// из панели (Hysteria 2 + VLESS) и обычные ссылки. Можно вставить несколько, каждую с новой строки</div>',
        '<button class="btn" data-action="paste-key">Вставить из буфера</button><button class="btn primary" data-action="save-key">Сохранить</button>');
    } else if (modal === 'keys') {
      html = sheet('Ключи (' + store.profiles.length + ')', store.profiles.map((p) => `<div class="node ${p.id === store.activeProfileId ? 'sel' : ''}" data-action="pick-key" data-id="${esc(p.id)}"><div class="grow"><div class="nm ell">${esc(p.name)}</div><div class="ad ell">${esc(p.protocol)} · ${esc(p.server)}:${p.port}</div></div><button class="btn sm ghost" data-action="del-key" data-id="${esc(p.id)}" aria-label="Удалить">✕</button></div>`).join('') || '<div class="hint">Ключей пока нет</div>',
        '<button class="btn primary" data-action="open-add">+ Добавить</button>');
    } else if (modal === 'logs') {
      const body = store.settings.logLevel !== 'off'
        ? '<div class="logbox" id="logbox">' + esc(st.logs.slice(-600).join('\n') || 'Пока пусто') + '</div>'
        : '<div class="hint">Журнал выключен. Ядро ничего не пишет, приложение ничего не хранит. Включить: Настройки → Журнал.</div>';
      html = sheet('Журнал', body, store.settings.logLevel !== 'off' ? '<button class="btn" data-action="copy-logs">Копировать</button><button class="btn ghost" data-action="clear-logs">Очистить</button>' : '');
    } else if (modal === 'procs') {
      html = sheet('Процессы напрямую', '<div class="hint">Эти программы будут работать без VPN. Укажите имя exe-файла, например Telegram.exe или Steam.exe.</div><input type="text" id="procInput" placeholder="Имя процесса, например Steam.exe" autocomplete="off"><button class="btn primary" data-action="add-proc">Добавить</button><div class="chips">' +
        store.procBypass.map((n) => `<button class="chip on" data-action="del-proc" data-name="${esc(n)}">${esc(n)} ✕</button>`).join('') + '</div>');
    } else if (modal === 'nodes') {
      html = nodesSheet();
    } else if (modal === 'subs') {
      html = subsSheet();
    } else if (modal === 'settings') {
      html = settingsSheet();
    } else if (modal === 'confirm-ru-off') {
      html = sheet('Выключить обход для РФ?', '<div class="hint" style="font-size:13px;line-height:1.55">Российские банки, Госуслуги, маркетплейсы и сервисы РФ пойдут через VPN и могут перестать открываться или работать медленнее.</div>',
        '<button class="btn ghost" data-action="close-modal">Отмена</button><button class="btn danger" data-action="confirm-ru-off">Выключить</button>');
    } else if (modal === 'confirm-warp-off') {
      html = sheet('Выключить каскад WARP?', '<div class="hint" style="font-size:13px;line-height:1.55">При прямом подключении адрес вашего сервера перестанет маскироваться за Cloudflare WARP и может блокироваться провайдером.</div>',
        '<button class="btn ghost" data-action="close-modal">Отмена</button><button class="btn danger" data-action="confirm-warp-off">Выключить</button>');
    } else if (modal === 'welcome') {
      html = sheet('Подключено', `<div class="welcome"><div class="wl-ico">✓</div><h3>Всё работает</h3>
        <p>Хотите, чтобы BrokeSec сам запускался вместе с Windows и подключался в фоне? Окно останется свёрнутым в трее.</p></div>`,
        '<button class="btn ghost" data-action="welcome-no">Не нужно</button><button class="btn primary" data-action="welcome-yes">Да, включить</button>');
    }
    animatedRender(el, () => { el.innerHTML = html; }); lastModal = modal;
    const body = el.querySelector('.body'); if (body) body.scrollTop = keepScroll;
    if (modal === 'logs') { const lb = $('logbox'); if (lb && lb.parentElement) lb.parentElement.scrollTop = lb.parentElement.scrollHeight; }
    if (modal === 'add') { const ki = $('keyInput'); if (ki) ki.focus(); }
    if (modal === 'nodes' && activeId === 'nodeQ') { const q = $('nodeQ'); if (q) { q.focus(); q.setSelectionRange(q.value.length, q.value.length); } }
  }

  function settingsSheet() {
    const s = store.settings;
    const row = (title, hint, control) => `<div class="setrow"><div class="grow"><div class="nm">${title}</div><div class="hint">${hint}</div></div>${control}</div>`;
    const lv = { off: 0, warn: 1, info: 2 }[s.logLevel];
    const body =
      '<div class="sect">ЗАПУСК</div>' +
      row('Запускать вместе с Windows', 'Стартует при входе в систему без запроса прав, окно в трее', sw(st.autostart, 'set-autostart', 'Запускать вместе с Windows')) +
      row('Подключаться при запуске', 'Сразу включает VPN, как только программа открылась', sw(s.connectOnStart, 'set-conn-start', 'Подключаться при запуске')) +
      row('Сворачивать в трей при закрытии', 'Крестик не отключает VPN. Полный выход: значок в трее → Выход', sw(s.closeToTray, 'set-tray', 'Сворачивать в трей')) +
      '<div class="sect">СЕТЬ</div>' +
      row('Автопереподключение', 'Если ядро упало, оно поднимется само', sw(s.autoReconnect, 'set-autoreconnect', 'Автопереподключение')) +
      row('Умный резерв', 'Свой сервер молчит: сам переходит на каскад Анти-БС', sw(s.smartFallback, 'set-fallback', 'Умный резерв')) +
      row('Discord через мой ключ', 'Только если ваш сервер доступен и во время белых списков. Обычно оставьте выключенным', sw(s.discordOwn, 'set-discord', 'Discord через мой ключ')) +
      '<div class="sect">ПРИВАТНОСТЬ</div>' +
      `<div class="setrow col"><div><div class="nm">Журнал</div><div class="hint">Для отлова IP узла WARP нужен режим «Подробно»</div></div>${seg(3, lv, `<button class="${lv === 0 ? 'on' : ''}" data-action="set-loglevel" data-v="off">Выкл</button><button class="${lv === 1 ? 'on' : ''}" data-action="set-loglevel" data-v="warn">Ошибки</button><button class="${lv === 2 ? 'on' : ''}" data-action="set-loglevel" data-v="info">Подробно</button>`)}</div>` +
      row('Отправлять статус в панель', 'Тип сети, версия и режим (прямой / WARP / Анти-БС) уходят на ваш сервер', sw(s.sendStatus !== false, 'set-sendstatus', 'Статус в панель')) +
      row('Показывать мой IP и страну', 'Адрес запрашивается у ipwho.is (до и после подключения)', sw(s.showIp, 'set-showip', 'Показывать IP')) +
      '<div class="sect">ОБНОВЛЕНИЯ</div>' +
      row('Проверять обновления', 'При запуске и раз в 6 часов. Установщик проверяется цифровой подписью', sw(s.autoUpdate, 'set-autoupd', 'Проверять обновления')) +
      `<div class="setrow"><div class="grow"><div class="nm">Версия ${esc(st.version)}</div><div class="hint">${st.update ? 'Доступна ' + esc(st.update.tag) : 'Установлена последняя или проверка не выполнялась'}</div></div>
        <button class="btn sm" data-action="check-update" ${st.checkingUpdate ? 'disabled' : ''}>${st.checkingUpdate ? 'Проверяю…' : 'Проверить'}</button></div>` +
      '<div class="sect">ДОПОЛНИТЕЛЬНО</div>' +
      `<div class="setrow col"><div class="nm">Токен GitHub</div><div class="hint">Нужен только для закрытых подписок. Хранится на этом компьютере.</div><input type="text" id="tokenInput" style="-webkit-text-security:disc" placeholder="ghp_…  (необязательно)" value="${esc(s.token)}" autocomplete="off" spellcheck="false"></div>` +
      `<div class="setrow"><div class="grow"><div class="nm">Сбросить всё</div><div class="hint">Ключи, подписки и статистика будут удалены</div></div><button class="btn sm danger" data-action="reset-all">${st.confirmReset ? 'Точно сбросить?' : 'Сбросить'}</button></div>`;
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
    const canTest = st.status === 'CONNECTED' && effCascade() && !st.testing;
    let h = `<div class="mono meta" style="margin:0">Источник: ${esc(subLabel())} · <a href="#" data-action="open-subs">сменить</a></div>
      <input type="text" id="nodeQ" placeholder="Поиск по имени или адресу" value="${esc(nodeQuery)}" autocomplete="off">
      <div class="chips">${chip('all', 'Все ' + store.nodes.length)}${chip('live', 'Живые ' + live.length)}${chip('reality', 'Reality')}${chip('vision', 'Vision')}</div>
      <div class="row"><button class="btn sm grow" data-action="test-nodes" ${canTest ? '' : 'disabled'}>${st.testing ? 'Проверяю…' : 'Проверить все узлы'}</button>
      <button class="btn sm" data-action="update-sub" ${st.updatingSub ? 'disabled' : ''}>${st.updatingSub ? 'Загрузка…' : 'Обновить список'}</button></div>`;
    if (!(st.status === 'CONNECTED' && effCascade())) h += '<div class="hint">Задержки появятся после подключения в режиме «Каскад»: узлы проверяются через ядро.</div>';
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
  function addKeysFromText(text, quiet) {
    const list = Core.parseKeys(text);
    if (!activeProfile() && !store.cascadeModeUserSet) store.cascadeMode = 'auto';
    list.forEach((p) => { const dup = store.profiles.findIndex((x) => x.raw === p.raw); if (dup >= 0) store.profiles.splice(dup, 1); store.profiles.push(p); });
    store.activeProfileId = list[list.length - 1].id;
    saveNow();
    if (!quiet) toast('Ключ добавлен: ' + list[list.length - 1].name);
    renderAll(); reconnectIfNeeded();
    return list;
  }
  function saveKeys() {
    const ki = $('keyInput'); if (!ki) return;
    try { addKeysFromText(ki.value, false); closeModal(); } catch (e) { toast(e.message); }
  }
  function setSetting(key, val) { store.settings[key] = val; saveSoon(); }
  async function syncAutostart() { try { st.autostart = await invoke('get_autostart'); } catch (_) { st.autostart = false; } if (modal === 'settings') renderModal(); }

  const actions = {
    toggle: (el) => { ripple(el); return (st.status === 'CONNECTED' || st.status === 'CONNECTING') ? disconnect() : (st.forceCascade = false, connect()); },
    connect: () => { st.status = 'DISCONNECTED'; st.forceCascade = false; connect(); },
    'dismiss-error': () => { st.status = 'DISCONNECTED'; st.error = ''; renderAll(); },
    'dismiss-notice': () => { st.notice = null; renderNotices(); },
    'copy-error': () => { navigator.clipboard.writeText('BrokeSec ' + st.version + '\n' + st.error + (st.logs.length ? '\n\n' + st.logs.slice(-40).join('\n') : '')).then(() => toast('Скопировано'), () => toast('Не удалось скопировать')); },
    'open-add': () => openModal('add'), 'open-keys': () => openModal('keys'), 'open-logs': () => openModal('logs'),
    'open-nodes': () => openModal('nodes'), 'open-procs': () => openModal('procs'), 'open-settings': () => openModal('settings'),
    'open-subs': (el, ev) => { ev.preventDefault(); openModal('subs'); },
    'close-modal': () => closeModal(),
    'paste-key': () => pasteKeys(), 'save-key': () => saveKeys(),
    'pick-key': (el) => { store.activeProfileId = el.dataset.id; saveSoon(); closeModal(); renderAll(); reconnectIfNeeded(); },
    'del-key': (el, ev) => { ev.stopPropagation(); store.profiles = store.profiles.filter((p) => p.id !== el.dataset.id); if (!store.profiles.find((p) => p.id === store.activeProfileId)) store.activeProfileId = store.profiles[0] ? store.profiles[0].id : ''; saveNow(); renderModal(); renderAll(); },
    'copy-logs': () => { navigator.clipboard.writeText(st.logs.join('\n')).then(() => toast('Журнал скопирован'), () => toast('Не удалось скопировать')); },
    'clear-logs': () => { st.logs = []; renderModal(); },
    'cascade-off': () => {
      if (!activeProfile()) { toast('Без своего ключа каскад выключить нельзя'); return; }
      store.cascadeMode = 'off'; store.cascadeModeUserSet = true; st.forceCascade = false;
      saveSoon(); renderAll(); reconnectIfNeeded();
    },
    'cascade-auto': () => {
      if (!activeProfile()) { toast('Без своего ключа каскад включён всегда'); return; }
      store.cascadeMode = 'auto'; store.cascadeModeUserSet = true; st.forceCascade = false;
      saveSoon(); renderAll(); reconnectIfNeeded();
    },
    'cascade-on': () => {
      store.cascadeMode = 'on'; store.cascadeModeUserSet = true; st.forceCascade = false;
      saveSoon(); renderAll(); reconnectIfNeeded();
    },
    'proto-auto': () => setProto('auto'),
    'proto-hy2': () => setProto('hy2'),
    'proto-vless': () => setProto('vless'),
    'toggle-warp': () => {
      if (store.warpCascade) { openModal('confirm-warp-off'); return; }
      store.warpCascade = true; store.warpCascadeUserSet = true;
      saveSoon(); renderAll(); reconnectIfNeeded();
    },
    'confirm-warp-off': () => {
      store.warpCascade = false; store.warpCascadeUserSet = true;
      closeModal(); saveSoon(); renderAll(); reconnectIfNeeded();
    },
    'toggle-ru': () => {
      if (store.ruSplit) { openModal('confirm-ru-off'); return; }
      store.ruSplit = true; saveSoon(); renderRu(); reconnectIfNeeded();
    },
    'confirm-ru-off': () => {
      store.ruSplit = false; closeModal(); saveSoon(); renderRu(); reconnectIfNeeded();
    },
    'measure-ping': async () => {
      if (st.status !== 'CONNECTED' || st.measuringPing) return;
      const ok = await probeLink();
      if (!ok) toast('Нет ответа от узла');
    },
    'refresh-ips': () => refreshIp(st.status === 'CONNECTED' ? 'vpn' : 'real'),
    'copy-ip': (el) => {
      const ip = el.dataset.ip || '';
      if (!ip || ip === '—' || ip === 'не активен' || ip === 'авто' || /…/.test(ip)) return;
      navigator.clipboard.writeText(ip).then(() => toast((el.dataset.label || 'IP') + ' скопирован'), () => toast('Не удалось скопировать'));
    },
    'update-sub': () => updateSubscription(false).then(() => reconnectIfNeeded()).catch(() => {}),
    'test-nodes': () => testNodes('all'),
    'pick-node': (el) => selectNode(el.dataset.tag),
    'node-filter': (el) => { nodeFilter = el.dataset.f; renderModal(); },
    'show-dead': () => { showAllDead = true; renderModal(); },
    'pick-sub': (el) => { store.activeSubId = el.dataset.id; store.nodes = []; store.liveTags = []; st.delays = {}; store.lastSubUpdate = 0; saveSoon(); renderAll(); updateSubscription(false).then(() => reconnectIfNeeded()).catch(() => {}); },
    'del-sub': (el, ev) => { ev.stopPropagation(); store.subs = store.subs.filter((s) => s.id !== el.dataset.id); if (store.activeSubId === el.dataset.id) store.activeSubId = BUILTIN_ID; saveSoon(); renderModal(); renderCascade(); },
    'add-sub': () => {
      const url = ($('subUrl').value || '').trim(); const name = ($('subName').value || '').trim();
      if (!/^https:\/\/\S+$/i.test(url)) { toast('Нужна ссылка вида https://…'); return; }
      const id = 'sub_' + Date.now().toString(36);
      store.subs.push({ id, name: name || url.replace(/^https?:\/\//, '').slice(0, 40), url });
      saveSoon(); renderModal(); toast('Подписка добавлена: выберите её в списке');
    },
    'update-rules': async () => {
      st.updatingRules = true; renderRu();
      try { st.rulesPresent = await invoke('ensure_rules', { force: true }); store.rulesTs = Date.now(); saveSoon(); toast('Базы РФ обновлены (' + st.rulesPresent.length + ' из 3)'); await reconnectIfNeeded(); }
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
    'set-loglevel': (el) => { setSetting('logLevel', el.dataset.v); if (el.dataset.v === 'off') st.logs = []; renderModal(); reconnectIfNeeded(); },
    'set-discord': () => { setSetting('discordOwn', !store.settings.discordOwn); renderModal(); reconnectIfNeeded(); },
    'set-autoupd': () => { setSetting('autoUpdate', !store.settings.autoUpdate); renderModal(); },
    'set-conn-start': () => { setSetting('connectOnStart', !store.settings.connectOnStart); renderModal(); },
    'set-autoreconnect': () => { setSetting('autoReconnect', !store.settings.autoReconnect); renderModal(); },
    'set-fallback': () => { setSetting('smartFallback', !store.settings.smartFallback); renderModal(); },
    'set-sendstatus': () => { setSetting('sendStatus', store.settings.sendStatus === false); renderModal(); if (store.settings.sendStatus !== false) sendStatus(); },
    'set-showip': () => { setSetting('showIp', !store.settings.showIp); renderModal(); renderIp(); if (store.settings.showIp) refreshIp(st.status === 'CONNECTED' ? 'vpn' : 'real'); },
    'set-tray': () => { setSetting('closeToTray', !store.settings.closeToTray); invoke('set_close_to_tray', { enable: store.settings.closeToTray }); renderModal(); },
    'set-autostart': async () => {
      const want = !st.autostart;
      try { await invoke('set_autostart', { enable: want }); st.autostart = want; toast(want ? 'Автозапуск включён' : 'Автозапуск выключен'); }
      catch (e) { toast('Не удалось изменить автозапуск: ' + e); }
      renderModal();
    },
    'welcome-yes': async () => {
      setSetting('connectOnStart', true);
      try { await invoke('set_autostart', { enable: true }); st.autostart = true; toast('Готово: BrokeSec будет включаться сам'); } catch (e) { toast('Автозапуск не включился: ' + e); }
      closeModal();
    },
    'welcome-no': () => closeModal(),
    'save-settings': () => { const t = $('tokenInput'); if (t) setSetting('token', t.value.trim()); closeModal(); },
    'check-update': () => { const t = $('tokenInput'); if (t) store.settings.token = t.value.trim(); checkUpdate(true); },
    'install-update': () => installUpdate(),
    'reset-all': async () => {
      if (!st.confirmReset) { st.confirmReset = true; renderModal(); setTimeout(() => { st.confirmReset = false; if (modal === 'settings') renderModal(); }, 3500); return; }
      resetting = true; clearTimeout(saveTimer);
      try { await disconnect(); await invoke('reset_store'); try { await invoke('set_autostart', { enable: false }); } catch (_) {} } catch (_) {}
      location.reload();
    }
  };

  function ripple(el) {
    const w = el && el.closest ? el.closest('.power-wrap') : null; if (!w) return;
    const r = document.createElement('span'); r.className = 'ripple'; w.appendChild(r); setTimeout(() => r.remove(), 800);
  }

  document.addEventListener('click', (ev) => {
    const el = ev.target.closest('[data-action]');
    if (!el) { if (ev.target === $('modal')) closeModal(); return; }
    const fn = actions[el.dataset.action];
    if (fn) fn(el, ev);
  });
  document.addEventListener('input', (ev) => { if (ev.target && ev.target.id === 'nodeQ') { nodeQuery = ev.target.value; renderModal(); } });
  document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape' && modal) closeModal(); });
  document.addEventListener('paste', (ev) => {
    const tgt = ev.target; if (tgt && /^(INPUT|TEXTAREA)$/.test(tgt.tagName)) return;
    const text = (ev.clipboardData && ev.clipboardData.getData('text')) || '';
    if (!/(brokesec|hysteria2|hy2|vless|trojan|vmess|ss):\/\//i.test(text)) return;
    try { addKeysFromText(text, false); } catch (e) { toast(e.message); }
  });
  document.addEventListener('mousemove', (ev) => {
    const c = ev.target.closest && ev.target.closest('.card, .empty'); if (!c) return;
    const r = c.getBoundingClientRect(); c.style.setProperty('--mx', (ev.clientX - r.left) + 'px'); c.style.setProperty('--my', (ev.clientY - r.top) + 'px');
  }, { passive: true });

  // ---------- сон и пробуждение ----------
  let lastBeat = Date.now();
  setInterval(async () => {
    const now = Date.now(); const gap = now - lastBeat; lastBeat = now;
    if (gap > 25000 && st.status === 'CONNECTED') {
      log('Компьютер проснулся: проверяю связь');
      await sleep(3000);
      let ok = false; for (let i = 0; i < 3 && !ok; i++) { ok = await probeLink(); if (!ok) await sleep(2000); }
      if (!ok) { st.notice = { text: 'После сна связь пропала. Переподключаюсь…', ok: false }; renderNotices(); await reconnectIfNeeded(); }
    }
  }, 5000);

  // ---------- старт ----------
  const SPLASH = ['ИНИЦИАЛИЗАЦИЯ ЯДРА HIDDIFY', 'ЗАГРУЗКА МАРШРУТОВ', 'WARP КАСКАД ГОТОВ'];
  function hideSplashNow() {
    const sp = $('splash');
    if (!sp) return;
    sp.classList.add('out');
    setTimeout(() => { try { sp.remove(); } catch (_) {} }, 600);
  }
  async function splash(minMs) {
    const sp = $('splash'); const lg = $('splashLog');
    if (!sp) return;
    if (lg) SPLASH.forEach((t, i) => setTimeout(() => { lg.innerHTML += `<div>&gt; ${t} <b>OK</b></div>`; }, 160 + i * 230));
    await sleep(minMs);
    hideSplashNow();
  }

  async function init() {
    setTimeout(hideSplashNow, 2500);
    document.body.classList.add('intro');
    const splashDone = splash(900);
    try {
      await loadStore();
      try { st.paths = await invoke('paths'); } catch (e) { st.paths = { data: '', rules: '' }; }
      try { st.version = await T.app.getVersion(); } catch (_) {}
      try { await invoke('set_close_to_tray', { enable: store.settings.closeToTray }); } catch (_) {}
      try {
        await listen('core-log', (e) => {
          const line = String(e.payload);
          st.coreTail.push(line.slice(0, 400));
          if (st.coreTail.length > 40) st.coreTail.shift();
          log(line);
          noteCoreLogForWarp(line);
        });
        await listen('core-exit', (e) => onCoreExit(e.payload));
      } catch (_) {}
      window.addEventListener('beforeunload', () => {
        if (!storeLoaded || resetting || storeCorrupted) return;
        flushTraffic();
        try {
          const lightStore = Object.assign({}, store);
          delete lightStore.nodes;
          invoke('store_write', { json: JSON.stringify(lightStore) });
        } catch (_) {}
      });
      setInterval(() => { const c = $('clock'); if (c && st.since) c.textContent = fmtClock(Date.now() - st.since); }, 1000);
      requestAnimationFrame(tweenLoop);
      renderAll();
      log('BrokeSec Desktop ' + st.version + ' запущен');
      syncAutostart();
    } catch (e) {
      st.error = 'Ошибка запуска: ' + String(e && e.message ? e.message : e);
      st.status = 'ERROR';
      try { renderAll(); } catch (_) {}
    } finally {
      await splashDone;
      hideSplashNow();
      setTimeout(() => document.body.classList.remove('intro'), 1400);
    }

    if (store.settings.showIp) refreshIp('real');
    if (effCascade() && (!store.nodes.length || Date.now() - store.lastSubUpdate > SUB_STALE_MS)) updateSubscription(true).catch(() => {});
    if (store.settings.autoUpdate) { setTimeout(() => checkUpdate(false), 4000); setInterval(() => { if (store.settings.autoUpdate) checkUpdate(false); }, 6 * 3600 * 1000); }
    let auto = false; try { auto = (await invoke('launched_by_autostart')) || false; } catch (_) {}
    if (store.settings.connectOnStart) {
      for (let i = 0; i < (auto ? 6 : 2) && st.status !== 'CONNECTED' && !userStopped; i++) {
        if (i) { await sleep(10000); if (st.status === 'ERROR') { st.status = 'DISCONNECTED'; st.error = ''; } }
        await connect();
      }
    }
  }
  init();
})();
