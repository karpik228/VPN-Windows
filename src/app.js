'use strict';
// BrokeSec Desktop: интерфейс и управление подключением.
(function () {
  const Core = window.BrokeCore;
  const T = window.__TAURI__;
  const invoke = T.core.invoke;
  const listen = T.event.listen;

  const DEFAULT_SUB = { id: 'default_wl_sub', name: 'Основная подписка', url: 'https://raw.githubusercontent.com/solovyov-jenya2004/all_subs/refs/heads/main/final_sorted' };
  const DELAY_URL = 'http://connectivitycheck.gstatic.com/generate_204';

  // ---------- состояние ----------
  const store = {
    profiles: [], activeProfileId: '',
    subs: [DEFAULT_SUB], activeSubId: DEFAULT_SUB.id,
    nodes: [], lastSubUpdate: 0,
    cascade: false, ruSplit: true, selectedRelay: 'auto',
    procBypass: [], traffic: {}, route: { direct: 0, proxy: 0, blocked: 0 }
  };
  const st = {
    status: 'DISCONNECTED', error: '', down: 0, up: 0, total: 0, ping: -1,
    activeRelay: '', delays: {}, testing: false, updatingSub: false, updatingRules: false,
    notice: null, logs: [], paths: null, secret: '', rulesPresent: []
  };
  let userStopped = false;
  let pollTimer = null; let pingTimer = null; let saveTimer = null;
  let lastTotals = null; const seenConn = new Map();
  let modal = null; let nodeQuery = ''; let nodeFilter = 'all'; let showAllDead = false;
  let pendingTraffic = 0;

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
  function dayKey(offset) { const d = new Date(); d.setDate(d.getDate() - (offset || 0)); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); }
  function toast(text) {
    const el = $('toast'); el.textContent = text; el.classList.remove('hidden');
    clearTimeout(toast.t); toast.t = setTimeout(() => el.classList.add('hidden'), 3200);
  }
  function log(line) {
    const clean = String(line).replace(/\u001b\[[;\d]*m/g, '').trim();
    if (!clean) return;
    st.logs.push(clean);
    if (st.logs.length > 2000) st.logs.splice(0, st.logs.length - 2000);
    if (modal === 'logs') renderModal();
  }
  function activeProfile() { return store.profiles.find((p) => p.id === store.activeProfileId) || store.profiles[0] || null; }
  function randomSecret() { const a = new Uint8Array(16); crypto.getRandomValues(a); return Array.from(a, (x) => x.toString(16).padStart(2, '0')).join(''); }

  // ---------- хранилище ----------
  async function loadStore() {
    try {
      const raw = await invoke('store_read');
      if (raw) Object.assign(store, JSON.parse(raw));
    } catch (e) { log('Не удалось прочитать настройки: ' + e); }
    if (!store.subs || !store.subs.length) store.subs = [DEFAULT_SUB];
    if (!store.route) store.route = { direct: 0, proxy: 0, blocked: 0 };
    if (!store.traffic) store.traffic = {};
    if (!Array.isArray(store.procBypass)) store.procBypass = [];
  }
  function saveSoon() {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(saveNow, 600);
  }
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

  // ---------- Clash API ----------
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
    if (!profile) { openModal('add'); return; }
    userStopped = false;
    st.status = 'CONNECTING'; st.error = ''; st.notice = null; renderAll();
    try {
      st.rulesPresent = await invoke('ensure_rules', { force: false });
      if (store.ruSplit && st.rulesPresent.length < 3) log('Базы РФ скачаны не полностью: обход РФ может быть неполным');
      if (store.cascade && !store.nodes.length) {
        log('Узлов нет: загружаю подписку…');
        await updateSubscription(true);
        if (!store.nodes.length) throw new Error('Каскад включён, но в подписке нет подходящих узлов. Проверьте ссылку подписки.');
      }
      st.secret = randomSecret();
      const cfg = Core.buildConfig({
        profile, nodes: store.nodes, cascade: store.cascade, ruSplit: store.ruSplit,
        selectedRelay: store.selectedRelay, rulesDir: st.paths.rules, rules: st.rulesPresent,
        procBypass: store.procBypass, secret: st.secret
      });
      log('Запуск ядра (' + (store.cascade ? 'каскад' : profile.name) + ')');
      await invoke('core_start', { config: JSON.stringify(cfg, null, 2) });
      const ready = await waitCore(20000);
      if (!ready) {
        const tail = st.logs.slice(-6).join('\n');
        await invoke('core_stop');
        throw new Error('Ядро не запустилось за 20 секунд.\n' + tail);
      }
      st.status = 'CONNECTED'; st.down = 0; st.up = 0; st.total = 0; st.ping = -1; st.delays = {};
      lastTotals = null; seenConn.clear();
      startPollers();
      if (store.cascade) testNodes(false);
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
    st.status = 'DISCONNECTED'; st.down = 0; st.up = 0; st.ping = -1; st.activeRelay = ''; st.notice = null;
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
    pollTimer = setInterval(pollOnce, 1000);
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
      }
      lastTotals = { dl, ul, t: now }; st.total = dl + ul;
      // распределение маршрутов по живым соединениям
      let d = 0; let p = 0; let b = 0; const alive = new Set();
      (j.connections || []).forEach((c) => {
        const id = c.id; alive.add(id);
        const bytes = (c.upload || 0) + (c.download || 0);
        const delta = Math.max(0, bytes - (seenConn.get(id) || 0)); seenConn.set(id, bytes);
        const chains = c.chains || [];
        if (chains.includes('block')) b += delta; else if (chains.includes('direct')) d += delta; else p += delta;
      });
      [...seenConn.keys()].forEach((k) => { if (!alive.has(k)) seenConn.delete(k); });
      store.route.direct += d; store.route.proxy += p; store.route.blocked += b;
      tick++;
      if (tick % 5 === 0) { await refreshActiveRelay(); saveSoon(); renderStats(); }
      renderHero(); renderTelemetry();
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

  // ---------- каскад: подписка и проверка узлов ----------
  async function updateSubscription(silent) {
    const sub = store.subs.find((s) => s.id === store.activeSubId) || store.subs[0];
    if (!sub) throw new Error('Нет подписки');
    st.updatingSub = true; renderCascade();
    try {
      const body = await invoke('http_get', { url: sub.url });
      const nodes = Core.parseSubscription(body);
      if (!nodes.length) throw new Error('В подписке не найдено поддерживаемых узлов');
      store.nodes = nodes; store.lastSubUpdate = Date.now(); store.selectedRelay = 'auto'; st.delays = {};
      await saveNow();
      log('Подписка обновлена: ' + nodes.length + ' узлов');
      if (!silent) toast('Загружено узлов: ' + nodes.length);
    } catch (e) {
      log('Ошибка подписки: ' + e);
      if (!silent) toast('Ошибка подписки: ' + e);
      throw e;
    } finally { st.updatingSub = false; renderCascade(); if (modal === 'nodes') renderModal(); }
  }

  async function testNodes(announce) {
    if (st.status !== 'CONNECTED' || !store.cascade || st.testing) return;
    st.testing = true; renderCascade(); if (modal === 'nodes') renderModal();
    const tags = store.nodes.slice(0, Core.MAX_CORE_NODES).map((n) => n.tag);
    let idx = 0; let live = 0;
    const worker = async () => {
      while (idx < tags.length && st.status === 'CONNECTED') {
        const tag = tags[idx++];
        try {
          const r = await clash('GET', '/proxies/' + encodeURIComponent(tag) + '/delay?url=' + encodeURIComponent(DELAY_URL) + '&timeout=4500', null, 6500);
          const ms = r.json && r.json.delay > 0 ? r.json.delay : 0;
          st.delays[tag] = ms; if (ms > 0) live++;
        } catch (_) { st.delays[tag] = 0; }
        if (idx % 8 === 0 && modal === 'nodes') renderModal();
      }
    };
    await Promise.all(Array.from({ length: 20 }, worker));
    st.testing = false;
    log('Проверка узлов: живых ' + live + ' из ' + tags.length);
    if (announce) toast('Живых узлов: ' + live);
    renderCascade(); if (modal === 'nodes') renderModal();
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

  // ---------- отрисовка ----------
  function renderAll() { renderNotices(); renderHero(); renderTelemetry(); renderKey(); renderCascade(); renderRu(); renderStats(); if (modal) renderModal(); }

  function renderNotices() {
    let h = '';
    if (st.status === 'ERROR' && st.error) {
      h += `<div class="card red"><div class="row sb"><h3>Сбой подключения</h3>
        <div class="row"><button class="btn sm ghost" data-action="copy-error">Копия</button><button class="btn sm ghost" data-action="dismiss-error">Скрыть</button></div></div>
        <div class="errbox">${esc(st.error)}</div>
        <div class="steps"><div><b>1</b><span>Проверьте, что интернет работает без VPN</span></div>
        <div><b>2</b><span>Включите режим «Каскад»: он найдёт живой узел</span></div>
        <div><b>3</b><span>Откройте журнал, скопируйте его и отправьте разработчику</span></div></div>
        <button class="btn primary block" style="margin-top:12px" data-action="connect">Повторить</button></div>`;
    }
    $('notices').innerHTML = h;
  }

  function renderHero() {
    const cls = st.status === 'CONNECTED' ? 'connected' : st.status === 'CONNECTING' ? 'connecting' : st.status === 'ERROR' ? 'error' : '';
    const title = { DISCONNECTED: 'ОТКЛЮЧЕНО', CONNECTING: 'ПОДКЛЮЧЕНИЕ…', CONNECTED: 'ЗАЩИЩЕНО', ERROR: 'СБОЙ' }[st.status];
    let sub = 'Нажмите, чтобы подключиться';
    if (st.status === 'CONNECTED') sub = '↓ ' + fmtSpeed(st.down) + ' · ↑ ' + fmtSpeed(st.up) + ' Мбит/с';
    if (st.status === 'CONNECTING') sub = 'Запускаю ядро sing-box';
    if (st.status === 'ERROR') sub = 'Подробности ниже';
    const cur = '<svg width="24" height="30" viewBox="0 0 22 28" aria-hidden="true"><path d="M2 2 L2 22 L7.5 17 L11.5 26 L15 24.5 L11 15.5 L18.5 15.5 Z" fill="FILL" stroke="#050505" stroke-width="1.6" stroke-linejoin="round"/></svg>';
    $('hero').className = 'hero ' + cls + (store.cascade ? ' cascade' : '');
    if (!$('power')) {
      $('hero').innerHTML = `<div class="power-wrap"><div class="ring"></div><div class="halo"></div>
        <button class="power" id="power" data-action="toggle" aria-label="Подключить или отключить">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v9"/><path d="M6.4 6.6a8 8 0 1 0 11.2 0"/></svg>
        </button><div class="stamp">БС</div>
        <div class="cursor a">${cur.replace('FILL', '#fff')}<span>anon</span></div>
        <div class="cursor b">${cur.replace('FILL', '#FF1E3C')}<span>ghost</span></div></div>
        <div class="status" id="statusText"></div><div class="chain" id="chain"></div>`;
    }
    $('statusText').innerHTML = esc(title) + '<small>' + esc(sub) + '</small>';
    renderChain();
  }
  function renderChain() {
    const el = $('chain'); if (!el) return;
    const p = activeProfile();
    const on = st.status === 'CONNECTED';
    const mid = store.cascade ? (st.activeRelay && store.nodes.find((n) => n.tag === st.activeRelay) ? store.nodes.find((n) => n.tag === st.activeRelay).name : 'каскад') : (p ? p.name : 'ключ');
    el.innerHTML = `<span class="node ${on ? 'on' : ''}">этот ПК</span><span class="arr">→</span><span class="node ${on ? 'on' : ''}" style="max-width:190px" ><span class="ell" style="display:inline-block;max-width:170px;vertical-align:bottom">${esc(mid)}</span></span><span class="arr">→</span><span class="node ${on ? 'on' : ''}">интернет</span>`;
  }

  function renderTelemetry() {
    const on = st.status === 'CONNECTED';
    $('telemetry').innerHTML = [
      [on ? fmtSpeed(st.down) : '0.0', 'ВНИЗ Мбит/с', ''],
      [on ? fmtSpeed(st.up) : '0.0', 'ВВЕРХ Мбит/с', ''],
      [on && st.ping > 0 ? st.ping + ' мс' : '—', 'ПИНГ', st.ping > 0 && st.ping < 150 ? '' : 'red'],
      [on ? fmtBytes(st.total) : '0 МБ', 'СЕССИЯ', '']
    ].map((m) => `<div class="metric"><div class="v ${m[2]}">${esc(m[0])}</div><div class="l">${m[1]}</div></div>`).join('');
  }

  function renderKey() {
    const p = activeProfile();
    if (!p) {
      $('keyCard').innerHTML = `<div class="empty"><h3>Нужен ключ</h3>
        <p>Скопируйте ссылку hysteria2:// (или vless://, trojan://, vmess://, ss://) и нажмите «Вставить ключ»</p>
        <button class="btn primary block" data-action="open-add">Вставить ключ</button></div>`;
      return;
    }
    $('keyCard').innerHTML = `<div class="card"><div class="row sb"><h3>Ключ</h3>
      <div class="row"><button class="btn sm" data-action="open-add">+ Добавить</button>
      <button class="btn sm ghost" data-action="open-keys">Список (${store.profiles.length})</button></div></div>
      <div class="keyline"><div class="grow"><div class="n ell">${esc(p.name)}</div><div class="a ell">${esc(p.protocol)} · ${esc(p.server)}:${p.port}</div></div></div></div>`;
  }

  function liveNodes() { return store.nodes.filter((n) => st.delays[n.tag] > 0); }
  function renderCascade() {
    const live = liveNodes().length;
    const stamp = store.lastSubUpdate ? new Date(store.lastSubUpdate).toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' }) : 'не обновлялась';
    $('cascadeCard').innerHTML = `<div class="card ${store.cascade ? 'red' : ''}"><div class="row sb"><div class="grow"><h3>Каскад «Анти белые списки»</h3>
      <div class="hint">Подбирает рабочий узел из подписки и переключается между ними автоматически</div></div></div>
      <div class="seg" style="margin-top:10px"><button class="${store.cascade ? '' : 'on'}" data-action="cascade-off">Выкл</button><button class="${store.cascade ? 'on' : ''}" data-action="cascade-on">Каскад</button></div>
      <div class="row sb" style="margin-top:10px"><div class="mono" style="font-size:11px;color:var(--t3)">${store.nodes.length ? 'Узлов: ' + store.nodes.length + (st.status === 'CONNECTED' && store.cascade ? ' · живых: ' + live : '') : 'Узлы не загружены'} · ${esc(stamp)}</div></div>
      <div class="row" style="margin-top:10px"><button class="btn grow" data-action="open-nodes">Узлы и подписки</button>
      <button class="btn" data-action="update-sub" ${st.updatingSub ? 'disabled' : ''}>${st.updatingSub ? 'Загрузка…' : 'Обновить'}</button></div></div>`;
  }

  function renderRu() {
    $('ruCard').innerHTML = `<div class="card red"><div class="row sb"><div class="grow"><h3>Умный обход для РФ</h3>
      <div class="hint">Российские сайты идут напрямую, остальное через узел${store.procBypass.length ? ' · процессов напрямую: ' + store.procBypass.length : ''}</div></div>
      <button class="sw ${store.ruSplit ? 'on' : ''}" data-action="toggle-ru" role="switch" aria-checked="${store.ruSplit}" aria-label="Умный обход для РФ"></button></div>
      <div class="row" style="margin-top:10px"><button class="btn grow" data-action="open-procs">Процессы напрямую (${store.procBypass.length})</button>
      <button class="btn" data-action="update-rules" ${st.updatingRules ? 'disabled' : ''}>${st.updatingRules ? 'Загрузка…' : 'Обновить базы'}</button></div></div>`;
  }

  function renderStats() {
    const week = []; const names = ['Вс', 'Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб'];
    for (let i = 6; i >= 0; i--) { const d = new Date(); d.setDate(d.getDate() - i); week.push([names[d.getDay()], (store.traffic[dayKey(i)] || 0) + (i === 0 ? pendingTraffic : 0)]); }
    const total = week.reduce((a, x) => a + x[1], 0); const max = Math.max(1, ...week.map((x) => x[1]));
    const r = store.route; const rt = Math.max(1, r.direct + r.proxy + r.blocked);
    const pp = (r.proxy / rt) * 100; const dp = (r.direct / rt) * 100;
    const grad = r.direct + r.proxy + r.blocked > 0
      ? `conic-gradient(var(--red) 0 ${pp}%, #F2F2F2 ${pp}% ${pp + dp}%, #3A3A40 ${pp + dp}% 100%)` : 'conic-gradient(#111113 0 100%)';
    $('statsCard').innerHTML = `<div class="card"><div class="hint" style="margin:0">Трафик за неделю</div>
      <div style="font-family:'Russo One',sans-serif;font-size:24px">${esc(fmtBytes(total))}</div>
      <div class="bars">${week.map((w, i) => { const f = w[1] / max; return `<div class="${i === 6 ? 'today' : f > 0.6 ? 'hi' : ''}" style="height:${Math.max(3, Math.round(96 * f))}px"></div>`; }).join('')}</div>
      <div class="days">${week.map((w, i) => `<span class="${i === 6 ? 'today' : ''}">${w[0]}</span>`).join('')}</div>
      <div class="donut-row"><div class="donut" style="background:${grad}"></div><div class="legend">
      <div class="r"><i style="background:var(--red)"></i>Через узел<b>${Math.round(pp)}%</b></div>
      <div class="r"><i style="background:#F2F2F2"></i>Напрямую (РФ)<b>${Math.round(dp)}%</b></div>
      <div class="r"><i style="background:#3A3A40"></i>Заблокировано<b>${Math.round(100 - pp - dp > 0 && r.direct + r.proxy + r.blocked > 0 ? 100 - pp - dp : 0)}%</b></div></div></div>
      <div class="hint" style="margin-top:10px">Распределение приблизительное: считается по живым соединениям</div></div>`;
  }

  // ---------- модальные окна ----------
  function openModal(name) { modal = name; if (name === 'nodes') { nodeQuery = ''; nodeFilter = 'all'; showAllDead = false; } renderModal(); }
  function closeModal() { modal = null; $('modal').classList.add('hidden'); $('modal').innerHTML = ''; }
  function sheet(title, body, footer) {
    return `<div class="sheet" role="dialog" aria-label="${esc(title)}"><header><h2 class="grow">${esc(title)}</h2><button class="btn sm ghost" data-action="close-modal">Закрыть</button></header><div class="body">${body}</div>${footer ? '<footer>' + footer + '</footer>' : ''}</div>`;
  }
  function renderModal() {
    if (!modal) return;
    const el = $('modal'); el.classList.remove('hidden');
    const keepScroll = el.querySelector('.body') ? el.querySelector('.body').scrollTop : 0;
    let html = '';
    if (modal === 'add') {
      html = sheet('Добавить ключ', '<textarea id="keyInput" placeholder="hysteria2://пароль@сервер:443?sni=…#Имя" spellcheck="false"></textarea><div class="hint">Можно вставить несколько ссылок, каждую с новой строки</div>',
        '<button class="btn" data-action="paste-key">Вставить из буфера</button><button class="btn primary" data-action="save-key">Сохранить</button>');
    } else if (modal === 'keys') {
      html = sheet('Ключи (' + store.profiles.length + ')', store.profiles.map((p) => `<div class="node ${p.id === store.activeProfileId ? 'sel' : ''}" data-action="pick-key" data-id="${esc(p.id)}"><div class="grow"><div class="nm ell">${esc(p.name)}</div><div class="ad ell">${esc(p.protocol)} · ${esc(p.server)}:${p.port}</div></div><button class="btn sm ghost" data-action="del-key" data-id="${esc(p.id)}" aria-label="Удалить">✕</button></div>`).join('') || '<div class="hint">Ключей пока нет</div>',
        '<button class="btn primary" data-action="open-add">+ Добавить</button>');
    } else if (modal === 'logs') {
      html = sheet('Журнал', '<div class="logbox" id="logbox">' + esc(st.logs.slice(-600).join('\n') || 'Пока пусто') + '</div>',
        '<button class="btn" data-action="copy-logs">Копировать</button><button class="btn ghost" data-action="clear-logs">Очистить</button>');
    } else if (modal === 'procs') {
      html = sheet('Процессы напрямую', '<div class="hint">Эти программы будут работать без VPN. Укажите имя exe-файла, например Telegram.exe или Steam.exe.</div><input type="text" id="procInput" placeholder="Имя процесса, например Steam.exe" autocomplete="off"><button class="btn primary" data-action="add-proc">Добавить</button><div class="chips">' +
        store.procBypass.map((n) => `<button class="chip on" data-action="del-proc" data-name="${esc(n)}">${esc(n)} ✕</button>`).join('') + '</div>');
    } else if (modal === 'nodes') {
      html = nodesSheet();
    }
    el.innerHTML = html;
    const body = el.querySelector('.body'); if (body) body.scrollTop = keepScroll;
    if (modal === 'logs') { const lb = $('logbox'); if (lb && lb.parentElement) lb.parentElement.scrollTop = lb.parentElement.scrollHeight; }
    if (modal === 'add') { const ki = $('keyInput'); if (ki) ki.focus(); }
    if (modal === 'nodes') { const q = $('nodeQ'); if (q && document.activeElement !== q && nodeQuery) { q.focus(); q.setSelectionRange(q.value.length, q.value.length); } }
  }

  function nodesSheet() {
    const live = liveNodes().sort((a, b) => st.delays[a.tag] - st.delays[b.tag]);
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
    let h = `<input type="text" id="nodeQ" placeholder="Поиск по имени или адресу" value="${esc(nodeQuery)}" autocomplete="off">
      <div class="chips">${chip('all', 'Все ' + store.nodes.length)}${chip('live', 'Живые ' + live.length)}${chip('reality', 'Reality')}${chip('vision', 'Vision')}</div>
      <div class="row"><button class="btn sm grow" data-action="test-nodes" ${st.status !== 'CONNECTED' || !store.cascade || st.testing ? 'disabled' : ''}>${st.testing ? 'Проверяю…' : 'Проверить все узлы'}</button>
      <button class="btn sm" data-action="update-sub" ${st.updatingSub ? 'disabled' : ''}>${st.updatingSub ? 'Загрузка…' : 'Обновить подписку'}</button></div>`;
    if (!(st.status === 'CONNECTED' && store.cascade)) h += '<div class="hint">Задержки появятся после подключения в режиме «Каскад»: узлы проверяются через ядро.</div>';
    h += `<div class="node ${selAuto ? 'sel' : ''}" data-action="pick-node" data-tag="auto"><div class="grow"><div class="nm">⚡ Авто (быстрейший узел)</div><div class="ad">${st.activeRelay && st.status === 'CONNECTED' ? 'Сейчас: ' + esc((store.nodes.find((n) => n.tag === st.activeRelay) || {}).name || st.activeRelay) : 'Автоматический выбор по задержке'}</div></div>${selAuto ? '<span>✓</span>' : ''}</div>`;
    h += shownLive.map((n) => {
      const ms = st.delays[n.tag]; const sel = store.selectedRelay === n.tag; const active = st.activeRelay === n.tag;
      return `<div class="node ${sel ? 'sel' : ''} ${active && !sel ? 'live' : ''}" data-action="pick-node" data-tag="${esc(n.tag)}"><span class="dot"></span><div class="grow"><div class="nm ell">${esc(n.name)}</div><div class="ad ell">${esc(n.protocol)} · ${esc(n.server)}:${n.port}</div><div class="bar"><i style="width:${Math.round(Math.max(8, 100 - Math.min(400, ms) / 4))}%"></i></div></div><div class="ms">${ms}<div class="ad">мс</div></div></div>`;
    }).join('');
    if (dead.length) {
      h += `<div class="sect">${tested ? 'НЕ ОТВЕЧАЮТ' : 'НЕ ПРОВЕРЕНЫ'} · ${dead.length}</div>`;
      h += dead.slice(0, showAllDead ? 500 : 8).map((n) => `<div class="node dead"><span class="dot"></span><div class="grow"><div class="nm ell" style="color:var(--t3)">${esc(n.name)}</div></div><span class="ad" style="color:var(--red2)">${tested ? 'нет ответа' : '—'}</span></div>`).join('');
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

  const actions = {
    toggle: () => (st.status === 'CONNECTED' || st.status === 'CONNECTING' ? disconnect() : connect()),
    connect: () => connect(),
    'dismiss-error': () => { st.status = 'DISCONNECTED'; st.error = ''; renderAll(); },
    'copy-error': () => { navigator.clipboard.writeText(st.error + '\n\n' + st.logs.slice(-40).join('\n')).then(() => toast('Скопировано'), () => toast('Не удалось скопировать')); },
    'open-add': () => openModal('add'), 'open-keys': () => openModal('keys'), 'open-logs': () => openModal('logs'),
    'open-nodes': () => openModal('nodes'), 'open-procs': () => openModal('procs'), 'close-modal': () => closeModal(),
    'paste-key': () => pasteKeys(), 'save-key': () => saveKeys(),
    'pick-key': (el) => { store.activeProfileId = el.dataset.id; saveSoon(); closeModal(); renderAll(); reconnectIfNeeded(); },
    'del-key': (el, ev) => { ev.stopPropagation(); store.profiles = store.profiles.filter((p) => p.id !== el.dataset.id); if (!store.profiles.find((p) => p.id === store.activeProfileId)) store.activeProfileId = store.profiles[0] ? store.profiles[0].id : ''; saveSoon(); renderModal(); renderAll(); },
    'copy-logs': () => { navigator.clipboard.writeText(st.logs.join('\n')).then(() => toast('Журнал скопирован'), () => toast('Не удалось скопировать')); },
    'clear-logs': () => { st.logs = []; renderModal(); },
    'cascade-on': () => { if (!store.cascade) { store.cascade = true; saveSoon(); renderAll(); reconnectIfNeeded(); } },
    'cascade-off': () => { if (store.cascade) { store.cascade = false; saveSoon(); renderAll(); reconnectIfNeeded(); } },
    'update-sub': () => updateSubscription(false).then(() => reconnectIfNeeded()).catch(() => {}),
    'test-nodes': () => testNodes(true),
    'pick-node': (el) => selectNode(el.dataset.tag),
    'node-filter': (el) => { nodeFilter = el.dataset.f; renderModal(); },
    'show-dead': () => { showAllDead = true; renderModal(); },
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
    'del-proc': (el) => { store.procBypass = store.procBypass.filter((n) => n !== el.dataset.name); saveSoon(); renderModal(); renderRu(); reconnectIfNeeded(); }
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
    try { st.paths = await invoke('paths'); } catch (e) { st.paths = { data: '', rules: '' }; log('paths: ' + e); }
    await listen('core-log', (e) => log(e.payload));
    await listen('core-exit', (e) => {
      if (userStopped) return;
      if (st.status === 'CONNECTED' || st.status === 'CONNECTING') {
        stopPollers(); st.status = 'ERROR';
        st.error = 'Ядро остановилось (код ' + e.payload + ').\n' + st.logs.slice(-8).join('\n');
        renderAll();
      }
    });
    window.addEventListener('beforeunload', () => { flushTraffic(); try { invoke('store_write', { json: JSON.stringify(store) }); } catch (_) { /* закрытие */ } });
    renderAll();
    log('BrokeSec Desktop запущен');
  }
  init();
})();
