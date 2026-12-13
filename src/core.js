// Чистая логика без доступа к DOM и Tauri: разбор ключей/подписок и сборка конфига Hiddify sing-box 1.15.
(function (root) {
  'use strict';

  const AUTO_TAG = 'auto-urltest';
  const MAX_CORE_NODES = 400;
  const MAX_URLTEST = 40;
  const MAX_PARSED_NODES = 3000;
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const DISCORD_DOMAINS = ['discord.com', 'discord.gg', 'discord.media', 'discordapp.com', 'discordapp.net', 'discordcdn.com', 'discordstatic.com', 'discord.gift', 'discord.new', 'discordstatus.com'];
  const SPEEDTEST_DOMAINS = ['speedtest.net', 'ooklaserver.net', 'cdnst.net'];
  const TCP_DIALER_TYPES = new Set(['vless', 'trojan', 'vmess', 'shadowsocks', 'ss', 'anytls', 'socks']);
  const VALID_UTLS = new Set(['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized']);
  const VALID_PACKET_ENC = new Set(['', 'xudp', 'packetaddr']);
  const VALID_ALPN = new Set(['h2', 'http/1.1', 'h3']);
  const VALID_VMESS_SEC = new Set(['auto', 'none', 'zero', 'aes-128-gcm', 'chacha20-poly1305']);
  const UNSUPPORTED_TRANSPORTS = new Set(['kcp', 'mkcp', 'quic', 'domainsocket', 'ds']);
  const VALID_SS_METHODS = new Set([
    'aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305',
    '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305',
    'aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr', 'aes-128-cfb', 'aes-192-cfb', 'aes-256-cfb', 'chacha20', 'chacha20-ietf'
  ]);

  function safeDecode(s) {
    try { return decodeURIComponent(s); } catch (_) { return s; }
  }
  function decodeOnce(s) {
    try { return decodeURIComponent(String(s).replace(/\+/g, '%2B')); } catch (_) { return s; }
  }
  function b64decode(input) {
    let s = String(input).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    try {
      if (typeof Buffer !== 'undefined') return Buffer.from(s, 'base64').toString('utf8');
      const bin = atob(s);
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      return new TextDecoder('utf-8').decode(bytes);
    } catch (_) { return null; }
  }
  function b64len(input) {
    let s = String(input).trim().replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    try {
      if (typeof Buffer !== 'undefined') return Buffer.from(s, 'base64').length;
      return atob(s).length;
    } catch (_) { return -1; }
  }
  function isTrue(v) { const c = String(v || '').trim().toLowerCase(); return c === '1' || c === 'true'; }
  function validHost(h) { return !!h && h.length <= 253 && !/[\s\x00-\x1f]/.test(h); }
  function parseQuery(q) {
    const out = {};
    if (!q) return out;
    q.split('&').forEach((pair) => {
      const i = pair.indexOf('=');
      if (i > 0) out[decodeOnce(pair.slice(0, i)).toLowerCase()] = decodeOnce(pair.slice(i + 1));
    });
    return out;
  }
  function splitHostPort(hp, def) {
    const t = String(hp).trim();
    if (!t) throw new Error('empty host');
    if (t.startsWith('[')) {
      const e = t.indexOf(']');
      if (e < 0) throw new Error('bad ipv6');
      const rest = t.slice(e + 1);
      return [t.slice(1, e), rest.startsWith(':') ? (parseInt(rest.slice(1), 10) || def) : def];
    }
    const c = t.lastIndexOf(':');
    if (c > 0) return [t.slice(0, c), parseInt(t.slice(c + 1), 10) || def];
    return [t, def];
  }
  function normFp(raw) { const c = String(raw || '').trim().toLowerCase(); return VALID_UTLS.has(c) ? c : 'chrome'; }
  function normPacketEnc(raw) { const c = String(raw || '').trim().toLowerCase(); return VALID_PACKET_ENC.has(c) && c ? c : 'xudp'; }
  function alpnList(raw, net) {
    const parsed = decodeOnce(raw || '').split(',').map((x) => x.trim().toLowerCase()).filter((x) => VALID_ALPN.has(x));
    const uniq = [...new Set(parsed)];
    if (uniq.length) return uniq;
    if (net === 'ws' || net === 'httpupgrade') return ['http/1.1'];
    if (['grpc', 'http', 'h2', 'xhttp', 'splithttp'].includes(net)) return ['h2'];
    return [];
  }
  function validRealityKey(pbk) {
    return /^[A-Za-z0-9_-]{43}$/.test(pbk || '');
  }
  function validShortId(sid) {
    if (!sid) return true;
    return sid.length <= 16 && sid.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(sid);
  }
  function validSs2022(method, password) {
    if (!method.startsWith('2022-blake3-')) return true;
    const need = method === '2022-blake3-aes-128-gcm' ? 16 : 32;
    return password.split(':').every((p) => b64len(p.trim()) === need);
  }

  function applyTransport(out, params, defHost) {
    const type = String(params.type || '').toLowerCase();
    const rawPath = params.path && params.path.trim() ? params.path : '/';
    const hostHeader = params.host && params.host.trim() ? params.host : defHost;
    if (type === 'ws') {
      let path = rawPath; let ed = null;
      const q = rawPath.indexOf('?');
      if (q >= 0) {
        const base = rawPath.slice(0, q) || '/';
        const kept = [];
        rawPath.slice(q + 1).split('&').forEach((part) => {
          if (!part) return;
          const eq = part.indexOf('=');
          const k = (eq > 0 ? part.slice(0, eq) : part).toLowerCase();
          const v = eq > 0 ? part.slice(eq + 1) : '';
          if (k === 'ed') { const n = parseInt(v, 10); if (n > 0 && n <= 65535) ed = n; } else kept.push(part);
        });
        path = kept.length ? base + '?' + kept.join('&') : base;
      }
      const tr = { type: 'ws', path, headers: { Host: hostHeader } };
      if (ed) { tr.max_early_data = ed; tr.early_data_header_name = 'Sec-WebSocket-Protocol'; }
      out.transport = tr;
    } else if (type === 'grpc') {
      out.transport = { type: 'grpc', service_name: (params.servicename && params.servicename.trim()) || rawPath.replace(/^\/+/, '') };
    } else if (type === 'httpupgrade' || type === 'xhttp' || type === 'splithttp') {
      out.transport = { type: 'httpupgrade', host: hostHeader, path: rawPath };
    } else if (type === 'http' || type === 'h2') {
      out.transport = { type: 'http', host: [hostHeader], path: rawPath };
    }
  }

  function splitUri(uri) {
    let rest = uri.slice(uri.indexOf('://') + 3);
    let fragment = '';
    const h = rest.indexOf('#');
    if (h >= 0) { fragment = safeDecode(rest.slice(h + 1)); rest = rest.slice(0, h); }
    let query = '';
    const q = rest.indexOf('?');
    if (q >= 0) { query = rest.slice(q + 1); rest = rest.slice(0, q); }
    return { rest, fragment, params: parseQuery(query) };
  }

  function parseVless(uri, idx) {
    const { rest, fragment, params } = splitUri(uri);
    const net = String(params.type || '').toLowerCase();
    if (UNSUPPORTED_TRANSPORTS.has(net)) return null;
    const enc = String(params.encryption || '').trim();
    if (enc && enc.toLowerCase() !== 'none') return null;
    const at = rest.lastIndexOf('@');
    if (at <= 0) return null;
    const uuid = decodeOnce(rest.slice(0, at)).trim();
    if (!UUID_RE.test(uuid || '')) return null;
    const [host, port] = splitHostPort(rest.slice(at + 1).split('/')[0], 443);
    if (!validHost(host) || port < 1 || port > 65535) return null;
    const pbk = String(params.pbk || '').trim();
    const sid = String(params.sid || '').trim();
    const rawSec = String(params.security || '').toLowerCase();
    const security = rawSec === 'reality' || (!rawSec && pbk) ? 'reality' : rawSec === 'tls' ? 'tls' : rawSec;
    const sni = params.sni || params.peer || host;
    const rawFlow = String(params.flow || '').trim().toLowerCase();
    const flowOk = rawFlow === 'xtls-rprx-vision' || rawFlow === 'xtls-rprx-vision-udp443';
    const allowFlow = (!net || net === 'tcp' || net === 'raw') && (security === 'tls' || security === 'reality');
    const tag = 'relay-' + idx;
    const out = { type: 'vless', tag, server: host, server_port: port, uuid, packet_encoding: normPacketEnc(params.packetencoding) };
    if (allowFlow && flowOk) out.flow = 'xtls-rprx-vision';
    if (security === 'tls' || security === 'reality') {
      const tls = { enabled: true, server_name: sni, insecure: isTrue(params.allowinsecure) || isTrue(params.insecure) };
      if (security !== 'reality') { const a = alpnList(params.alpn, net); if (a.length) tls.alpn = a; }
      tls.utls = { enabled: true, fingerprint: normFp(params.fp) };
      if (security === 'reality') {
        if (!validRealityKey(pbk) || !validShortId(sid)) return null;
        tls.reality = { enabled: true, public_key: pbk, short_id: sid };
      }
      out.tls = tls;
    }
    applyTransport(out, params, host);
    return { tag, name: fragment || host + ':' + port, protocol: security === 'reality' ? 'VLESS Reality' : 'VLESS', server: host, port, out };
  }

  function parseTrojan(uri, idx) {
    const { rest, fragment, params } = splitUri(uri);
    const net = String(params.type || '').toLowerCase();
    if (UNSUPPORTED_TRANSPORTS.has(net)) return null;
    const at = rest.lastIndexOf('@');
    if (at <= 0) return null;
    const password = decodeOnce(rest.slice(0, at));
    if (!password) return null;
    const [host, port] = splitHostPort(rest.slice(at + 1).split('/')[0], 443);
    if (!validHost(host) || port < 1 || port > 65535) return null;
    const security = String(params.security || '').toLowerCase();
    const tag = 'relay-' + idx;
    const out = { type: 'trojan', tag, server: host, server_port: port, password };
    if (security !== 'none') {
      const tls = { enabled: true, server_name: params.sni || params.peer || host, insecure: isTrue(params.allowinsecure) || isTrue(params.insecure) };
      const a = alpnList(params.alpn, net); if (a.length) tls.alpn = a;
      tls.utls = { enabled: true, fingerprint: normFp(params.fp) };
      out.tls = tls;
    }
    applyTransport(out, params, host);
    return { tag, name: fragment || host + ':' + port, protocol: 'Trojan', server: host, port, out };
  }

  function parseVmess(uri, idx) {
    const raw = uri.slice(uri.indexOf('://') + 3).split('#')[0].trim();
    const txt = b64decode(raw);
    if (!txt) return null;
    let j; try { j = JSON.parse(txt); } catch (_) { return null; }
    const host = String(j.add || '').trim();
    const port = parseInt(j.port, 10) || 443;
    const uuid = String(j.id || '').trim();
    if (!validHost(host) || !UUID_RE.test(uuid || '') || port < 1 || port > 65535) return null;
    const net = String(j.net || 'tcp').toLowerCase();
    if (UNSUPPORTED_TRANSPORTS.has(net)) return null;
    const tls = String(j.tls || '').toLowerCase() === 'tls';
    const sni = j.sni || j.host || host;
    const scyRaw = String(j.scy || 'auto').trim().toLowerCase();
    const tag = 'relay-' + idx;
    const out = { type: 'vmess', tag, server: host, server_port: port, uuid, security: VALID_VMESS_SEC.has(scyRaw) ? scyRaw : 'auto', alter_id: Math.min(65535, Math.max(0, parseInt(j.aid, 10) || 0)) };
    if (tls) {
      const t = { enabled: true, server_name: sni, insecure: j.allowInsecure === true || isTrue(j.allowInsecure) };
      const a = alpnList(j.alpn, net); if (a.length) t.alpn = a;
      t.utls = { enabled: true, fingerprint: normFp(j.fp) };
      out.tls = t;
    }
    applyTransport(out, { type: net, path: j.path || '', host: j.host || '', servicename: j.path || '' }, host);
    return { tag, name: String(j.ps || '').trim() || host + ':' + port, protocol: 'VMess', server: host, port, out };
  }

  function parseSS(uri, idx) {
    const { rest, fragment, params } = splitUri(uri);
    if (params.plugin) return null;
    let method; let password; let host; let port;
    if (rest.includes('@')) {
      const userRaw = rest.slice(0, rest.indexOf('@'));
      const hp = rest.slice(rest.indexOf('@') + 1).split('/')[0];
      const user = userRaw.includes(':') ? decodeOnce(userRaw) : (b64decode(userRaw) || decodeOnce(userRaw));
      const c = user.indexOf(':'); if (c <= 0) return null;
      method = user.slice(0, c).trim().toLowerCase(); password = user.slice(c + 1);
      [host, port] = splitHostPort(hp, 8388);
    } else {
      const dec = b64decode(rest); if (!dec) return null;
      const at = dec.lastIndexOf('@'); if (at <= 0) return null;
      const creds = dec.slice(0, at); const c = creds.indexOf(':'); if (c <= 0) return null;
      method = creds.slice(0, c).trim().toLowerCase(); password = creds.slice(c + 1);
      [host, port] = splitHostPort(dec.slice(at + 1).split('/')[0], 8388);
    }
    if (!validHost(host) || port < 1 || port > 65535 || !VALID_SS_METHODS.has(method) || !validSs2022(method, password)) return null;
    const tag = 'relay-' + idx;
    return { tag, name: fragment || host + ':' + port, protocol: 'Shadowsocks', server: host, port, out: { type: 'shadowsocks', tag, server: host, server_port: port, method, password } };
  }

  function parseHy2(uri, idx) {
    const normalized = /^hy2:\/\//i.test(uri) ? 'hysteria2://' + uri.slice(6) : uri;
    let u; try { u = new URL(normalized); } catch (_) { return null; }
    const server = u.hostname.replace(/^\[|\]$/g, '');
    if (!validHost(server)) return null;
    const port = parseInt(u.port, 10) || 443;
    const password = safeDecode(u.username + (u.password ? ':' + u.password : ''));
    if (!password) return null;
    const p = parseQuery(u.search.replace(/^\?/, ''));
    const sni = p.sni || p.peer || server;
    const insecure = p.insecure === '1' || p.allowinsecure === '1';
    const obfsType = p.obfs && p.obfs.toLowerCase() === 'salamander' ? 'salamander' : null;
    const obfsPass = p['obfs-password'] || null;
    const up = parseInt(String(p.upmbps || p.up || '').replace(/\D/g, '').slice(0, 5), 10) || 100;
    const down = parseInt(String(p.downmbps || p.down || '').replace(/\D/g, '').slice(0, 5), 10) || 100;
    const tag = 'relay-' + idx;
    const out = { type: 'hysteria2', tag, server, server_port: port, password, up_mbps: up, down_mbps: down };
    if (obfsType && obfsPass) out.obfs = { type: obfsType, password: obfsPass };
    out.tls = { enabled: true, server_name: sni, insecure, alpn: ['h3'] };
    const name = safeDecode(u.hash.replace(/^#/, '')).trim() || server + ':' + port;
    return { tag, name, protocol: 'Hysteria 2', server, port, out };
  }

  // Единый ключ панели: brokesec:// + base64url(JSON {v, name, hy2, vless}).
  function parseCombo(uri, idx) {
    const body = uri.slice(uri.indexOf('://') + 3).split('#')[0].trim();
    const txt = b64decode(body);
    if (!txt) return null;
    let j; try { j = JSON.parse(txt); } catch (_) { return null; }
    if (!j || typeof j !== 'object') return null;
    const hy = j.hy2 ? parseHy2(String(j.hy2).trim(), idx) : null;
    const vl = j.vless ? parseVless(String(j.vless).trim(), idx) : null;
    if (!hy && !vl) return null;
    if (!hy || !vl) return hy || vl;
    const name = String(j.name || '').trim() || hy.name;
    return { tag: hy.tag, name, protocol: 'Hysteria 2 + VLESS', server: hy.server, port: hy.port, out: hy.out, outs: { hy2: hy.out, vless: vl.out } };
  }

  function parseUriLine(line, idx) {
    try {
      const l = line.toLowerCase();
      if (l.startsWith('brokesec://')) return parseCombo(line, idx);
      if (l.startsWith('vless://')) return parseVless(line, idx);
      if (l.startsWith('trojan://')) return parseTrojan(line, idx);
      if (l.startsWith('vmess://')) return parseVmess(line, idx);
      if (l.startsWith('ss://')) return parseSS(line, idx);
      if (l.startsWith('hysteria2://') || l.startsWith('hy2://')) return parseHy2(line, idx);
    } catch (_) {}
    return null;
  }

  function hasSchemes(s) { return /(vless|trojan|vmess|ss|hysteria2|hy2):\/\//i.test(s); }

  function parseSubscription(body) {
    let text = String(body || '').trim();
    if (!text) return [];
    if (!hasSchemes(text)) text = b64decode(text) || text;
    const nodes = []; const used = new Set(); const seen = new Set();
    const lines = text.split(/\r?\n/).map((x) => x.trim()).filter((x) => x && !x.startsWith('#') && !x.startsWith('//'));
    for (let i = 0; i < lines.length && nodes.length < MAX_PARSED_NODES; i++) {
      const line = lines[i];
      if (seen.has(line)) continue; seen.add(line);
      const n = parseUriLine(line, i + 1);
      if (!n) continue;
      let tag = n.tag; let k = 2;
      while (used.has(tag)) { tag = n.tag + '-' + k; k++; }
      used.add(tag);
      n.tag = tag; n.out.tag = tag;
      nodes.push(n);
    }
    return nodes;
  }

  const MAX_STORED_NODES = 1200;
  function mergeNodeLists(lists) {
    const out = []; const seen = new Set(); const used = new Set();
    const maxLen = Math.max(0, ...lists.map((l) => l.length));
    for (let i = 0; i < maxLen && out.length < MAX_STORED_NODES; i++) {
      for (const list of lists) {
        const n = list[i]; if (!n) continue;
        const o = JSON.parse(JSON.stringify(n.out)); delete o.tag;
        const key = JSON.stringify(o);
        if (seen.has(key)) continue; seen.add(key);
        let tag = n.tag; let k = 2;
        while (used.has(tag)) { tag = n.tag + '-' + k; k++; }
        used.add(tag); n.tag = tag; n.out.tag = tag;
        out.push(n);
        if (out.length >= MAX_STORED_NODES) break;
      }
    }
    return out;
  }

  function parseKey(raw) {
    const line = String(raw || '').trim();
    if (!line) throw new Error('Вставьте ссылку на сервер');
    const n = parseUriLine(line, 1);
    if (!n) throw new Error('Не удалось разобрать ключ. Поддерживаются brokesec://, hysteria2://, hy2://, vless://, trojan://, vmess://, ss://');
    const prof = { id: uid(), name: n.name, raw: line, protocol: n.protocol, server: n.server, port: n.port, out: n.out };
    if (n.outs) prof.outs = n.outs;
    return prof;
  }
  function parseKeys(text) {
    const res = []; const errors = [];
    String(text || '').split(/\r?\n/).map((x) => x.trim()).filter(Boolean).forEach((l) => {
      try { res.push(parseKey(l)); } catch (e) { errors.push(e.message); }
    });
    if (!res.length) throw new Error(errors[0] || 'Не найдено ни одной поддерживаемой ссылки');
    return res;
  }
  function uid() {
    if (typeof crypto !== 'undefined' && crypto.randomUUID) return crypto.randomUUID();
    return 'id-' + Math.random().toString(16).slice(2) + Date.now().toString(16);
  }

  function isReality(n) { return !!(n.out && n.out.tls && n.out.tls.reality && n.out.tls.reality.enabled); }
  function isVision(n) { return !!(n.out && String(n.out.flow || '').toLowerCase().includes('vision')); }

  function buildConfig(opts) {
    const o = Object.assign({
      cascade: false,
      warpCascade: true,
      ruSplit: true,
      selectedRelay: 'auto',
      preferredTags: [],
      rules: [],
      procBypass: [],
      nodes: [],
      directDns: '77.88.8.8',
      logLevel: 'info',
      discordOwn: false,
      warpProfile: null
    }, opts);

    const useCascade = o.cascade && o.nodes.length > 0;
    const useWarp = !useCascade && !!o.warpCascade && !!o.profile;
    // Домен своего сервера (из ключа): его запросы всегда идут через туннель. IP-адреса не считаем.
    const ownHost = o.profile && o.profile.server ? String(o.profile.server).trim().toLowerCase() : '';
    const ownDomain = ownHost.includes('.') && !/^[0-9.:]+$/.test(ownHost) ? ownHost : '';
    // Единый ключ (Hysteria2 + VLESS): оба протокола в конфиге, ядро само выбирает лучший.
    const multi = !!(o.profile && o.profile.outs && o.profile.outs.hy2 && o.profile.outs.vless);
    const has = (f) => o.rules.includes(f);
    const hasAds = has('geosite-ads.srs');
    const hasRu = o.ruSplit && has('geosite-ru.srs') && has('geoip-ru.srs');
    const rsPath = (f) => (o.rulesDir + '/' + f).replace(/\\/g, '/');

    const ownOut = o.profile && o.profile.out ? JSON.parse(JSON.stringify(o.profile.out)) : null;
    const udpCapable = !multi && ownOut && (
      /^(hysteria2?|tuic)$/i.test(String(ownOut.type)) ||
      (String(ownOut.type).toLowerCase() === 'vless' && isVision(o.profile))
    );

    const dnsServers = [
      (useCascade || !udpCapable)
        ? { tag: 'dns-remote', type: 'https', server: '9.9.9.9', path: '/dns-query', detour: 'proxy' }
        : { tag: 'dns-remote', type: 'udp', server: '9.9.9.9', detour: 'proxy' },
      { tag: 'dns-direct', type: 'udp', server: o.directDns }
    ];

    // Готовый профиль WARP из пула (без регистрации через API Cloudflare, закрытый в РФ).
    // Ядро Hiddify читает его из корня эндпоинта и строго отвергает лишние поля (например client_id).
    const warpPreset = sanitizeWarpProfile(o.warpProfile);
    const warpEndpoint = () => Object.assign(
      { type: 'warp', tag: 'warp', mode: 'awg', mtu: 1400, scanner: { enabled: true } },
      warpPreset ? warpPreset : { profile: { detour: 'proxy-direct' } }
    );

    const dnsRules = [
      { domain_suffix: DISCORD_DOMAINS, action: 'route', server: 'dns-remote' },
      { domain_suffix: SPEEDTEST_DOMAINS, action: 'route', server: 'dns-remote' }
    ];
    if (hasAds) dnsRules.push({ rule_set: ['geosite-ads'], action: 'predefined', rcode: 'NOERROR' });
    if (o.ruSplit) {
      // Домен своего сервера и проверки WARP резолвим напрямую: через dns-remote (detour proxy) выходит круг,
      // если прямой путь к серверу закрыт, а WARP ждёт готовности proxy.
      if (ownDomain) dnsRules.push({ domain_suffix: [ownDomain], action: 'route', server: useWarp ? 'dns-direct' : 'dns-remote' });
      if (hasRu) dnsRules.push({ rule_set: ['geosite-ru'], action: 'route', server: 'dns-direct' });
    }

    if (useWarp) dnsRules.unshift({ domain_suffix: ['gstatic.com', 'cloudflareclient.com', 'cloudflare.com', 'cloudflare-dns.com'], action: 'route', server: 'dns-direct' });

    const outbounds = [];
    const endpoints = [];

    if (useCascade) {
      const rawSel = String(o.selectedRelay).replace(/^hop-/, '');
      const byTag = new Map(o.nodes.map((n) => [n.tag, n]));
      const ordered = new Map();
      if (o.selectedRelay !== 'auto' && byTag.has(rawSel)) ordered.set(rawSel, byTag.get(rawSel));
      o.preferredTags.forEach((t) => { if (ordered.size < MAX_CORE_NODES && byTag.has(t) && !ordered.has(t)) ordered.set(t, byTag.get(t)); });
      [...o.nodes].sort((a, b) => (isReality(a) ? 0 : 1) - (isReality(b) ? 0 : 1) || (isVision(a) ? 0 : 1) - (isVision(b) ? 0 : 1))
        .forEach((n) => { if (ordered.size < MAX_CORE_NODES && !ordered.has(n.tag)) ordered.set(n.tag, n); });
      const tags = [];
      ordered.forEach((n) => {
        const out = JSON.parse(JSON.stringify(n.out));
        delete out.domain_resolver; delete out.detour;
        if (TCP_DIALER_TYPES.has(String(out.type).toLowerCase())) out.connect_timeout = '6s';
        outbounds.push(out); tags.push(n.tag);
      });
      outbounds.push({ type: 'urltest', tag: AUTO_TAG, outbounds: tags.slice(0, MAX_URLTEST), url: 'https://www.gstatic.com/generate_204', interval: '5m', tolerance: 150, interrupt_exist_connections: false });
      const def = o.selectedRelay !== 'auto' && tags.includes(rawSel) ? rawSel : AUTO_TAG;
      outbounds.push({ type: 'selector', tag: 'proxy', outbounds: [AUTO_TAG, ...tags], default: def, interrupt_exist_connections: true });
    } else if (multi) {
      const legs = [['hy2', o.profile.outs.hy2], ['vless', o.profile.outs.vless]];
      const pin = String(o.protocol || 'auto');
      const groups = [];
      const directTags = []; const warpTags = [];
      legs.forEach(([name, src]) => {
        const base = JSON.parse(JSON.stringify(src));
        delete base.domain_resolver; delete base.detour;
        const tag = 'proxy-' + name;
        if (useWarp) {
          const d = JSON.parse(JSON.stringify(base)); d.tag = tag + '-direct';
          const w = JSON.parse(JSON.stringify(base)); w.tag = tag + '-warp'; w.detour = 'warp';
          // Через WARP (UDP внутри UDP) фиксированная скорость brutal душит канал: пусть hysteria2 подстраивается сама.
          delete w.up_mbps; delete w.down_mbps;
          outbounds.push({ type: 'fallback', tag, outbounds: [tag + '-warp', tag + '-direct'], blacklist_timeout: '30s' }, d, w);
          directTags.push(tag + '-direct'); warpTags.push(tag + '-warp');
        } else {
          base.tag = tag;
          if (TCP_DIALER_TYPES.has(String(base.type).toLowerCase())) base.connect_timeout = '6s';
          outbounds.push(base);
        }
        groups.push(tag);
      });
      if (useWarp) {
        // proxy-direct: через него ядро регистрирует устройство WARP (если UDP закрыт, регистрация идёт через VLESS).
        outbounds.push({ type: 'fallback', tag: 'proxy-direct', outbounds: directTags, blacklist_timeout: '30s' });
        outbounds.push({ type: 'fallback', tag: 'proxy-warp', outbounds: warpTags, blacklist_timeout: '30s' });
        endpoints.push(warpEndpoint());
      }
      outbounds.push({ type: 'urltest', tag: 'proxy-auto', outbounds: groups, url: 'https://www.gstatic.com/generate_204', interval: '3m', tolerance: 120, interrupt_exist_connections: false });
      const def = pin === 'hy2' || pin === 'vless' ? 'proxy-' + pin : 'proxy-auto';
      outbounds.push({ type: 'selector', tag: 'proxy', outbounds: ['proxy-auto', ...groups], default: def, interrupt_exist_connections: true });
    } else if (useWarp) {
      const directOut = JSON.parse(JSON.stringify(o.profile.out));
      directOut.tag = 'proxy-direct';
      delete directOut.domain_resolver;
      delete directOut.detour;

      const warpOut = JSON.parse(JSON.stringify(directOut));
      warpOut.tag = 'proxy-warp';
      warpOut.detour = 'warp';

      outbounds.push(
        { type: 'fallback', tag: 'proxy', outbounds: ['proxy-warp', 'proxy-direct'], blacklist_timeout: '30s' },
        directOut,
        warpOut
      );

      endpoints.push(warpEndpoint());
    } else {
      const out = JSON.parse(JSON.stringify(o.profile.out));
      out.tag = 'proxy'; delete out.domain_resolver; delete out.detour;
      outbounds.push(out);
    }

    const discordOwn = useCascade && o.discordOwn && udpCapable;
    if (discordOwn) { ownOut.tag = 'own'; delete ownOut.domain_resolver; delete ownOut.detour; outbounds.push(ownOut); }
    outbounds.push({ type: 'direct', tag: 'direct' });

    const routeRules = [
      { action: 'sniff' },
      { protocol: 'dns', action: 'hijack-dns' },
      { ip_is_private: true, action: 'route', outbound: 'direct' }
    ];
    if (o.procBypass.length) routeRules.push({ process_name: o.procBypass, action: 'route', outbound: 'direct' });
    routeRules.push({ domain_suffix: SPEEDTEST_DOMAINS, action: 'route', outbound: 'proxy' });
    if (hasAds) routeRules.push({ rule_set: ['geosite-ads'], action: 'reject' });
    const discordOut = discordOwn ? 'own' : 'proxy';
    routeRules.push({ domain_suffix: DISCORD_DOMAINS, action: 'route', outbound: discordOut });
    routeRules.push({ process_name: ['Discord.exe', 'DiscordPTB.exe', 'DiscordCanary.exe'], action: 'route', outbound: discordOut });
    if (useCascade) routeRules.push({ protocol: 'quic', action: 'reject' });
    if (o.ruSplit) {
      if (ownDomain) routeRules.push({ domain_suffix: [ownDomain], action: 'route', outbound: 'proxy' });
      if (hasRu) routeRules.push({ rule_set: ['geosite-ru', 'geoip-ru'], action: 'route', outbound: 'direct' });
    }

    const ruleSets = [];
    const addSet = (tag, file) => ruleSets.push({ tag, type: 'local', format: 'binary', path: rsPath(file) });
    if (hasAds) addSet('geosite-ads', 'geosite-ads.srs');
    if (hasRu) { addSet('geosite-ru', 'geosite-ru.srs'); addSet('geoip-ru', 'geoip-ru.srs'); }

    const route = {
      rules: routeRules,
      default_domain_resolver: { server: 'dns-direct', strategy: 'ipv4_only' },
      auto_detect_interface: true,
      final: 'proxy'
    };
    if (ruleSets.length) route.rule_set = ruleSets;

    const cfg = {
      log: o.logLevel === 'off' ? { disabled: true } : { level: o.logLevel === 'info' ? 'info' : 'warn', timestamp: false },
      experimental: { clash_api: { external_controller: '127.0.0.1:19090', secret: o.secret || '' } },
      dns: {
        servers: dnsServers,
        rules: dnsRules,
        final: 'dns-remote',
        strategy: 'ipv4_only'
      },
      inbounds: [{
        type: 'tun',
        tag: 'tun-in',
        address: ['172.19.0.1/30'],
        mtu: useCascade ? 1280 : (useWarp ? 1380 : 9000),
        auto_route: true,
        strict_route: true
      }],
      outbounds,
      route
    };
    if (endpoints.length) cfg.endpoints = endpoints;
    return cfg;
  }

  // Оставляет только поля, которые принимает ядро: private_key, interface.addresses, peers[].public_key/endpoint.
  function sanitizeWarpProfile(p) {
    if (!p || typeof p !== 'object' || !p.private_key) return null;
    const out = { private_key: p.private_key };
    const ad = p.interface && p.interface.addresses;
    if (ad) { out.interface = { addresses: {} }; ['v4', 'v6'].forEach((k) => { if (ad[k]) out.interface.addresses[k] = ad[k]; }); }
    const peers = (Array.isArray(p.peers) ? p.peers : []).filter((x) => x && x.public_key).map((x) => {
      const peer = { public_key: x.public_key };
      if (x.endpoint) { peer.endpoint = {}; ['v4', 'v6', 'host', 'ports'].forEach((k) => { if (x.endpoint[k] !== undefined) peer.endpoint[k] = x.endpoint[k]; }); }
      return peer;
    });
    if (!peers.length || !out.interface) return null;
    out.peers = peers;
    return out;
  }

  const api = { AUTO_TAG, MAX_CORE_NODES, mergeNodeLists, parseKey, parseKeys, parseSubscription, buildConfig, isReality, isVision, uid };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BrokeCore = api;
})(typeof window !== 'undefined' ? window : globalThis);
