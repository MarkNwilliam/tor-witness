import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns/promises';
import { SocksProxyAgent } from 'socks-proxy-agent';

const PORT = Number(process.env.PORT || 8787);
const SERVICE = 'tor-witness';
const VERSION = '1.0.0';
const TOR_SOCKS = process.env.TOR_SOCKS || 'socks5://127.0.0.1:9050';
const MAX_BODY_BYTES = 64 * 1024;
const MODES = new Set(['direct', 'tor', 'vpn']);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

const BLOCK_LABELS = {
  'dns-block': 'DNS block',
  'timeout-drop': 'Timeout / dropped connection',
  'connection-reset': 'Connection reset',
  'tls-interception': 'TLS interception or certificate error',
  'http-block': 'HTTP-level block',
  'service-down': 'Service unavailable',
  'tor-bypass': 'Alternate path succeeds where direct fails',
  ok: 'Reachable',
  unknown: 'Inconclusive',
};

const BLOCK_CONFIDENCE = {
  'dns-block': 0.9,
  'timeout-drop': 0.78,
  'connection-reset': 0.8,
  'tls-interception': 0.85,
  'http-block': 0.9,
  'service-down': 0.75,
  'tor-bypass': 0.86,
  ok: 0.95,
  unknown: 0.3,
};

function classifyBlockType(evidence) {
  const codes = new Set(evidence.map((item) => item.code));
  const directFailures = [
    'direct-dns-error',
    'direct-timeout',
    'direct-reset',
    'direct-tls-error',
    'direct-http-block',
    'direct-http-error',
  ];
  const directFailed = directFailures.some((code) => codes.has(code));
  const alternateWorked = codes.has('tor-ok') || codes.has('vpn-ok');

  let code = 'unknown';
  if (alternateWorked && directFailed) code = 'tor-bypass';
  else if (codes.has('direct-dns-error') || codes.has('dns-error')) code = 'dns-block';
  else if (codes.has('direct-timeout') || codes.has('timeout')) code = 'timeout-drop';
  else if (codes.has('direct-reset') || codes.has('reset')) code = 'connection-reset';
  else if (codes.has('direct-tls-error') || codes.has('tls-error')) code = 'tls-interception';
  else if (codes.has('direct-http-block') || codes.has('http-block')) code = 'http-block';
  else if (codes.has('http-error') || codes.has('direct-http-error')) code = 'service-down';
  else if ([...codes].some((item) => item.endsWith('-ok') || item === 'http-ok')) code = 'ok';

  return { code, label: BLOCK_LABELS[code], confidence: BLOCK_CONFIDENCE[code] };
}

function cleanMessage(message, host) {
  let out = String(message || '');
  out = out.replace(/https?:\/\/\S+/gi, '[url]');
  if (host) out = out.split(host).join('[host]');
  return out;
}

function errorKind(code, message) {
  const text = `${code} ${message}`.toUpperCase();
  if (/CERT|TLS|SSL|SELF_SIGNED|UNABLE_TO_VERIFY|UNSAFE/.test(text)) return 'tls-error';
  if (/TIMEOUT|ETIMEDOUT|ABORT/.test(text)) return 'timeout';
  if (/RESET|SOCKET|EPIPE|ECONNABORTED|CLOSED_PREMATURELY/.test(text)) return 'reset';
  if (/ENOTFOUND|EAI_AGAIN|ENODATA|DNS/.test(text)) return 'dns-error';
  return 'http-error';
}

async function lookupHost(host) {
  const result = { host, addresses: [], error: null, skipped: false };
  if (host.endsWith('.onion')) {
    result.skipped = true;
    return result;
  }
  try {
    const records = await dns.lookup(host, { all: true });
    result.addresses = records.map((record) => record.address);
  } catch (err) {
    result.error = {
      code: String(err.code || 'DNS_ERROR'),
      message: cleanMessage(err.message, host),
    };
  }
  return result;
}

function normalizeSocksUrl(raw) {
  const value = typeof raw === 'string' && raw ? raw : TOR_SOCKS;
  try {
    const parsed = new URL(value);
    if (parsed.protocol === 'socks5h:') parsed.protocol = 'socks5:';
    return parsed.href;
  } catch {
    return value;
  }
}

function requestOnce(currentUrl, { agent, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(currentUrl);
    const client = parsed.protocol === 'https:' ? https : http;
    const options = {
      method: 'GET',
      timeout: timeoutMs,
      headers: {
        Host: parsed.host,
        'User-Agent': `${SERVICE}/${VERSION} local-check`,
        Accept: '*/*',
      },
    };
    if (agent) {
      options.agent = agent;
      options.lookup = (host, lookupOptions, callback) => callback(null, host);
    }
    const req = client.request(parsed, options, (res) => {
      res.on('error', () => {});
      res.resume();
      resolve({
        status: res.statusCode ?? null,
        statusText: res.statusMessage || '',
        url: parsed.href,
        location: res.headers.location,
      });
    });
    req.on('timeout', () => req.destroy(Object.assign(new Error('ETIMEDOUT'), { code: 'ETIMEDOUT' })));
    req.on('error', reject);
    req.end();
  });
}

async function fetchTarget(rawUrl, { mode, socksUrl, timeoutMs }) {
  const started = Date.now();
  const parsed = new URL(rawUrl);
  const host = parsed.hostname;
  const evidence = [];
  let currentUrl = parsed.href;
  let finalUrl = currentUrl;
  let status = null;
  let statusText = '';
  let tlsError = null;
  let timeout = false;
  let error = null;
  let agent = null;

  if (mode !== 'direct') {
    try {
      agent = new SocksProxyAgent(normalizeSocksUrl(mode === 'vpn' ? socksUrl : TOR_SOCKS));
    } catch (err) {
      error = { code: 'BAD_PROXY', message: cleanMessage(err.message, host) };
    }
  }

  if (!error) {
    try {
      for (let redirects = 0; redirects <= 5; redirects += 1) {
        const response = await requestOnce(currentUrl, { agent, timeoutMs });
        status = response.status;
        statusText = response.statusText;
        finalUrl = response.url;
        if (response.location && REDIRECT_STATUSES.has(status)) {
          currentUrl = new URL(response.location, finalUrl).href;
          continue;
        }
        break;
      }
      const code = status === 403 || status === 451 ? 'http-block' : status >= 500 ? 'http-error' : 'http-ok';
      evidence.push({ code: `${mode}-${code}`, detail: `HTTP ${status ?? 'unknown'} via ${mode}${code === 'http-block' ? ' (block status)' : ''}` });
    } catch (err) {
      const code = String(err.code || err.cause?.code || (String(err.message || '').match(/\b[A-Z][A-Z0-9_]{2,}\b/) || [])[0] || err.name || 'UNKNOWN').toUpperCase();
      const message = cleanMessage(err.message, host);
      const kind = errorKind(code, message);
      timeout = kind === 'timeout';
      if (kind === 'tls-error') tlsError = `${code}: ${message}`;
      evidence.push({ code: `${mode}-${kind}`, detail: `${code} via ${mode}: ${message}` });
      error = { code, message };
    } finally {
      agent?.destroy?.();
    }
  } else {
    evidence.push({ code: `${mode}-http-error`, detail: `Invalid proxy configuration: ${error.message}` });
  }

  return {
    ok: status !== null && status < 400 && !error,
    mode,
    status,
    statusText,
    finalUrl,
    tlsError,
    timeout,
    elapsedMs: Date.now() - started,
    error,
    evidence,
  };
}

function send(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET,POST,OPTIONS',
    'access-control-allow-headers': 'Content-Type',
    ...extraHeaders,
  });
  res.end(body);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request body too large'), { status: 413, code: 'BODY_TOO_LARGE' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { status: 400, code: 'BAD_JSON' }));
      }
    });
    req.on('error', reject);
  });
}

function parseUrl(raw) {
  try {
    const parsed = new URL(raw);
    if (!/^https?:$/.test(parsed.protocol)) return null;
    return parsed;
  } catch {
    return null;
  }
}

const server = http.createServer(async (req, res) => {
  const method = req.method || 'GET';
  const pathname = (req.url || '').split('?')[0];

  if (method === 'OPTIONS') {
    res.writeHead(204, {
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET,POST,OPTIONS',
      'access-control-allow-headers': 'Content-Type',
      'access-control-max-age': '600',
    });
    res.end();
    return;
  }

  if (method === 'GET' && pathname === '/health') {
    send(res, 200, { ok: true, service: SERVICE, torSocks: TOR_SOCKS, version: VERSION });
    return;
  }

  if (method === 'POST' && pathname === '/check') {
    try {
      const body = await readJson(req);
      const parsed = parseUrl(body.url);
      if (!parsed) {
        send(res, 400, { ok: false, error: 'Provide an http(s) URL to check' });
        return;
      }
      const mode = MODES.has(body.mode) ? body.mode : 'direct';
      const timeoutMs = Math.min(60000, Math.max(1000, Number(body.timeoutMs) || 8000));
      let socksUrl = TOR_SOCKS;
      if (mode === 'vpn') {
        if (typeof body.vpnSocks !== 'string' || !/^socks/.test(body.vpnSocks)) {
          send(res, 400, { ok: false, error: 'A socks URL is required for VPN mode' });
          return;
        }
        try {
          socksUrl = new URL(body.vpnSocks).href;
        } catch {
          send(res, 400, { ok: false, error: 'Invalid VPN SOCKS URL' });
          return;
        }
      }

      const dnsInfo = await lookupHost(parsed.hostname);
      const result = await fetchTarget(parsed.href, { mode, socksUrl, timeoutMs });
      if (dnsInfo.error) {
        result.evidence.unshift({ code: `${mode}-dns-error`, detail: `${dnsInfo.error.code}: DNS lookup failed for [host]` });
      }
      send(res, 200, {
        ...result,
        dns: dnsInfo,
        blockType: classifyBlockType(result.evidence),
      });
    } catch (err) {
      send(res, err.status || 500, { ok: false, error: err.message || 'Check failed' });
    }
    return;
  }

  send(res, 404, { ok: false, error: 'Not found' });
});

server.listen(PORT, () => {
  console.log(`${SERVICE} local helper listening on http://localhost:${PORT}`);
});
