import { useEffect, useState } from 'react';

const API_BASE = 'http://localhost:8787';
const MODES = ['direct', 'tor', 'vpn'] as const;
type Mode = (typeof MODES)[number];

interface Evidence {
  code: string;
  detail: string;
}

interface CheckResult {
  ok: boolean;
  mode: Mode;
  dns: { host: string; addresses: string[]; error: { code: string; message: string } | null; skipped: boolean };
  status: number | null;
  statusText: string;
  finalUrl: string;
  tlsError: string | null;
  timeout: boolean;
  elapsedMs: number;
  blockType: { code: string; label: string; confidence: number };
  evidence: Evidence[];
  error?: { code: string; message: string };
}

function pillClass(code: string) {
  if (code === 'ok') return 'pill ok';
  if (code === 'unknown' || code === 'tor-bypass') return 'pill warn';
  return 'pill bad';
}

export default function App() {
  const [url, setUrl] = useState('https://example.com');
  const [mode, setMode] = useState<Mode>('tor');
  const [vpnSocks, setVpnSocks] = useState('socks5://127.0.0.1:9150');
  const [timeoutMs, setTimeoutMs] = useState(8000);
  const [results, setResults] = useState<CheckResult[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [online, setOnline] = useState<boolean | null>(null);

  useEffect(() => {
    fetch(`${API_BASE}/health`)
      .then((response) => response.json())
      .then((data: { ok?: boolean }) => setOnline(Boolean(data.ok)))
      .catch(() => setOnline(false));
  }, []);

  async function runCheck(modes: Mode[]) {
    setBusy(true);
    setError('');
    try {
      const outputs = await Promise.all(
        modes.map(async (item) => {
          const response = await fetch(`${API_BASE}/check`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url, mode: item, vpnSocks, timeoutMs }),
          });
          const data = (await response.json()) as CheckResult & { error?: string };
          if (!response.ok) throw new Error(data.error || `Helper returned ${response.status}`);
          return data;
        }),
      );
      setResults(outputs);
      setOnline(true);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  }

  const slowest = Math.max(1, ...results.map((result) => result.elapsedMs));

  return (
    <div className="app">
      <header>
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">TW</div>
          <div>
            <h1>Tor Witness</h1>
            <p className="tagline">Compare direct, Tor and VPN paths to see where a connection breaks.</p>
          </div>
        </div>
        <div className={`status ${online ? 'online' : ''}`} role="status">
          {online === null ? 'Checking local helper…' : online ? 'Local helper connected' : 'Local helper offline'}
        </div>
      </header>

      {online === false && (
        <div className="notice" role="alert">
          <strong>Local helper unreachable.</strong> From the repository root run <code>node local/server.mjs</code>, then reload this page. The helper listens on <code>{API_BASE}</code>.
        </div>
      )}

      <div className="grid">
        <section className="card span-all">
          <h2>Run a check</h2>
          <p className="card-sub">Each mode uses the same target and timeout so results are comparable.</p>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              void runCheck([mode]);
            }}
          >
            <label className="field" htmlFor="target-url">
              <span>Target URL</span>
              <input id="target-url" className="mono" value={url} onChange={(event) => setUrl(event.target.value)} placeholder="https://example.com" required />
            </label>
            <label className="field" htmlFor="mode">
              <span>Mode</span>
              <select id="mode" value={mode} onChange={(event) => setMode(event.target.value as Mode)}>
                <option value="direct">Direct (no proxy)</option>
                <option value="tor">Tor (SOCKS via 127.0.0.1:9050)</option>
                <option value="vpn">VPN (custom SOCKS URL)</option>
              </select>
            </label>
            <label className="field" htmlFor="vpn-socks">
              <span>VPN SOCKS URL (used in VPN mode)</span>
              <input id="vpn-socks" className="mono" value={vpnSocks} onChange={(event) => setVpnSocks(event.target.value)} placeholder="socks5://127.0.0.1:9150" />
            </label>
            <label className="field" htmlFor="timeout">
              <span>Timeout per request (ms)</span>
              <input id="timeout" type="number" min={1000} max={60000} step={500} value={timeoutMs} onChange={(event) => setTimeoutMs(Number(event.target.value))} />
            </label>
            <div className="btn-row">
              <button type="submit" disabled={busy}>{busy ? 'Running…' : 'Run check'}</button>
              <button type="button" className="secondary" disabled={busy} onClick={() => void runCheck([...MODES])}>Compare all modes</button>
            </div>
          </form>
          {error && <p className="error-note" role="alert">{error}</p>}
        </section>

        <section className="card span-all">
          <h2>Results</h2>
          <p className="card-sub">Likely block type is inferred from DNS, transport and HTTP evidence.</p>
          {results.length === 0 ? (
            <div className="empty">No checks yet. Run a check or compare all modes.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Mode</th>
                    <th>DNS</th>
                    <th>HTTP</th>
                    <th>Elapsed</th>
                    <th>TLS error</th>
                    <th>Likely block type</th>
                    <th>Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {results.map((result, index) => (
                    <tr key={`${result.mode}-${index}`}>
                      <td><span className="pill">{result.mode}</span></td>
                      <td className="mono">
                        {result.dns.skipped ? 'via Tor' : result.dns.error ? result.dns.error.code : result.dns.addresses.join(', ') || 'none'}
                      </td>
                      <td className="mono">{result.status ?? '—'}</td>
                      <td className="mono">{result.elapsedMs} ms</td>
                      <td className="mono">{result.tlsError || '—'}</td>
                      <td><span className={pillClass(result.blockType.code)}>{result.blockType.label} · {Math.round(result.blockType.confidence * 100)}%</span></td>
                      <td>
                        <details className="details">
                          <summary>{result.evidence.length} signal{result.evidence.length === 1 ? '' : 's'}</summary>
                          <ul className="list">
                            {result.evidence.map((item, itemIndex) => (
                              <li key={`${item.code}-${itemIndex}`} className="mono">{item.detail}</li>
                            ))}
                          </ul>
                        </details>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="card span-all">
          <h2>Timeline comparison</h2>
          <p className="card-sub">Response time by mode for the most recent run.</p>
          {results.length === 0 ? (
            <div className="empty">No timeline data yet.</div>
          ) : (
            <div className="timeline">
              {results.map((result, index) => (
                <div className="timeline-row" key={`timeline-${result.mode}-${index}`}>
                  <span className="mono">{result.mode}</span>
                  <div className="track" role="img" aria-label={`${result.mode} took ${result.elapsedMs} milliseconds`}>
                    <div className={`fill ${result.elapsedMs > slowest * 0.75 ? 'slow' : ''}`} style={{ width: `${Math.max(3, (result.elapsedMs / slowest) * 100)}%` }} />
                  </div>
                  <span className="mono muted">{result.elapsedMs} ms</span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <footer>Frontend is static; all network checks run in the local helper on your machine.</footer>
    </div>
  );
}
