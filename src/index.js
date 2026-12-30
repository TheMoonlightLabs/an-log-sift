const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...SECURITY_HEADERS
    }
  });
}

function parseLogLine(raw, lineNumber) {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  let fields = {};
  let format = 'text';

  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        fields = parsed;
        format = 'json';
      }
    } catch (_) {
      format = 'text';
    }
  }

  if (format !== 'json') {
    const kvRegex = /([a-zA-Z0-9_.-]+)=(?:"([^"]*)"|'([^']*)'|([^\s]+))/g;
    let match;
    let foundKv = false;
    while ((match = kvRegex.exec(trimmed)) !== null) {
      foundKv = true;
      const key = match[1];
      const val = match[2] ?? match[3] ?? match[4] ?? '';
      const num = Number(val);
      fields[key] = val !== '' && !Number.isNaN(num) && /^-?\d+(\.\d+)?$/.test(val) ? num : val;
    }
    if (foundKv) format = 'kv';
  }

  const rawLevel = fields.level || fields.severity || fields.lvl || '';
  let level = String(rawLevel).toUpperCase();
  if (!level) {
    const lvlMatch = trimmed.match(/\b(ERROR|ERR|FATAL|WARN|WARNING|INFO|DEBUG|TRACE)\b/i);
    level = lvlMatch ? lvlMatch[1].toUpperCase() : 'OTHER';
  }
  if (level === 'ERR' || level === 'FATAL') level = 'ERROR';
  if (level === 'WARNING') level = 'WARN';
  if (!['ERROR', 'WARN', 'INFO', 'DEBUG'].includes(level)) level = 'OTHER';

  const latencyCandidates = [fields.latency_ms, fields.duration_ms, fields.ms, fields.latency, fields.elapsed_ms];
  let latencyMs = null;
  for (const c of latencyCandidates) {
    if (typeof c === 'number' && Number.isFinite(c)) {
      latencyMs = c;
      break;
    }
    if (typeof c === 'string') {
      const n = parseFloat(c.replace(/ms$/i, ''));
      if (Number.isFinite(n)) {
        latencyMs = n;
        break;
      }
    }
  }
  if (latencyMs === null) {
    const msMatch = trimmed.match(/\b(\d+(?:\.\d+)?)ms\b/i);
    if (msMatch) latencyMs = parseFloat(msMatch[1]);
  }

  return {
    line: lineNumber,
    format,
    level,
    latencyMs,
    fields,
    raw: trimmed
  };
}

function tokenizeQuery(query) {
  const tokens = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(query)) !== null) {
    tokens.push(m[1] ?? m[2] ?? m[3]);
  }
  return tokens;
}

function getFieldValue(entry, key) {
  if (key === 'level') return entry.level;
  if (key === 'format') return entry.format;
  if (key === 'raw') return entry.raw;
  if (key === 'latency_ms' && entry.latencyMs !== null && entry.fields.latency_ms === undefined) {
    return entry.latencyMs;
  }
  if (Object.prototype.hasOwnProperty.call(entry.fields, key)) {
    return entry.fields[key];
  }
  if (key.includes('.')) {
    const parts = key.split('.');
    let cur = entry.fields;
    for (const p of parts) {
      if (cur && typeof cur === 'object' && Object.prototype.hasOwnProperty.call(cur, p)) {
        cur = cur[p];
      } else {
        return undefined;
      }
    }
    return cur;
  }
  return undefined;
}

function evaluateTerm(entry, term) {
  const opMatch = term.match(/^([a-zA-Z0-9_.-]+)(>=|<=|!=|=|~|>|<)(.*)$/);
  if (!opMatch) {
    const needle = term.toLowerCase();
    if (needle.startsWith('-') && needle.length > 1) {
      return !entry.raw.toLowerCase().includes(needle.slice(1));
    }
    return entry.raw.toLowerCase().includes(needle);
  }

  const [, field, op, rawVal] = opMatch;
  const actual = getFieldValue(entry, field);
  if (actual === undefined || actual === null) {
    return op === '!=';
  }

  if (op === '~') {
    try {
      const rx = new RegExp(rawVal, 'i');
      return rx.test(String(actual));
    } catch (_) {
      return false;
    }
  }

  if (op === '>' || op === '>=' || op === '<' || op === '<=') {
    const aNum = Number(actual);
    const bNum = Number(rawVal);
    if (Number.isNaN(aNum) || Number.isNaN(bNum)) return false;
    if (op === '>') return aNum > bNum;
    if (op === '>=') return aNum >= bNum;
    if (op === '<') return aNum < bNum;
    if (op === '<=') return aNum <= bNum;
  }

  const aStr = String(actual).toLowerCase();
  const bStr = rawVal.toLowerCase();
  if (op === '=') return aStr === bStr;
  if (op === '!=') return aStr !== bStr;
  return false;
}

function percentile(sorted, p) {
  if (!sorted.length) return null;
  const idx = Math.ceil((p / 100) * sorted.length) - 1;
  const clamped = Math.max(0, Math.min(sorted.length - 1, idx));
  return Number(sorted[clamped].toFixed(2));
}

async function handleQuery(request) {
  let body;
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ error: 'Invalid JSON payload' }, 400);
  }

  const logsText = typeof body.logs === 'string' ? body.logs : '';
  const queryText = typeof body.query === 'string' ? body.query.trim() : '';
  const regexText = typeof body.regex === 'string' ? body.regex.trim() : '';
  const regexFlags = typeof body.flags === 'string' ? body.flags.replace(/[^gimsuy]/g, '') : '';

  if (logsText.length > 250000) {
    return jsonResponse({ error: 'Log input exceeds 250KB limit' }, 413);
  }

  let extractor = null;
  if (regexText) {
    try {
      extractor = new RegExp(regexText, regexFlags);
    } catch (err) {
      return jsonResponse({ error: 'Invalid extractor regex: ' + err.message }, 400);
    }
  }

  const t0 = performance.now();
  const rawLines = logsText.split(/\r?\n/);
  const parsedEntries = [];
  for (let i = 0; i < rawLines.length; i++) {
    const entry = parseLogLine(rawLines[i], i + 1);
    if (entry) parsedEntries.push(entry);
  }

  const tokens = queryText ? tokenizeQuery(queryText) : [];
  const levelCounts = { ERROR: 0, WARN: 0, INFO: 0, DEBUG: 0, OTHER: 0 };
  const latencies = [];
  const matches = [];

  for (const entry of parsedEntries) {
    let ok = true;
    for (const token of tokens) {
      if (!evaluateTerm(entry, token)) {
        ok = false;
        break;
      }
    }
    if (!ok) continue;

    levelCounts[entry.level] = (levelCounts[entry.level] || 0) + 1;
    if (entry.latencyMs !== null) latencies.push(entry.latencyMs);

    let captures = null;
    if (extractor) {
      const m = extractor.exec(entry.raw);
      if (m) {
        captures = m.groups ? { ...m.groups } : {};
        for (let g = 1; g < m.length; g++) {
          if (m[g] !== undefined) captures['$' + g] = m[g];
        }
        if (Object.keys(captures).length === 0) captures = { match: m[0] };
      }
    }

    if (matches.length < 200) {
      matches.push({
        line: entry.line,
        format: entry.format,
        level: entry.level,
        latencyMs: entry.latencyMs,
        fields: entry.fields,
        raw: entry.raw,
        captures
      });
    }
  }

  latencies.sort((a, b) => a - b);
  const latencyStats = latencies.length
    ? {
        count: latencies.length,
        min: Number(latencies[0].toFixed(2)),
        p50: percentile(latencies, 50),
        p95: percentile(latencies, 95),
        max: Number(latencies[latencies.length - 1].toFixed(2)),
        avg: Number((latencies.reduce((s, v) => s + v, 0) / latencies.length).toFixed(2))
      }
    : null;

  const elapsedMs = Number((performance.now() - t0).toFixed(2));
  const totalLines = parsedEntries.length;
  const matchedCount = Object.values(levelCounts).reduce((a, b) => a + b, 0);

  return jsonResponse({
    totalLines,
    matchedCount,
    matchRate: totalLines ? Number(((matchedCount / totalLines) * 100).toFixed(1)) : 0,
    parseTimeMs: elapsedMs,
    levelCounts,
    latencyStats,
    truncated: matchedCount > 200,
    matches
  });
}

const HTML_PAGE = `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>LogSift — Structured Log Filter &amp; Query Playground</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #131a26;
      --surface-2: #1a2436;
      --border: #26334a;
      --text: #e6edf7;
      --muted: #8ea0bd;
      --accent: #38bdf8;
      --accent-2: #818cf8;
      --err: #f87171;
      --warn: #fbbf24;
      --info: #34d399;
      --debug: #94a3b8;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }
    [data-theme="light"] {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #eef2f8;
      --border: #d5dfec;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0284c7;
      --accent-2: #4f46e5;
      --err: #dc2626;
      --warn: #d97706;
      --info: #059669;
      --debug: #64748b;
    }
    *, *::before, *::after { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      max-width: 100%;
      overflow-x: hidden;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.45;
    }
    .wrap {
      width: 100%;
      max-width: 1120px;
      margin: 0 auto;
      padding: 16px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding-bottom: 14px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 16px;
    }
    .brand h1 {
      margin: 0;
      font-size: 1.25rem;
      letter-spacing: -0.02em;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .badge {
      font-size: 0.7rem;
      font-family: var(--mono);
      padding: 2px 7px;
      border-radius: 999px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--accent);
    }
    .brand p {
      margin: 4px 0 0;
      font-size: 0.85rem;
      color: var(--muted);
    }
    .btn {
      appearance: none;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      padding: 7px 12px;
      border-radius: 8px;
      font-size: 0.82rem;
      font-weight: 600;
      cursor: pointer;
      transition: border-color 0.15s, opacity 0.15s;
    }
    .btn:hover { border-color: var(--accent); }
    .btn-primary {
      background: var(--accent);
      color: #04101c;
      border-color: transparent;
    }
    [data-theme="light"] .btn-primary { color: #ffffff; }
    .grid {
      display: grid;
      grid-template-columns: 1fr;
      gap: 14px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px;
      min-width: 0;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }
    .row-between {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 8px;
    }
    label {
      font-size: 0.78rem;
      font-weight: 600;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    input[type="text"], textarea {
      width: 100%;
      max-width: 100%;
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 9px 11px;
      font-family: var(--mono);
      font-size: 0.82rem;
    }
    input[type="text"]:focus, textarea:focus {
      outline: none;
      border-color: var(--accent);
    }
    textarea {
      min-height: 170px;
      resize: vertical;
      line-height: 1.5;
    }
    .chips {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-top: 8px;
    }
    .chip {
      font-family: var(--mono);
      font-size: 0.74rem;
      padding: 4px 8px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      cursor: pointer;
    }
    .chip:hover { border-color: var(--accent); color: var(--accent); }
    .inputs-2 {
      display: grid;
      grid-template-columns: 1fr;
      gap: 10px;
    }
    @media (min-width: 720px) {
      .inputs-2 { grid-template-columns: 2fr 1.2fr; }
    }
    .kpis {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px;
    }
    @media (min-width: 720px) {
      .kpis { grid-template-columns: repeat(4, minmax(0, 1fr)); }
    }
    .kpi {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px;
      min-width: 0;
    }
    .kpi-label { font-size: 0.74rem; color: var(--muted); }
    .kpi-val { font-size: 1.2rem; font-weight: 700; font-family: var(--mono); margin-top: 3px; }
    .kpi-sub { font-size: 0.72rem; color: var(--muted); margin-top: 2px; font-family: var(--mono); }
    .lvl-bar {
      display: flex;
      height: 8px;
      border-radius: 999px;
      overflow: hidden;
      background: var(--surface-2);
      margin: 10px 0 8px;
    }
    .lvl-seg { height: 100%; }
    .legend {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      font-size: 0.75rem;
      font-family: var(--mono);
      color: var(--muted);
    }
    .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 4px; }
    .results-list {
      display: flex;
      flex-direction: column;
      gap: 8px;
      max-height: 460px;
      overflow-y: auto;
    }
    .log-item {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-left: 3px solid var(--debug);
      border-radius: 8px;
      padding: 9px 11px;
      font-family: var(--mono);
      font-size: 0.78rem;
      word-break: break-word;
      overflow-wrap: anywhere;
    }
    .log-item.ERROR { border-left-color: var(--err); }
    .log-item.WARN { border-left-color: var(--warn); }
    .log-item.INFO { border-left-color: var(--info); }
    .log-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
      margin-bottom: 4px;
      font-size: 0.72rem;
      color: var(--muted);
    }
    .pill {
      padding: 1px 6px;
      border-radius: 4px;
      font-weight: 700;
      font-size: 0.68rem;
    }
    .pill.ERROR { background: rgba(248,113,113,0.18); color: var(--err); }
    .pill.WARN { background: rgba(251,191,36,0.18); color: var(--warn); }
    .pill.INFO { background: rgba(52,211,153,0.18); color: var(--info); }
    .pill.DEBUG, .pill.OTHER { background: rgba(148,163,184,0.18); color: var(--debug); }
    .captures {
      margin-top: 6px;
      padding-top: 6px;
      border-top: 1px dashed var(--border);
      color: var(--accent);
      font-size: 0.74rem;
    }
    .error-banner {
      display: none;
      padding: 10px 12px;
      border-radius: 8px;
      background: rgba(248,113,113,0.15);
      border: 1px solid var(--err);
      color: var(--err);
      font-size: 0.82rem;
      font-family: var(--mono);
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>LogSift <span class="badge">Edge Query Engine</span></h1>
        <p>Filter structured JSON &amp; key=value logs, extract regex groups, and inspect p50/p95 latency.</p>
      </div>
      <div class="row">
        <button class="btn" id="themeBtn" type="button">Toggle Theme</button>
        <button class="btn btn-primary" id="runBtn" type="button">Run Query</button>
      </div>
    </header>

    <div class="grid">
      <section class="card">
        <div class="inputs-2">
          <div>
            <div class="row-between">
              <label for="queryInput">Filter Expression</label>
              <span style="font-size:0.72rem;color:var(--muted);font-family:var(--mono)">field=val != &gt;= &lt;= ~regex -exclude</span>
            </div>
            <input id="queryInput" type="text" value="level=ERROR" placeholder="e.g. level=ERROR latency_ms>=20 service~edge|tls">
            <div class="chips">
              <button class="chip" type="button" data-q="">All</button>
              <button class="chip" type="button" data-q="level=ERROR">level=ERROR</button>
              <button class="chip" type="button" data-q="latency_ms>=15">latency_ms&gt;=15</button>
              <button class="chip" type="button" data-q="status>=500">status&gt;=500</button>
              <button class="chip" type="button" data-q="service~tls|auth">service~tls|auth</button>
            </div>
          </div>
          <div>
            <div class="row-between">
              <label for="regexInput">Regex Extractor (Optional)</label>
              <span style="font-size:0.72rem;color:var(--muted);font-family:var(--mono)">named (?&lt;k&gt;...) or $1</span>
            </div>
            <input id="regexInput" type="text" value="(?<err>timeout|reset|panic|refused)" placeholder="e.g. req=(?<id>[a-z0-9]+)">
          </div>
        </div>
      </section>

      <section class="card">
        <div class="row-between">
          <label for="logsInput">Raw Logs (JSON Lines or key=value)</label>
          <div class="row">
            <button class="btn" type="button" data-preset="v8">V8 Engine</button>
            <button class="btn" type="button" data-preset="kv">Envoy KV</button>
            <button class="btn" type="button" data-preset="tls">TLS/Runtime</button>
          </div>
        </div>
        <textarea id="logsInput" spellcheck="false"></textarea>
      </section>

      <div id="errBox" class="error-banner"></div>

      <section class="kpis">
        <div class="kpi">
          <div class="kpi-label">Matched Lines</div>
          <div class="kpi-val" id="kpiMatch">-</div>
          <div class="kpi-sub" id="kpiRate">-</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">p50 / p95 Latency</div>
          <div class="kpi-val" id="kpiLat">-</div>
          <div class="kpi-sub" id="kpiLatSub">-</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Error Count</div>
          <div class="kpi-val" id="kpiErr" style="color:var(--err)">-</div>
          <div class="kpi-sub" id="kpiWarn">-</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Worker Parse Time</div>
          <div class="kpi-val" id="kpiTime">-</div>
          <div class="kpi-sub">POST /api/query</div>
        </div>
      </section>

      <section class="card">
        <div class="row-between">
          <label>Matched Entries</label>
          <span id="resultMeta" style="font-size:0.75rem;color:var(--muted);font-family:var(--mono)"></span>
        </div>
        <div class="lvl-bar" id="lvlBar"></div>
        <div class="legend" id="lvlLegend"></div>
        <div class="results-list" id="resultsList" style="margin-top:12px"></div>
      </section>
    </div>
  </div>

  <script>
    const PRESETS = {
      v8: [
        '{"ts":"2026-12-29T10:01:02Z","level":"INFO","service":"log-engine","op":"cursor_scan","latency_ms":4.2,"status":200,"msg":"TypedArray scan ok"}',
        '{"ts":"2026-12-29T10:01:03Z","level":"INFO","service":"log-engine","op":"cursor_scan","latency_ms":5.99,"status":200,"msg":"Batch flushed 1271 rps"}',
        '{"ts":"2026-12-29T10:01:04Z","level":"WARN","service":"auth-proxy","op":"verify_jwt","latency_ms":18.4,"status":429,"msg":"Rate limit approaching"}',
        '{"ts":"2026-12-29T10:01:05Z","level":"ERROR","service":"tls-edge","op":"handshake","latency_ms":42.7,"status":502,"msg":"upstream tls connection reset by peer"}',
        '{"ts":"2026-12-29T10:01:06Z","level":"ERROR","service":"log-engine","op":"ingest","latency_ms":61.3,"status":504,"msg":"worker queue timeout after 50ms"}',
        '{"ts":"2026-12-29T10:01:07Z","level":"DEBUG","service":"log-engine","op":"gc_pause","latency_ms":1.8,"status":200,"msg":"minor scavenge complete"}',
        '{"ts":"2026-12-29T10:01:08Z","level":"ERROR","service":"auth-proxy","op":"token_mint","latency_ms":27.5,"status":500,"msg":"upstream connection refused"}'
      ].join('\n'),
      kv: [
        'ts=2026-12-29T10:05:00Z level=INFO service=envoy status=200 latency_ms=3.1 path=/v1/query msg="ok"',
        'ts=2026-12-29T10:05:01Z level=WARN service=envoy status=499 latency_ms=19.8 path=/v1/enrich msg="client closed"',
        'ts=2026-12-29T10:05:02Z level=ERROR service=envoy status=503 latency_ms=54.2 path=/v1/query msg="upstream connect refused"',
        'ts=2026-12-29T10:05:03Z level=INFO service=envoy status=200 latency_ms=6.4 path=/health msg="ok"',
        'ts=2026-12-29T10:05:04Z level=ERROR service=tls-gw status=504 latency_ms=88.9 path=/v1/stream msg="read timeout"'
      ].join('\n'),
      tls: [
        '{"level":"INFO","service":"go-runtime","latency_ms":2.1,"msg":"stack shrink ok"}',
        '{"level":"ERROR","service":"go-runtime","latency_ms":31.4,"msg":"select stack panic recovered"}',
        '{"level":"WARN","service":"deno-ffi","latency_ms":14.2,"msg":"reentrant handle lifetime extended"}',
        '{"level":"ERROR","service":"tls-edge","latency_ms":49.0,"msg":"certificate handshake timeout"}'
      ].join('\n')
    };

    const logsEl = document.getElementById('logsInput');
    const queryEl = document.getElementById('queryInput');
    const regexEl = document.getElementById('regexInput');
    const errBox = document.getElementById('errBox');
    const resultsList = document.getElementById('resultsList');

    logsEl.value = PRESETS.v8;

    function setTheme(t) {
      document.documentElement.setAttribute('data-theme', t);
      try { localStorage.setItem('logsift-theme', t); } catch (_) {}
    }
    try {
      const saved = localStorage.getItem('logsift-theme');
      if (saved === 'light' || saved === 'dark') setTheme(saved);
    } catch (_) {}

    document.getElementById('themeBtn').addEventListener('click', function () {
      const cur = document.documentElement.getAttribute('data-theme');
      setTheme(cur === 'dark' ? 'light' : 'dark');
    });

    document.querySelectorAll('[data-preset]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        logsEl.value = PRESETS[btn.getAttribute('data-preset')] || '';
        runQuery();
      });
    });

    document.querySelectorAll('.chip').forEach(function (chip) {
      chip.addEventListener('click', function () {
        queryEl.value = chip.getAttribute('data-q') || '';
        runQuery();
      });
    });

    function esc(s) {
      return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }

    async function runQuery() {
      errBox.style.display = 'none';
      const btn = document.getElementById('runBtn');
      btn.disabled = true;
      btn.textContent = 'Running...';
      try {
        const res = await fetch('/api/query', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            logs: logsEl.value,
            query: queryEl.value,
            regex: regexEl.value,
            flags: 'i'
          })
        });
        const data = await res.json();
        if (!res.ok) {
          errBox.textContent = data.error || 'Query failed';
          errBox.style.display = 'block';
          return;
        }
        renderResults(data);
      } catch (e) {
        errBox.textContent = 'Network error: ' + e.message;
        errBox.style.display = 'block';
      } finally {
        btn.disabled = false;
        btn.textContent = 'Run Query';
      }
    }

    function renderResults(data) {
      document.getElementById('kpiMatch').textContent = data.matchedCount + ' / ' + data.totalLines;
      document.getElementById('kpiRate').textContent = data.matchRate + '% match rate';
      if (data.latencyStats) {
        document.getElementById('kpiLat').textContent = data.latencyStats.p50 + ' / ' + data.latencyStats.p95 + 'ms';
        document.getElementById('kpiLatSub').textContent = 'min ' + data.latencyStats.min + 'ms · max ' + data.latencyStats.max + 'ms';
      } else {
        document.getElementById('kpiLat').textContent = 'n/a';
        document.getElementById('kpiLatSub').textContent = 'no latency_ms field';
      }
      document.getElementById('kpiErr').textContent = String(data.levelCounts.ERROR || 0);
      document.getElementById('kpiWarn').textContent = (data.levelCounts.WARN || 0) + ' warnings';
      document.getElementById('kpiTime').textContent = data.parseTimeMs + 'ms';
      document.getElementById('resultMeta').textContent = data.truncated ? 'Showing first 200 matches' : data.matches.length + ' entries';

      const colors = { ERROR: 'var(--err)', WARN: 'var(--warn)', INFO: 'var(--info)', DEBUG: 'var(--debug)', OTHER: 'var(--accent-2)' };
      const total = data.matchedCount || 1;
      let barHtml = '';
      let legHtml = '';
      ['ERROR', 'WARN', 'INFO', 'DEBUG', 'OTHER'].forEach(function (lvl) { 
        const count = data.levelCounts[lvl] || 0;
        if (count > 0) {
          const pct = (count / total) * 100;
          barHtml += '<div class="lvl-seg" style="width:' + pct + '%;background:' + colors[lvl] + '"></div>';
          legHtml += '<span><span class="dot" style="background:' + colors[lvl] + '"></span>' + lvl + ': ' + count + '</span>';
        }
      });
      document.getElementById('lvlBar').innerHTML = barHtml;
      document.getElementById('lvlLegend').innerHTML = legHtml || '<span>No matched entries</span>';

      if (!data.matches.length) {
        resultsList.innerHTML = '<div style="color:var(--muted);font-size:0.85rem;padding:12px 0">No log lines matched your filter expression.</div>';
        return;
      }

      resultsList.innerHTML = data.matches.map(function (m) {
        let capHtml = '';
        if (m.captures) {
          const pairs = Object.keys(m.captures).map(function (k) { return esc(k) + '=' + esc(m.captures[k]); }).join('  ');
          capHtml = '<div class="captures">Extracted: ' + pairs + '</div>';
        }
        const latBadge = m.latencyMs !== null ? '<span>' + m.latencyMs + 'ms</span>' : '';
        return '<div class="log-item ' + esc(m.level) + '">' +
          '<div class="log-meta">' +
            '<span class="pill ' + esc(m.level) + '">' + esc(m.level) + '</span>' +
            '<span>L' + m.line + '</span>' +
            '<span>' + esc(m.format) + '</span>' +
            latBadge +
          '</div>' +
          '<div>' + esc(m.raw) + '</div>' +
          capHtml +
        '</div>';
      }).join('');
    }

    document.getElementById('runBtn').addEventListener('click', runQuery);
    queryEl.addEventListener('keydown', function (e) { if (e.key === 'Enter') runQuery(); });
    regexEl.addEventListener('keydown', function (e) { if (e.key === 'Enter') runQuery(); });
    runQuery();
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true }, 200);
    }

    if (request.method === 'POST' && url.pathname === '/api/query') {
      return handleQuery(request);
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(HTML_PAGE, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...SECURITY_HEADERS
        }
      });
    }

    return jsonResponse({ error: 'Not Found' }, 404);
  }
};