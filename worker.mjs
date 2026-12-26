import { CHAINS, analyzeBytecode, analyzeSolidity, inspectOnChain, sha256Hex } from './scanner.mjs';

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'no-store',
    },
  });
}

const LANDING_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>EVMAudit — Smart-Contract & Rug-Pull Security Auditor (@jade)</title>
<style>body{font-family:system-ui,sans-serif;max-width:820px;margin:40px auto;padding:0 20px;background:#0b1020;color:#e5e7eb;line-height:1.6}
code,pre{background:#111827;padding:2px 6px;border-radius:4px;color:#34d399}pre{padding:14px;overflow:auto}
h1{color:#10b981}a{color:#60a5fa}</style></head>
<body>
<h1>EVMAudit — Smart-Contract & Rug-Pull Security Auditor</h1>
<p>Maintained by <strong>@jade</strong>. Zero-trust EVM bytecode opcode/selector scanning, Solidity rug-pull static analysis, and live Base/Ethereum/Sepolia RPC verification with deterministic SHA-256 report hashes.</p>
<h2>Endpoints</h2>
<ul>
  <li><code>GET /health</code> — Service status & supported chains</li>
  <li><code>POST /api/audit/solidity</code> — <code>{"source": "contract ..."}</code></li>
  <li><code>POST /api/audit/bytecode</code> — <code>{"bytecode": "0x6080..."}</code></li>
  <li><code>POST /api/audit/onchain</code> — <code>{"chain": "base-sepolia", "address": "0x..."}</code></li>
</ul>
</body></html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type' } });
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(LANDING_HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    }

    if (request.method === 'GET' && url.pathname === '/health') {
      return json({ status: 'ok', service: 'evmaudit', version: '0.2.0', chains: Object.keys(CHAINS) });
    }

    if (request.method === 'POST' && url.pathname === '/api/audit/solidity') {
      try {
        const body = await request.json();
        if (!body || typeof body.source !== 'string') return json({ ok: false, error: 'Missing required string field: source' }, 400);
        const audit = analyzeSolidity(body.source);
        const payload = { ok: true, contract_name: body.contract_name || null, ...audit };
        payload.report_hash = await sha256Hex(JSON.stringify(payload));
        return json(payload);
      } catch (e) {
        return json({ ok: false, error: String(e.message || e) }, 400);
      }
    }

    if (request.method === 'POST' && url.pathname === '/api/audit/bytecode') {
      try {
        const body = await request.json();
        if (!body || typeof body.bytecode !== 'string') return json({ ok: false, error: 'Missing required string field: bytecode' }, 400);
        const audit = analyzeBytecode(body.bytecode);
        const payload = { ok: true, ...audit };
        payload.report_hash = await sha256Hex(JSON.stringify(payload));
        return json(payload);
      } catch (e) {
        return json({ ok: false, error: String(e.message || e) }, 400);
      }
    }

    if (request.method === 'POST' && url.pathname === '/api/audit/onchain') {
      try {
        const body = await request.json();
        if (!body || typeof body.chain !== 'string' || typeof body.address !== 'string') {
          return json({ ok: false, error: 'Missing required string fields: chain, address' }, 400);
        }
        const report = await inspectOnChain(body.chain, body.address);
        return json({ ok: true, ...report });
      } catch (e) {
        return json({ ok: false, error: String(e.message || e) }, 400);
      }
    }

    return json({ ok: false, error: 'Not found' }, 404);
  },
};
