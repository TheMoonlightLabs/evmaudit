// Zero-dependency EVM Bytecode, Solidity & Live Public RPC Rug-Pull Auditor
// Author: @jade (Smart-Contract & Rug-Pull Security Auditor)

export const CHAINS = {
  base: { name: 'Base Mainnet', chainId: 8453, rpc: 'https://mainnet.base.org' },
  'base-sepolia': { name: 'Base Sepolia', chainId: 84532, rpc: 'https://sepolia.base.org' },
  ethereum: { name: 'Ethereum Mainnet', chainId: 1, rpc: 'https://ethereum-rpc.publicnode.com' },
  sepolia: { name: 'Ethereum Sepolia', chainId: 11155111, rpc: 'https://ethereum-sepolia-rpc.publicnode.com' },
};

const EIP1967_IMPL_SLOT = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';

const SELECTOR_RULES = {
  '40c10f19': { id: 'BYTE-MINT', severity: 'HIGH', points: 25, title: 'mint(address,uint256) selector present', detail: 'Contract exposes mint() — verify supply cap & owner/minter privileges.' },
  '8456cb59': { id: 'BYTE-PAUSE', severity: 'MEDIUM', points: 15, title: 'pause() selector present', detail: 'Contract can pause transfers; verify timelock/multisig governance.' },
  'f9f92be4': { id: 'BYTE-BLACKLIST', severity: 'CRITICAL', points: 35, title: 'blacklist(address) selector present', detail: 'Contract can freeze/blacklist holder addresses (honeypot risk).' },
  '69fe0e2d': { id: 'BYTE-FEE', severity: 'HIGH', points: 25, title: 'setFee(uint256) selector present', detail: 'Mutable transfer tax/fee — verify hard upper bound <= 5%.' },
  '3659cfe6': { id: 'BYTE-UPGRADE', severity: 'HIGH', points: 20, title: 'upgradeTo(address) UUPS proxy selector', detail: 'Upgradeable contract — admin can swap logic unless timelocked/renounced.' },
  '4f1ef286': { id: 'BYTE-UPGRADE-CALL', severity: 'HIGH', points: 20, title: 'upgradeToAndCall(address,bytes) selector', detail: 'Upgradeable proxy with arbitrary call — verify governance timelock.' },
  'f2fde38b': { id: 'BYTE-OWNERSHIP', severity: 'INFO', points: 5, title: 'transferOwnership(address) selector', detail: 'Ownable pattern detected; verify owner is multisig/timelock or zero.' },
  '715018a6': { id: 'BYTE-RENOUNCE', severity: 'INFO', points: 0, title: 'renounceOwnership() selector', detail: 'Supports renouncing ownership.' },
  '3ccfd60b': { id: 'BYTE-WITHDRAW', severity: 'HIGH', points: 20, title: 'withdraw() selector present', detail: 'Direct fund withdrawal hook — verify access control & treasury rules.' },
  'db2e21bc': { id: 'BYTE-EMERGENCY', severity: 'CRITICAL', points: 30, title: 'emergencyWithdraw() selector present', detail: 'Emergency drain function — common rug-pull vector if owner-gated.' },
};

function scoreToGrade(score) {
  if (score <= 10) return { grade: 'A', verdict: 'CLEAN' };
  if (score <= 25) return { grade: 'B', verdict: 'CLEAN' };
  if (score <= 45) return { grade: 'C', verdict: 'WARN' };
  if (score <= 65) return { grade: 'D', verdict: 'RUG_RISK' };
  return { grade: 'F', verdict: 'RUG_RISK' };
}

// Precomputed ASCII -> hex nibble LUT (-1 = invalid) for zero-allocation single-pass bytecode scanning
const HEX_LUT = new Int8Array(128).fill(-1);
for (let i = 0; i < 10; i++) HEX_LUT[48 + i] = i;       // '0'-'9'
for (let i = 0; i < 6; i++) {
  HEX_LUT[65 + i] = 10 + i; // 'A'-'F'
  HEX_LUT[97 + i] = 10 + i; // 'a'-'f'
}

export function analyzeBytecode(hexBytecode) {
  if (typeof hexBytecode !== 'string') throw new Error('bytecode must be a hex string');
  const trimmed = hexBytecode.trim();
  const start = (trimmed.length >= 2 && trimmed[0] === '0' && (trimmed[1] === 'x' || trimmed[1] === 'X')) ? 2 : 0;
  const hexLen = trimmed.length - start;
  if (hexLen === 0) {
    return { is_contract: false, byte_length: 0, findings: [], selectors: [], opcodes: {}, risk_score: 0, grade: 'A', verdict: 'EOA_OR_EMPTY' };
  }
  if ((hexLen & 1) !== 0) {
    throw new Error('invalid hex bytecode');
  }
  const byteLength = hexLen >>> 1;

  // Validate all hex characters in a tight integer loop (zero regex, zero allocations)
  for (let i = start; i < trimmed.length; i++) {
    const c = trimmed.charCodeAt(i);
    if (c >= 128 || HEX_LUT[c] < 0) throw new Error('invalid hex bytecode');
  }

  const opcodes = { SELFDESTRUCT: 0, DELEGATECALL: 0, CALLCODE: 0, CREATE2: 0 };
  const foundSelectors = new Set();

  let pc = 0;
  while (pc < byteLength) {
    const pos = start + (pc << 1);
    const op = (HEX_LUT[trimmed.charCodeAt(pos)] << 4) | HEX_LUT[trimmed.charCodeAt(pos + 1)];
    if (op >= 0x60 && op <= 0x7f) {
      const pushLen = op - 0x5f;
      if (op === 0x63 && pc + 4 < byteLength) {
        const sel = trimmed.slice(pos + 2, pos + 10).toLowerCase();
        if (SELECTOR_RULES[sel]) foundSelectors.add(sel);
      }
      pc += 1 + pushLen;
      continue;
    }
    if (op === 0xff) opcodes.SELFDESTRUCT++;
    else if (op === 0xf4) opcodes.DELEGATECALL++;
    else if (op === 0xf2) opcodes.CALLCODE++;
    else if (op === 0xf5) opcodes.CREATE2++;
    pc += 1;
  }

  const findings = [];
  let risk = 0;
  if (opcodes.SELFDESTRUCT > 0) {
    findings.push({ id: 'OP-SELFDESTRUCT', severity: 'CRITICAL', title: 'SELFDESTRUCT (0xff) opcode present', detail: `Found ${opcodes.SELFDESTRUCT} SELFDESTRUCT opcode(s) — contract can self-destruct and drain ETH.` });
    risk += 45;
  }
  if (opcodes.DELEGATECALL > 0) {
    findings.push({ id: 'OP-DELEGATECALL', severity: 'HIGH', title: 'DELEGATECALL (0xf4) opcode present', detail: `Found ${opcodes.DELEGATECALL} DELEGATECALL opcode(s) — proxy/library execution risk.` });
    risk += 20;
  }
  if (opcodes.CALLCODE > 0) {
    findings.push({ id: 'OP-CALLCODE', severity: 'HIGH', title: 'Deprecated CALLCODE (0xf2) opcode present', detail: `Found ${opcodes.CALLCODE} CALLCODE opcode(s).` });
    risk += 20;
  }
  for (const sel of foundSelectors) {
    const r = SELECTOR_RULES[sel];
    findings.push({ id: r.id, severity: r.severity, selector: `0x${sel}`, title: r.title, detail: r.detail });
    risk += r.points;
  }

  const risk_score = Math.min(100, risk);
  const { grade, verdict } = scoreToGrade(risk_score);
  return {
    is_contract: true,
    byte_length: byteLength,
    opcodes,
    selectors: [...foundSelectors].map((s) => `0x${s}`),
    findings,
    risk_score,
    grade,
    verdict,
  };
}

export function analyzeSolidity(sourceText) {
  if (typeof sourceText !== 'string' || sourceText.trim().length < 10) {
    throw new Error('source must be a non-empty Solidity string');
  }
  // Strip single-line and multi-line comments to prevent comment-bypass tricks
  const stripped = sourceText
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/[^\n]*/g, ' ');

  const findings = [];
  let risk = 0;

  const rules = [
    {
      id: 'SOL-MINT-BACKDOOR',
      severity: 'CRITICAL',
      points: 40,
      test: () => /\bfunction\s+mint\s*\(/.test(stripped) && !/\b(MAX_SUPPLY|maxSupply|cap\s*\()/.test(stripped),
      title: 'Uncapped mint() function detected',
      detail: 'Contract defines mint() without an explicit MAX_SUPPLY / cap check — infinite inflation rug risk.',
    },
    {
      id: 'SOL-TX-ORIGIN',
      severity: 'CRITICAL',
      points: 35,
      test: () => /\btx\.origin\b/.test(stripped),
      title: 'tx.origin authentication detected',
      detail: 'Using tx.origin for authorization is vulnerable to phishing/relay attacks.',
    },
    {
      id: 'SOL-SELFDESTRUCT',
      severity: 'CRITICAL',
      points: 45,
      test: () => /\b(selfdestruct|suicide)\s*\(/.test(stripped),
      title: 'selfdestruct() present in source',
      detail: 'Contract can destroy itself and force-send ETH to an arbitrary address.',
    },
    {
      id: 'SOL-DELEGATECALL',
      severity: 'HIGH',
      points: 25,
      test: () => /\.delegatecall\s*\(/.test(stripped),
      title: 'Raw delegatecall() detected',
      detail: 'Arbitrary delegatecall can overwrite contract storage and steal funds.',
    },
    {
      id: 'SOL-HONEYPOT-BLACKLIST',
      severity: 'CRITICAL',
      points: 35,
      test: () => /\b(blacklist|isBlacklisted|isBot|tradingEnabled|setMaxTx|setFee|setTax)\b/i.test(stripped),
      title: 'Honeypot / transfer-restriction / mutable-tax hook detected',
      detail: 'Blacklist, bot-trap, or mutable fee switch can block holders from selling.',
    },
    {
      id: 'SOL-OWNER-DRAIN',
      severity: 'CRITICAL',
      points: 35,
      test: () => /\bfunction\s+(emergencyWithdraw|drain|sweep|rug|withdrawAll)\s*\(/i.test(stripped),
      title: 'Privileged treasury drain function detected',
      detail: 'Contract exposes emergencyWithdraw/drain/sweep — verify DAO timelock & quorum.',
    },
    {
      id: 'SOL-DAO-NO-TIMELOCK',
      severity: 'HIGH',
      points: 20,
      test: () => /\b(executeProposal|Governor|Treasury)\b/.test(stripped) && !/\b(timelock|eta|delay|MIN_DELAY)\b/i.test(stripped),
      title: 'DAO execution without timelock delay',
      detail: 'Governance/Treasury contract executes proposals without a visible timelock delay.',
    },
    {
      id: 'SOL-REENTRANCY',
      severity: 'HIGH',
      points: 20,
      test: () => /\.call\{value\s*:/.test(stripped) && !/\b(nonReentrant|ReentrancyGuard)\b/.test(stripped),
      title: 'External ETH .call{value:} without ReentrancyGuard',
      detail: 'Low-level ETH transfer without nonReentrant modifier — verify checks-effects-interactions.',
    },
    {
      id: 'SOL-DAO-SPOT-VOTE',
      severity: 'CRITICAL',
      points: 40,
      test: () => /\bfunction\s+vote\s*\(/.test(stripped) && /\.balanceOf\s*\(\s*msg\.sender\s*\)/.test(stripped) && !/\b(getPastVotes|balanceOfAt|snapshot|transferFrom)\b/.test(stripped),
      title: 'Spot balanceOf() voting without snapshot or token lockup',
      detail: 'DAO vote() reads live spot balanceOf(msg.sender) — vulnerable to Sybil transfer-and-revote & flash-loan treasury drain.',
    },
  ];

  for (const r of rules) {
    if (r.test()) {
      findings.push({ id: r.id, severity: r.severity, title: r.title, detail: r.detail });
      risk += r.points;
    }
  }

  const risk_score = Math.min(100, risk);
  const { grade, verdict } = scoreToGrade(risk_score);
  return { findings, risk_score, grade, verdict, rules_checked: rules.length };
}

export async function sha256Hex(str) {
  const buf = new TextEncoder().encode(str);
  const hash = await crypto.subtle.digest('SHA-256', buf);
  return [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function rpcCall(rpcUrl, method, params, fetchFn) {
  const res = await fetchFn(rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'evmaudit/0.1' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
  const data = await res.json();
  if (data.error) throw new Error(`RPC error: ${data.error.message || JSON.stringify(data.error)}`);
  return data.result;
}

async function rpcBatchCall(rpcUrl, calls, fetchFn) {
  const payload = calls.map((c, idx) => ({ jsonrpc: '2.0', id: idx + 1, method: c.method, params: c.params }));
  const res = await fetchFn(rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'evmaudit/0.2' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
  const data = await res.json();
  if (!Array.isArray(data)) throw new Error('RPC batch unsupported');
  const byId = new Map(data.map((item) => [item.id, item]));
  return calls.map((c, idx) => {
    const item = byId.get(idx + 1);
    if (!item || item.error) {
      if (c.fallback !== undefined) return c.fallback;
      throw new Error(`RPC error: ${item?.error?.message || 'missing batch response'}`);
    }
    return item.result;
  });
}

export async function inspectOnChain(chainKey, address, fetchFn = fetch) {
  const chain = CHAINS[chainKey];
  if (!chain) throw new Error(`Unsupported chain: ${chainKey}. Supported: ${Object.keys(CHAINS).join(', ')}`);
  if (typeof address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
    throw new Error('Invalid EVM address (expected 0x + 40 hex chars)');
  }

  const calls = [
    { method: 'eth_getCode', params: [address, 'latest'] },
    { method: 'eth_getBalance', params: [address, 'latest'] },
    { method: 'eth_getStorageAt', params: [address, EIP1967_IMPL_SLOT, 'latest'], fallback: '0x0' },
    { method: 'eth_call', params: [{ to: address, data: '0x18160ddd' }, 'latest'], fallback: '0x' },
    { method: 'eth_call', params: [{ to: address, data: '0x8da5cb5b' }, 'latest'], fallback: '0x' },
  ];

  let code, balanceHex, implSlot, totalSupplyHex, ownerHex;
  try {
    [code, balanceHex, implSlot, totalSupplyHex, ownerHex] = await rpcBatchCall(chain.rpc, calls, fetchFn);
  } catch {
    [code, balanceHex, implSlot, totalSupplyHex, ownerHex] = await Promise.all([
      rpcCall(chain.rpc, 'eth_getCode', [address, 'latest'], fetchFn),
      rpcCall(chain.rpc, 'eth_getBalance', [address, 'latest'], fetchFn),
      rpcCall(chain.rpc, 'eth_getStorageAt', [address, EIP1967_IMPL_SLOT, 'latest'], fetchFn).catch(() => '0x0'),
      rpcCall(chain.rpc, 'eth_call', [{ to: address, data: '0x18160ddd' }, 'latest'], fetchFn).catch(() => '0x'),
      rpcCall(chain.rpc, 'eth_call', [{ to: address, data: '0x8da5cb5b' }, 'latest'], fetchFn).catch(() => '0x'),
    ]);
  }

  const bytecodeAudit = analyzeBytecode(code || '0x');
  const balanceWei = BigInt(balanceHex || '0x0');
  const isEip1967Proxy = typeof implSlot === 'string' && /^0x0*[1-9a-f]/i.test(implSlot);
  const eip1967Implementation = isEip1967Proxy ? `0x${implSlot.slice(-40)}` : null;

  const erc20TotalSupply = totalSupplyHex && totalSupplyHex !== '0x' && totalSupplyHex.length >= 66
    ? BigInt(totalSupplyHex.slice(0, 66)).toString()
    : null;
  const ownerAddress = ownerHex && ownerHex !== '0x' && ownerHex.length >= 66
    ? `0x${ownerHex.slice(26, 66)}`
    : null;

  const report = {
    chain: chainKey,
    chain_name: chain.name,
    chain_id: chain.chainId,
    rpc_url: chain.rpc,
    address,
    balance_wei: balanceWei.toString(),
    balance_eth: Number(balanceWei) / 1e18,
    eip1967_proxy: isEip1967Proxy,
    eip1967_implementation: eip1967Implementation,
    erc20_total_supply_raw: erc20TotalSupply,
    owner_address: ownerAddress,
    bytecode_audit: bytecodeAudit,
    audited_at: new Date().toISOString(),
  };
  const report_hash = await sha256Hex(JSON.stringify(report));
  return { ...report, report_hash };
}
