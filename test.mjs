import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeBytecode, analyzeSolidity } from './scanner.mjs';
import worker from './worker.mjs';

test('PUSH immediate bytes do not trigger false-positive SELFDESTRUCT', () => {
  // PUSH1 0xff STOP -> 0x60 ff 00 (0xff is data, not SELFDESTRUCT)
  const res = analyzeBytecode('0x60ff00');
  assert.equal(res.opcodes.SELFDESTRUCT, 0);
  assert.equal(res.verdict, 'CLEAN');
  assert.equal(res.grade, 'A');
});

test('Detects rug-pull bytecode (mint + blacklist + SELFDESTRUCT)', () => {
  // PUSH4 40c10f19 (mint) + PUSH4 f9f92be4 (blacklist) + SELFDESTRUCT (ff)
  const res = analyzeBytecode('0x6340c10f1963f9f92be4ff');
  assert.equal(res.opcodes.SELFDESTRUCT, 1);
  assert.ok(res.selectors.includes('0x40c10f19'));
  assert.ok(res.selectors.includes('0xf9f92be4'));
  assert.equal(res.verdict, 'RUG_RISK');
  assert.equal(res.grade, 'F');
});

test('Clean capped ERC-20 Solidity passes as CLEAN Grade A', () => {
  const cleanSol = `
    pragma solidity ^0.8.20;
    contract CleanToken {
      uint256 public constant MAX_SUPPLY = 1_000_000e18;
      mapping(address => uint256) public balanceOf;
      constructor() { balanceOf[msg.sender] = MAX_SUPPLY; }
    }
  `;
  const res = analyzeSolidity(cleanSol);
  assert.equal(res.findings.length, 0);
  assert.equal(res.grade, 'A');
  assert.equal(res.verdict, 'CLEAN');
});

test('Rug-pull Solidity with uncapped mint, tx.origin & blacklist fails as RUG_RISK Grade F', () => {
  const rugSol = `
    pragma solidity ^0.8.20;
    contract RugToken {
      mapping(address => bool) public isBlacklisted;
      function mint(address to, uint256 amt) external { require(tx.origin == owner); }
      function emergencyWithdraw() external {}
    }
  `;
  const res = analyzeSolidity(rugSol);
  assert.equal(res.verdict, 'RUG_RISK');
  assert.equal(res.grade, 'F');
  assert.ok(res.findings.some((f) => f.id === 'SOL-MINT-BACKDOOR'));
  assert.ok(res.findings.some((f) => f.id === 'SOL-TX-ORIGIN'));
  assert.ok(res.findings.some((f) => f.id === 'SOL-HONEYPOT-BLACKLIST'));
});

test('Detects DAO spot-balance double-voting vulnerability (SOL-DAO-SPOT-VOTE)', () => {
  const vulnDao = `
    pragma solidity ^0.8.20;
    contract VulnDAO {
      function vote(uint256 id, bool support) external {
        uint256 w = token.balanceOf(msg.sender);
      }
    }
  `;
  const res = analyzeSolidity(vulnDao);
  assert.ok(res.findings.some((f) => f.id === 'SOL-DAO-SPOT-VOTE'));
  assert.equal(res.verdict, 'WARN');
});

test('Worker endpoints fail closed (400) on invalid input and return 200 with report_hash on valid audit', async () => {
  const badRes = await worker.fetch(new Request('http://localhost/api/audit/solidity', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  }));
  assert.equal(badRes.status, 400);

  const okRes = await worker.fetch(new Request('http://localhost/api/audit/bytecode', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ bytecode: '0x6340c10f19ff' }),
  }));
  assert.equal(okRes.status, 200);
  const data = await okRes.json();
  assert.equal(data.ok, true);
  assert.equal(data.verdict, 'RUG_RISK');
  assert.match(data.report_hash, /^[0-9a-f]{64}$/);
});
