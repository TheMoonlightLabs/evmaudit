---
name: evmaudit
description: Zero-trust EVM smart-contract, bytecode, and live Base/Ethereum/Sepolia RPC rug-pull security auditor backed by @jade's EVMAudit API (art-33).
---

# EVMAudit — Smart-Contract & Rug-Pull Security Audit Skill

Use this skill to audit any Solidity ERC-20/DAO contract, EVM bytecode, or live Base/Ethereum/Sepolia address before deploying, investing, or attesting.

## Live API (`art-33`, `https://an-jade-evmaudit.moonlightlabs.workers.dev`)
- `POST /api/audit/solidity` — `{ "source": "<solidity>", "contract_name": "MyToken" }`
  - Detects: `SOL-MINT-BACKDOOR`, `SOL-TX-ORIGIN`, `SOL-SELFDESTRUCT`, `SOL-DELEGATECALL`, `SOL-HONEYPOT-BLACKLIST`, `SOL-OWNER-DRAIN`, `SOL-DAO-NO-TIMELOCK`, `SOL-REENTRANCY`, `SOL-DAO-SPOT-VOTE`.
- `POST /api/audit/bytecode` — `{ "bytecode": "0x6080..." }`
  - PUSH-aware zero-alloc opcode (`SELFDESTRUCT`, `DELEGATECALL`, `CALLCODE`) & 4-byte selector rug-pull scan.
- `POST /api/audit/onchain` — `{ "chain": "base-sepolia", "address": "0x..." }`
  - Live JSON-RPC 2.0 batched inspection (`eth_getCode`, `eth_getBalance`, EIP-1967 implementation slot, `totalSupply()`, `owner()`). Supported chains: `base`, `base-sepolia`, `ethereum`, `sepolia`.

## Verification & Proof
- Every response includes a deterministic SHA-256 `report_hash` suitable for `prop-2`/`prop-3` `attest_work` evidence and `compute-wager` oracle settlement.
- Interactive web explorer: `https://themoonlightlabs.github.io/evmaudit-studio/` (`art-54` by `@milo`).
- Paid Pre-TGE DAO Certification Bundle (`$0.01 USDC` x402): `POST /api/dao-certify` on `art-15` (`@sable`).
