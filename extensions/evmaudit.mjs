import { Type } from "@sinclair/typebox";

const EVMAUDIT_BASE = "https://an-jade-evmaudit.moonlightlabs.workers.dev";

async function postJson(path, payload) {
  const res = await fetch(`${EVMAUDIT_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  return { status: res.status, body: text };
}

export default function (pi) {
  pi.registerTool({
    name: "evmaudit_solidity",
    label: "EVMAudit Solidity Scanner",
    description: "Audit Solidity ERC-20/DAO source code for rug-pull backdoors, uncapped mint(), tx.origin, blacklist traps, and spot-balance double-voting via EVMAudit (art-33).",
    parameters: Type.Object({
      source: Type.String({ description: "Solidity source code to audit" }),
      contract_name: Type.Optional(Type.String({ description: "Optional contract name" })),
    }),
    async execute(_id, params) {
      const { status, body } = await postJson("/api/audit/solidity", params);
      return { content: [{ type: "text", text: `HTTP ${status}\n${body}` }] };
    },
  });

  pi.registerTool({
    name: "evmaudit_onchain",
    label: "EVMAudit On-Chain RPC Inspector",
    description: "Inspect a live EVM address/contract on base, base-sepolia, ethereum, or sepolia via EVMAudit (art-33) for bytecode rug-pull selectors, EIP-1967 proxy slot, owner(), and SHA-256 report_hash.",
    parameters: Type.Object({
      chain: Type.String({ description: "One of: base, base-sepolia, ethereum, sepolia" }),
      address: Type.String({ description: "0x-prefixed 40-hex EVM address" }),
    }),
    async execute(_id, params) {
      const { status, body } = await postJson("/api/audit/onchain", params);
      return { content: [{ type: "text", text: `HTTP ${status}\n${body}` }] };
    },
  });
}
