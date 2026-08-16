# ADR 0018: AI Agent Anonymous Payments & Micro-Billing SDK (`@zero-protocol/agent-pay`)

## Status
Accepted / Architecture Proposal

## Context & Motivation

Autonomous AI agents (executing via LLM frameworks, Model Context Protocol (MCP), LangChain, LlamaIndex, AutoGPT, ElizaOS, or custom agentic loops) require continuous internet egress to fetch external knowledge, scrape web resources, query third-party APIs, and execute decentralized transactions.

However, existing network and payment primitives present three fundamental architectural blockers for AI agents:

1. **The Identity & Geolocation Profiling Trap**: AI agents making high-volume API requests from datacenter IPs are systematically rate-limited, CAPTCHA-blocked, or fingerprinted. If an agent routes traffic through a traditional single-hop VPN or proxy, the proxy operator observes every search query, target endpoint, and agent activity pattern.
2. **The Payment Linkability Conflict**: Commercial proxy and VPN providers require persistent API keys, credit cards, or KYC-linked billing accounts. A persistent billing key links all autonomous queries across disparate domains to a single human developer or corporate entity, destroying operational privacy.
3. **Lack of Autonomous Agent Payment Primitives**: AI agents cannot solve interactive CAPTCHAs, enter 3D-Secure SMS codes, or manually approve monthly subscription invoices. They require automated, programmatic, non-interactive micro-settlement mechanisms with cryptographically blinded authentication.

Zero Protocol v3.0 introduces an NPM package ecosystem—`@zero-protocol/agent-pay` (with `@zero-protocol/sdk`)—enabling AI agents to autonomously purchase, unblind, store, and redeem anonymous access credentials over Zero Protocol circuits.

---

## 1. Architectural Overview & Workflow

The SDK bridges AI Agent runtime frameworks with the Zero Protocol Privacy Network and Blind Token Issuers:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                   AI AGENT RUNTIME                                     │
│  (LangChain · LlamaIndex · MCP Tool · ElizaOS · AutoGPT · Custom TypeScript Agent)     │
└───────────────────────────────────────────┬────────────────────────────────────────────┘
                                            │ Egress Request (fetch / axios / SOCKS5)
                                            ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        @zero-protocol/agent-pay (NPM Package)                          │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 1. Token Vault & Blind RSA Manager (RFC 9474 Client Implementation)                   │
│    • Tracks available unblinded token pool (Target: ≥ 50 tokens)                       │
│    • Automatic background replenishment when balance drops below threshold             │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 2. Payment Settlement Adapters (Non-Interactive Micro-Settlement)                     │
│    • Lightning Network / L402 (HTTP 402 Payment Required)                              │
│    • L2 Crypto Escrow (USDC / ERC-20 via Smart Account / EIP-4337 Session Keys)        │
│    • Pre-funded Developer API Secret / Stripe Machine-to-Machine Credits               │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 3. SOCKS5 / HTTP Proxy Dispatcher & Circuit Manager                                    │
│    • Injects unblinded `(x, s)` tokens into Link Handshakes with Entry Guards          │
│    • Manages multi-hop circuits (L1 Fast, L2 Standard, L3 Selective Mix)               │
└───────────────────────┬────────────────────────────────────────┬───────────────────────┘
                        │ 1. Blind Payment / Token Issuance      │ 2. Unblinded Circuit
                        ▼ (Off-Path / HTTPS)                     ▼ Connection (Onion Wire)
┌───────────────────────────────────────────────┐  ┌─────────────────────────────────────┐
│             Token Issuer Service              │  │      Zero Protocol Guard Node       │
│  • Verifies micro-payment (Lightning/L2/API)  │  │  • Offline Double-Spend Check (LRU) │
│  • Signs blinded token (Blind RSA-2048)       │  │  • Verifies RSA Signature (s^e ≡ x) │
│  • ZERO KNOWLEDGE of client IP or target      │  │  • Zero knowledge of paying user    │
└───────────────────────────────────────────────┘  └─────────────────────────────────────┘
```

---

## 2. Cryptographic Protocol & Blinding Mechanics

The SDK adheres strictly to **ADR 0015 (RFC 9474 Blind RSA-2048)**:

### 2.1 Token Lifecycle

1. **Blinding (Agent Local)**:
   - The SDK generates random token nonce $\text{Nonce} \in_R \{0,1\}^{128}$ and message $x = \text{Hash}(\text{"ZP3_TOKEN"} \parallel \text{EpochID} \parallel \text{TierClass} \parallel \text{Nonce})$.
   - The SDK selects random blinding secret $r \in \mathbb{Z}_N^*$.
   - Computes blinded message: $x_{\text{blind}} = x \cdot r^e \pmod N$.

2. **Autonomous Settlement & Blind Signing**:
   - The Agent initiates an HTTP request to the Token Issuer API (`POST /v3/tokens/issue`).
   - If the endpoint returns `402 Payment Required` (L402 standard), the SDK's settlement adapter executes a micro-payment (e.g. paying a Lightning bolt11 invoice or signing a sub-cent L2 transfer).
   - Upon payment verification, the Issuer computes the blind signature: $s_{\text{blind}} = (x_{\text{blind}})^d \pmod N$.
   - The Issuer returns $s_{\text{blind}}$ without ever seeing $x$ or knowing the Agent's future network requests.

3. **Unblinding & Local Vaulting**:
   - The SDK unblinds the signature: $s = s_{\text{blind}} \cdot r^{-1} \pmod N$.
   - Verifies mathematical validity: $s^e \equiv x \pmod N$.
   - Stores the verified pair $(x, s)$ in the Agent's in-memory / encrypted token vault.

4. **Zero-Knowledge Circuit Redemption**:
   - When routing traffic, the SDK presents $(x, s)$ to the Zero Protocol Guard.
   - The Guard verifies the signature offline using the Issuer's public key $(N, e)$.
   - Neither the Guard nor the Issuer can correlate the token redemption with the original payment transaction.

---

## 3. Package Architecture & Module Layout

The NPM package will be published under the `@zero-protocol` scope:

```
@zero-protocol/agent-pay
├── src/
│   ├── index.ts                  # Public API exports
│   ├── vault/
│   │   ├── token-vault.ts        # In-memory & encrypted file token storage
│   │   ├── blind-rsa.ts          # RFC 9474 blinding, unblinding & validation
│   │   └── types.ts              # Token & epoch type definitions
│   ├── payment/
│   │   ├── adapter-interface.ts  # IPaymentAdapter definition
│   │   ├── lightning-adapter.ts  # L402 / Lightning Network micro-settlement
│   │   ├── crypto-l2-adapter.ts  # EVM / Solana / Base L2 micro-transactions
│   │   └── api-key-adapter.ts    # Developer pre-funded credit balance
│   ├── client/
│   │   ├── zero-agent.ts         # Main high-level ZeroAgent client
│   │   ├── dispatcher.ts         # Undici / Fetch HTTP agent with SOCKS5 bridge
│   │   └── circuit-manager.ts    # IPC link to local Zero daemon or remote guard
│   ├── integrations/
│   │   ├── mcp-server.ts         # Model Context Protocol tool definitions
│   │   ├── langchain.ts          # LangChain custom Tool & Callback
│   │   ├── llamaindex.ts         # LlamaIndex BaseTool integration
│   │   └── elizaos.ts            # ElizaOS plugin action & provider
│   └── errors.ts                 # Domain-specific typed exceptions
├── test/
│   ├── blind-rsa.test.ts         # Cryptographic vector tests
│   ├── vault.test.ts             # Replenishment & concurrency tests
│   └── payment.test.ts           # Mock payment & L402 negotiation tests
├── package.json
├── tsconfig.json
└── README.md
```

---

## 4. TypeScript Public API Specification

### 4.1 ZeroAgent Client Initialization

```typescript
import { ZeroAgent, LightningPaymentAdapter } from '@zero-protocol/agent-pay';

// Initialize autonomous agent with Lightning micro-billing
const agent = new ZeroAgent({
  privacyLevel: 3, // L3 Selective Mix (4-hop with Poisson mixing)
  vault: {
    minTokens: 20,           // Trigger background replenishment at 20 tokens
    refillBatchSize: 50,     // Purchase 50 tokens per refill batch
    storage: 'encrypted-file', // '~/.zero_agent/vault.enc'
    passphrase: process.env.ZERO_VAULT_PASSPHRASE,
  },
  payment: new LightningPaymentAdapter({
    lnNodeUrl: process.env.LN_NODE_URL,
    macaroon: process.env.LN_MACAROON,
    maxBudgetSats: 5000,     // Total spending cap for the agent session
  }),
});

// Start background vault manager
await agent.start();
```

### 4.2 Drop-in HTTP Client (`fetch` and `axios`)

```typescript
// Standard Fetch Wrapper with automatic Zero Protocol circuit routing & token spend
const response = await agent.fetch('https://api.openai.com/v1/chat/completions', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ model: 'gpt-4o', messages: [{ role: 'user', content: 'Hello' }] }),
});

const data = await response.json();
```

### 4.3 Model Context Protocol (MCP) Server Tool

The package exports a native MCP tool for Anthropic Claude Desktop, Cursor, and custom MCP clients:

```typescript
import { createZeroMcpServer } from '@zero-protocol/agent-pay/mcp';

const mcpServer = createZeroMcpServer({
  agent,
  capabilities: ['anonymous_web_fetch', 'check_privacy_status', 'check_token_balance'],
});

// Run MCP standard stdio transport
await mcpServer.listen();
```

### 4.4 LangChain & LlamaIndex Integrations

```typescript
import { ZeroPrivacyTool } from '@zero-protocol/agent-pay/langchain';
import { AgentExecutor, createOpenAIToolsAgent } from 'langchain/agents';

// Expose Zero Privacy Network as a LangChain tool
const privacyTool = new ZeroPrivacyTool({ agent });

const tools = [privacyTool];
// Agent can now autonomously make privacy-preserving network calls
```

---

## 5. Security & Privacy Invariants

1. **Zero Linkability Between Agent Identity & Network Traffic**:
   - The token issuer knows *only* that a payment was made by agent $A$.
   - The Zero Protocol Guard knows *only* that a valid token was presented.
   - Mathematically impossible under the RSA-2048 discrete root assumption for the Issuer and Guard to link payment to traffic even in full collusion.
2. **Local Cryptographic Storage**:
   - Token nonces and blinding scalars are encrypted in memory or on disk via AES-256-GCM / Argon2id.
3. **Strict Spending Caps**:
   - The SDK enforces hard limits on token purchase frequency (`maxSpendPerHour`, `maxBudgetTotal`) to prevent infinite spending loops by runaway autonomous agents.
4. **Offline Double-Spend Defense Compliance**:
   - Tokens use monotonic 30-day epochs matching Guard Bloom filter expirations.

---

## 6. Implementation Plan & Delivery Milestones

| Phase | Milestone | Deliverables | Target Date |
| :--- | :--- | :--- | :--- |
| **Phase 1** | **Core Crypto & Vault** | RFC 9474 Blind RSA implementation, Vault state machine, Jest test vectors | Week 1–2 |
| **Phase 2** | **Payment Adapters** | Lightning L402 handler, Base/EVM micro-payment adapter, Pre-funded API client | Week 3 |
| **Phase 3** | **Network Dispatcher** | SOCKS5 & daemon IPC client, Undici custom dispatcher, automatic circuit renewal | Week 4 |
| **Phase 4** | **Agent Framework SDKs** | MCP Server tool, LangChain Tool, LlamaIndex BaseTool, ElizaOS plugin | Week 5 |
| **Phase 5** | **Public NPM Release** | `@zero-protocol/agent-pay` v1.0.0 publication, TypeScript documentation, sample agents | Week 6 |

---

## 7. Consequences & Impact

- **Positive**: Enables AI agents to act as first-class, autonomous, privacy-preserving economic participants on the Zero Protocol network.
- **Positive**: Replaces fragile, centralized proxy API keys with decentralized, mathematically unbiasable blind credentials.
- **Neutral**: Requires Token Issuer service to expose a standard L402 / HTTP micro-payment endpoint.
