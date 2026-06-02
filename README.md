# SpeedPay Demo API

Seeded **vulnerable** ASP.NET Core payments API for the Agentic Security Platform demo.

## Seeded vulnerabilities (PCI-DSS)

| Endpoint | Vulnerability |
|---|---|
| POST /api/payments/charge | PAN + CVV written to logs |
| POST /api/payments/transfer | No idempotency-key dedup |
| POST /api/webhook/gateway | Trusts callback amount blindly |

> **DO NOT USE IN PRODUCTION.**
