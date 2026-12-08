# payout-proof

Zero-knowledge proof that hidden transactions and mixed-tier fees sum to a public bank payout, using `secp256k1` Pedersen commitments and Schnorr-OR range proofs.

## What it proves
Without revealing any individual transaction amount, fee, or fee tier, a payment processor or merchant can prove to an auditor or counterparty that:
1. **Exact balance:** `sum(hidden_transactions) - sum(hidden_fees) == public_payout` to the cent.
2. **Non-negative amounts:** Every hidden amount and fee lies in `[0, 2^32)` (prevents negative/overflow wrap-around attacks).
3. **Contract fee-rate compliance:**
   - **Single-tier:** Every hidden fee matches a published rate `(bps, fixed_cents)` within ±0.5 cent rounding (`|10000*f - bps*v - 10000*fixed| <= 5000`).
   - **Multi-tier (OR-proof):** Every hidden `(amount, fee)` pair matches *at least one* tier on a published 2-tier rate card (e.g., `1.40% + €0.25` domestic vs. `2.90% + €0.25` international), without revealing which tier each transaction used.
4. **Batch authenticity & completeness:** An ECDSA-signed Merkle root over `(batch_id, n_txns, C_v_0..n-1, C_f_0..n-1, payout)` prevents omitting, fabricating, or swapping transactions in the settlement batch.

## Measured benchmarks (single CPU, `secp256k1`)
- **5-transaction single-tier payout (`140 bps + 25c`):** 172.1 KB JSON, ~137 ms prove / ~146 ms verify
- **5-transaction 2-tier mixed payout (`140 bps + 25c` or `290 bps + 25c`):** 225.1 KB JSON, ~183 ms prove / ~189 ms verify
- **Adversarial tests (6/6 rejected):**
  - 1-cent payout mismatch
  - Tampered commitment
  - Overflow / negative-value wrap-around mod `q`
  - +1 cent fee overcharge (with balanced payout sum)
  - -1 cent fee undercharge (with balanced payout sum)
  - Unauthorized fee tier (`200 bps + 25c`, with balanced payout sum)

## Quickstart
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python payout_proof.py
```

## Notes & limitations
- Uses standard `secp256k1` Pedersen commitments (`H` derived deterministically via hash-to-curve from `"ReconLab-Pedersen-H-v1"`) and CDS94 Fiat-Shamir Schnorr-OR proofs.
- Proof size is ~34–45 KB per `(txn, fee)` pair in JSON because it uses 32-bit + 14-bit bit-decomposition proofs for simplicity and zero trusted setup; production scale on large batches would swap in Bulletproofs + binary serialization.
- **The batch signer is simulated.** The demo generates its own random issuer key and signs its own Merkle root of commitments. No payment processor (Stripe, Adyen, etc.) signs commitments today, so authenticity and completeness hold only if you trust whoever holds that key. Binding to real processor data (for example via zkTLS attestation of the processor's API) is not implemented.
- **The bank payout is a public input**, not verified against a bank record.
- **Adversarial fee tests swap honest proofs onto bad numbers.** There is no test that attempts to forge a proof from scratch for a wrong fee; soundness rests on the standard math, not on these tests.
- Not a new cryptographic primitive, and not independently reviewed. Do not use in production.
