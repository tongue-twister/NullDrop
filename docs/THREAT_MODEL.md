# NullDrop — Threat Model (normative)

> Boundary file: do not modify without human approval (see AGENTS.md).

## 1. Adversaries
- **A1 — Passive network observer.** Sees ciphertext and traffic shape. Mitigation: E2EE, padding, optional Tor.
- **A2 — Malicious or compromised relay.** Sees stored ciphertext, drop IDs, sizes, timestamps, claim counts, and peer addresses. Mitigation: key lives in URL fragment only, blind storage, deletion after claim. Deletion is unlink-based; SSD wear-leveling and copy-on-write filesystem remnants are outside the relay's threat model boundary (A2 does not cover physical media recovery).
- **A3 — Global passive observer.** Can correlate traffic at both endpoints. Mitigation: Tor raises the cost. **This is acknowledged, not solved.** Say so in every UI and doc.

## 2. What the relay may see
Drop ID (random), approximate file size (after padding), upload and download timestamps, claim count, peer address or Tor exit node.

## 3. What the relay must never see
File content, file name, encryption key, sender identity, receiver identity, plaintext length beyond the padding bucket.

## 4. Out of scope for MVP
Tor transport, post-quantum crypto, mobile apps, group transfers, payments. All of these are phase 05+.
