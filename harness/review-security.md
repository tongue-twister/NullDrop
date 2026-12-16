# Review — Security review of any phase

## Task: Security review — <phase name>

### Context
- Code under review: <paths>
- Normative docs: docs/THREAT_MODEL.md, docs/FORMAT.md, docs/API.md
- Adversaries: A1 passive network, A2 malicious relay, A3 global passive
  observer (traffic correlation acknowledged, not solved).

### Instruction
Produce findings ordered by severity (critical / high / medium / low).
For each: file, line, what is wrong, smallest fix. Check specifically:
1. Key material never leaves the fragment or client memory.
2. Relay logs contain no content, key, or raw drop ID.
3. Nonce construction: prefix freshness, index monotonicity, final flag,
   rejection of reorder / truncate / extend / duplicate.
4. Claim state machine cannot be raced to double download.
5. Grace-period deletion actually removes bytes from disk.
6. Rate-limit and PoW cannot be bypassed via chunk-level requests.
7. Padding does not leak plaintext length beyond the PURB bucket.

### Constraints
- Do not modify code. Report only.
- If a finding is out of scope for MVP, say so and reference its phase.

### Output
A markdown table of findings, then one of: SHIP / SHIP WITH FIXES /
DO NOT SHIP, with a one-paragraph justification.
