# NullDrop — Goals and Success Criteria (MVP)

## Primary goal
A sender can transfer a 50 MB file to a receiver through the relay,
with the relay never able to read the file or identify either party,
and the file is unrecoverable from the relay after one successful claim.

## Measurable success criteria
- [ ] 50 MB encrypted + uploaded over localhost in < 15 s.
- [ ] 50 MB downloaded + decrypted in < 15 s.
- [ ] Relay database contains zero plaintext bytes after upload.
- [ ] Second claim attempt after grace period returns 410 Gone.
- [ ] Truncated, reordered, extended, and final-flag-flipped streams
      all fail authentication with distinct error codes.
- [ ] cargo test --workspace passes, coverage >= 80% on crypto and relay.

## Explicit non-goals for the MVP
No Tor. No PQ crypto. No mobile app. No payments. No group files.
