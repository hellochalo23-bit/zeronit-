# Upstream timingSafeEqual fixtures

Inert text extracts from `stripe/stripe-node` (`src/platform/NodePlatformFunctions.ts`, `secureCompare`) used as regression fixtures for Node `crypto.timingSafeEqual` unguarded buffer-length mismatch crashes (`learned-timing-unsafe-secret-typescript`):

- `stripe_parent.txt`: revision `6237106099542b8e0a3b52ef78308b3f678e93a6` (issue #2928, MIT License — see `LICENSE-stripe-node.txt`).
- `stripe_repair.txt`: revision `33ec2039bf6fa5e4cb9598c0d97f6fb76f05cfb1` (MIT License — see `LICENSE-stripe-node.txt`).

All fixture bytes are LF-normalized and verified against `manifest.json`.
