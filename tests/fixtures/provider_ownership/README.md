# Test-only provider bytes

The `.txt` files preserve exact bytes from SRI-verified npm yazl3.3.1 and
buffer-crc32 1.0.0. Tests copy only the runtime entries/metadata into temporary
`node_modules` directories. They are inert fixture data in this repository,
not production dependencies. No installation/lifecycle scripts run.

Upstream provenance: npm yazl3.3.1 tarball, gitHead
20584c378c654fc5b5ad141697ec539d7cb27c9e; buffer-crc32 1.0.0 tarball.
Both are MIT; original notices are in yazl-LICENSE.txt/crc-LICENSE.txt.
Original paths and SHA256s are in manifest.json. Keep bytes unchanged:
the production detector deliberately refuses a different implementation.
