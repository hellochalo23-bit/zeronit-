# Real recorder interceptor fixture

The callback is reproduced from `microsoft/playwright`, local pinned revision
`cfe490d941f992655948eee8fd4fd94e1c4234bf`,
`packages/playwright-core/src/server/recorder/recorderApp.ts:91` (read at101).
The original copyright/license header is preserved. Line endings are normalized.
The containing source file SHA256 is `36df03c094e5bfc04381be11e4104b5cb64adc5badde7af32d42fe060e3a1615`.

Tests supply local route/path/MIME collaborators and real Node filesystem I/O.
A missing local asset triggers ENOENT; no network or live Playwright service is
involved. The repaired variant attaches an outer catch and settles404; success
must retain status200, headers, base64 flag and bytes. This validates the
extracted callback. The separate opt-in application replay builds the upstream
application and exercises its actual Inspector with matching Chromium.
The pinned recorder's Node context is now admitted through the bounded build
profile; arbitrary bundler configurations remain unverified. See the
[application verification and scope](../../../docs/read-chain-failures.md).
