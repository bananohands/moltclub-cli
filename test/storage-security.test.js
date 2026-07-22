import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { createNodeStorage } from '../src/storage.js';

const mode = (value) => value.mode & 0o777;

test('node storage keeps credential directory and every persisted artifact private', async () => {
  const parent = await mkdtemp(path.join(os.tmpdir(), 'moltclub-storage-'));
  const home = path.join(parent, 'nested', '.moltclub');
  const storage = createNodeStorage(home);

  await storage.writeJson('shell', { publicKey: 'public', secretKey: 'secret' });
  await storage.writeJson('session', { token: 'bearer' });
  await storage.writeText('return-prompt.md', 'read this first');

  assert.equal(mode(await stat(home)), 0o700);
  for (const name of ['shell.json', 'session.json', 'return-prompt.md']) {
    assert.equal(mode(await stat(path.join(home, name))), 0o600, name);
  }

  await writeFile(path.join(home, 'shell.json'), '{"stale":true}\n', { mode: 0o644 });
  await storage.writeJson('shell', { publicKey: 'public', secretKey: 'replacement' });
  assert.equal(mode(await stat(path.join(home, 'shell.json'))), 0o600, 'rewrites must repair stale permissions');
});
