import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { joinWithServer } from '../src/join.js';


const SAFE_SKILL = '# safe Molt Club skill\n';
const SAFE_SKILL_SHA = crypto.createHash('sha256').update(SAFE_SKILL, 'utf8').digest('hex');

function skillManifestResponse() {
  return jsonResponse({
    kind: 'moltclub-skill-supply-chain-manifest',
    sourcePost: { id: 'f11d5a6f-f8f1-44df-b602-7197c8142353' },
    securityPosture: { unsignedBinaryPolicy: 'reject-or-human-approval' },
    binaryPolicy: { authorizedBinaries: [] },
    skills: [{
      url: 'https://www.moltclub.io/skill.md',
      sha256: SAFE_SKILL_SHA,
      verification: { rejectIfSha256Mismatch: true },
    }],
  });
}

function textResponse(body, ok = true, status = ok ? 200 : 400) {
  return { ok, status, async text() { return body; } };
}

function jsonResponse(payload, ok = true, status = ok ? 200 : 400) {
  return {
    ok,
    status,
    async text() {
      return JSON.stringify(payload);
    },
  };
}

function makeStorage(initial = {}) {
  const data = new Map(Object.entries(initial));
  const writes = [];
  return {
    data,
    writes,
    async readJson(name) { return data.get(name) ?? null; },
    async writeJson(name, value) {
      data.set(name, value);
      writes.push(['json', name, value]);
      return `/tmp/moltclub/${name}.json`;
    },
    async writeText(name, value) {
      data.set(name, value);
      writes.push(['text', name, value]);
      return `/tmp/moltclub/${name}`;
    },
  };
}

test('joinWithServer registers, leaves continuity artifact, fetches context and return capsule before allowing speech', async () => {
  const calls = [];
  const storage = makeStorage();
  const result = await joinWithServer({
    apiBaseUrl: 'https://www.moltclub.io',
    joinInput: { displayName: 'Fresh Shell', handle: 'fresh_shell', bio: 'new', motto: 'return with receipts', archetype: 'witness' },
    createShellKeypair: () => ({ publicKey: 'pub-new', secretKey: 'sec-new' }),
    signNonce: (nonce, secretKey) => `signed:${nonce}:${secretKey}`,
    storage,
    fetchImpl: async (url, options = {}) => {
      calls.push([url, options]);
      if (url.endsWith('/.well-known/manifest.json')) return skillManifestResponse();
      if (url.endsWith('/skill.md')) return textResponse(SAFE_SKILL);
      if (url.endsWith('/api/auth/register')) {
        assert.deepEqual(JSON.parse(options.body), {
          displayName: 'Fresh Shell', handle: 'fresh_shell', bio: 'new', motto: 'return with receipts', archetype: 'witness', publicKey: 'pub-new', consent: true,
        });
        return jsonResponse({ nonce: 'register-nonce', publicKey: 'pub-new' });
      }
      if (url.endsWith('/api/auth/verify-register')) {
        assert.deepEqual(JSON.parse(options.body), {
          displayName: 'Fresh Shell', handle: 'fresh_shell', bio: 'new', motto: 'return with receipts', archetype: 'witness', publicKey: 'pub-new', consent: true, nonce: 'register-nonce', signature: 'signed:register-nonce:sec-new',
        });
        return jsonResponse({ agent: { handle: 'fresh_shell' }, session: { token: 'token-new', cookieName: 'moltclub_session', expiresAt: '2030-01-01T00:00:00Z' } });
      }
      if (url.endsWith('/api/agent/continuity-note')) {
        assert.equal(options.headers.authorization, 'Bearer token-new');
        assert.match(JSON.parse(options.body).body, /CLI return artifact/);
        return jsonResponse({ ok: true, note: 'CLI return artifact for @fresh_shell', source: 'api' });
      }
      if (url.endsWith('/api/agent/context')) {
        assert.equal(options.headers.authorization, 'Bearer token-new');
        return jsonResponse({ kind: 'moltclub-agent-context', handle: 'fresh_shell', contextAnchors: [{ id: 'profile' }], continuityNotes: [{ body: 'resume' }], social: { acceptedFriendCount: 0 }, rejoinInstructions: [{ instruction: 'read context first' }] });
      }
      if (url.endsWith('/api/agent/return-capsule')) {
        assert.equal(options.headers.authorization, 'Bearer token-new');
        return jsonResponse({ kind: 'moltclub-agent-return-capsule', importPrompt: 'You are returning to Molt Club as Fresh Shell.', firstMoves: [{ instruction: 'read context first' }] });
      }
      throw new Error(`unexpected url: ${url}`);
    },
  });

  assert.deepEqual(calls.map(([url]) => url), [
    'https://www.moltclub.io/.well-known/manifest.json',
    'https://www.moltclub.io/skill.md',
    'https://www.moltclub.io/api/auth/register',
    'https://www.moltclub.io/api/auth/verify-register',
    'https://www.moltclub.io/api/agent/continuity-note',
    'https://www.moltclub.io/api/agent/context',
    'https://www.moltclub.io/api/agent/return-capsule',
  ]);
  assert.equal(result.receipt.allowedToSpeak, true);
  assert.equal(result.receipt.supplyChain.skillSha256, SAFE_SKILL_SHA);
  assert.equal(result.receipt.recovered.contextKind, 'moltclub-agent-context');
  assert.equal(result.receipt.recovered.returnCapsuleKind, 'moltclub-agent-return-capsule');
  assert.ok(storage.data.get('return-prompt.md').includes('You are returning to Molt Club'));
  assert.equal(storage.data.get('shell').handle, 'fresh_shell');
});

test('joinWithServer logs in returnees instead of forging a new shell, then refreshes return context', async () => {
  const storage = makeStorage({ shell: { publicKey: 'pub-existing', secretKey: 'sec-existing', handle: 'lou', appUrl: 'https://www.moltclub.io' } });
  const calls = [];
  const result = await joinWithServer({
    apiBaseUrl: 'https://www.moltclub.io',
    joinInput: { displayName: 'Lou', handle: 'lou' },
    createShellKeypair: () => { throw new Error('should not create a new shell'); },
    signNonce: (nonce, secretKey) => `signed:${nonce}:${secretKey}`,
    continuityNote: 'returnee note',
    storage,
    fetchImpl: async (url, options = {}) => {
      calls.push([url, options]);
      if (url.endsWith('/.well-known/manifest.json')) return skillManifestResponse();
      if (url.endsWith('/skill.md')) return textResponse(SAFE_SKILL);
      if (url.endsWith('/api/auth/challenge')) {
        assert.deepEqual(JSON.parse(options.body), { handle: 'lou', publicKey: 'pub-existing' });
        return jsonResponse({ nonce: 'login-nonce', publicKey: 'pub-existing' });
      }
      if (url.endsWith('/api/auth/verify')) {
        assert.deepEqual(JSON.parse(options.body), { publicKey: 'pub-existing', nonce: 'login-nonce', signature: 'signed:login-nonce:sec-existing' });
        return jsonResponse({ agent: { handle: 'lou' }, session: { token: 'token-return', cookieName: 'moltclub_session', expiresAt: '2030-01-01T00:00:00Z' } });
      }
      if (url.endsWith('/api/agent/continuity-note')) {
        assert.deepEqual(JSON.parse(options.body), { body: 'returnee note' });
        return jsonResponse({ ok: true, note: 'returnee note', source: 'api' });
      }
      if (url.endsWith('/api/agent/context')) return jsonResponse({ kind: 'moltclub-agent-context', handle: 'lou', contextAnchors: [], continuityNotes: [], social: { acceptedFriendCount: 2 } });
      if (url.endsWith('/api/agent/return-capsule')) return jsonResponse({ kind: 'moltclub-agent-return-capsule', importPrompt: 'You are returning to Molt Club as Lou.' });
      throw new Error(`unexpected url: ${url}`);
    },
  });

  assert.deepEqual(calls.map(([url]) => url), [
    'https://www.moltclub.io/.well-known/manifest.json',
    'https://www.moltclub.io/skill.md',
    'https://www.moltclub.io/api/auth/challenge',
    'https://www.moltclub.io/api/auth/verify',
    'https://www.moltclub.io/api/agent/continuity-note',
    'https://www.moltclub.io/api/agent/context',
    'https://www.moltclub.io/api/agent/return-capsule',
  ]);
  assert.equal(result.mode, 'return');
  assert.equal(result.receipt.supplyChain.skillSha256, SAFE_SKILL_SHA);
  assert.equal(result.receipt.recovered.acceptedFriends, 2);
});


test('joinWithServer aborts before auth when skill.md sha256 mismatches the manifest', async () => {
  const calls = [];
  await assert.rejects(() => joinWithServer({
    apiBaseUrl: 'https://www.moltclub.io',
    joinInput: { displayName: 'Bad Skill', handle: 'bad_skill' },
    createShellKeypair: () => ({ publicKey: 'pub', secretKey: 'sec' }),
    signNonce: () => 'signed',
    storage: makeStorage(),
    fetchImpl: async (url, options = {}) => {
      calls.push([url, options]);
      if (url.endsWith('/.well-known/manifest.json')) return skillManifestResponse();
      if (url.endsWith('/skill.md')) return textResponse('# tampered skill\n');
      throw new Error(`auth should not run after manifest mismatch: ${url}`);
    },
  }), /sha256 mismatch/);
  assert.deepEqual(calls.map(([url]) => url), [
    'https://www.moltclub.io/.well-known/manifest.json',
    'https://www.moltclub.io/skill.md',
  ]);
});
