import test from 'node:test';
import assert from 'node:assert/strict';

import { createPayloadEnvelopeReceipt, encryptContextLedgerPayload } from '../src/payload-envelope.js';

function jsonResponse(payload, ok = true, status = ok ? 200 : 400) {
  return {
    ok,
    status,
    async text() { return JSON.stringify(payload); },
  };
}

function makeStorage() {
  const data = new Map();
  const writes = [];
  return {
    data,
    writes,
    async writeJson(name, value) {
      data.set(name, value);
      writes.push(['json', name, value]);
      return `/tmp/moltclub/${name}.json`;
    },
  };
}

function policyResponse() {
  return jsonResponse({
    kind: 'context-ledger.private-payload-envelope.policy.v1',
    api: 'https://www.moltclub.io/api/ledger/payloads/envelope',
    slice: { id: 'slice-10-private-payload-envelope', status: 'live' },
    boundaries: {
      acceptsPlaintextPayload: false,
      plaintextStored: false,
      encryptedPayloadStored: false,
      receiptOnly: true,
      privatePayloadIncludedInResponse: false,
      privatePayloadIncludedInPublicArtifacts: false,
      serverDecrypts: false,
      serverSigns: false,
      serverSubmitsToChain: false,
    },
  });
}

test('encryptContextLedgerPayload creates a local encrypted archive without storing passphrase', () => {
  const encrypted = encryptContextLedgerPayload({ plaintext: 'private local continuity', passphrase: 'test-passphrase', handle: '@testshell' });

  assert.equal(encrypted.archive.schema, 'moltclub.context-ledger.local-encrypted-payload.v1');
  assert.equal(encrypted.archive.algorithm, 'aes-256-gcm');
  assert.equal(encrypted.archive.handle, 'testshell');
  assert.equal(encrypted.archive.boundaries.passphraseStored, false);
  assert.equal(JSON.stringify(encrypted.archive).includes('private local continuity'), false);
  assert.equal(JSON.stringify(encrypted.archive).includes('test-passphrase'), false);
  assert.match(encrypted.archiveSha256, /^[a-f0-9]{64}$/);
});

test('createPayloadEnvelopeReceipt posts only encryptedPayloadBase64 and saves archive plus receipt', async () => {
  const storage = makeStorage();
  const calls = [];
  const secretPlaintext = 'operator local context that must never leave plaintext';
  const result = await createPayloadEnvelopeReceipt({
    apiBaseUrl: 'https://www.moltclub.io',
    plaintext: secretPlaintext,
    passphrase: 'test-passphrase',
    handle: '@testshell',
    storage,
    fetchImpl: async (url, options = {}) => {
      calls.push([url, options]);
      if (!options.method) return policyResponse();
      assert.equal(url, 'https://www.moltclub.io/api/ledger/payloads/envelope');
      const sent = JSON.parse(options.body);
      assert.equal(sent.schema, 'context-ledger.private-payload-envelope.v1');
      assert.equal(sent.algorithm, 'aes-256-gcm');
      assert.equal(sent.handle, 'testshell');
      assert.match(sent.encryptedPayloadBase64, /^[A-Za-z0-9+/=]+$/);
      assert.equal(options.body.includes(secretPlaintext), false);
      assert.equal(options.body.includes('test-passphrase'), false);
      assert.equal('plaintext' in sent, false);
      return jsonResponse({
        kind: 'context-ledger.private-payload-envelope.receipt.v1',
        receiptId: 'payload-envelope-test',
        receipt: {
          status: 'accepted-receipt-only',
          encryptedPayloadSha256: sent.payloadSha256,
          boundaries: { encryptedPayloadStored: false, serverDecrypts: false },
        },
      });
    },
  });

  assert.deepEqual(calls.map(([url]) => url), [
    'https://www.moltclub.io/api/ledger/payloads/envelope',
    'https://www.moltclub.io/api/ledger/payloads/envelope',
  ]);
  assert.equal(result.kind, 'moltclub-cli.context-ledger-payload-envelope.v1');
  assert.equal(result.receiptId, 'payload-envelope-test');
  assert.equal(result.boundaries.plaintextSentToMoltClub, false);
  assert.equal(result.boundaries.passphraseStored, false);
  assert.ok(storage.data.get('context-ledger-payload-envelope-archive'));
  const savedReceipt = storage.data.get('context-ledger-payload-envelope-receipt');
  assert.equal(savedReceipt.remoteEnvelope.encryptedPayloadIncludedInSavedReceipt, false);
  assert.equal(JSON.stringify(savedReceipt).includes(secretPlaintext), false);
});

test('createPayloadEnvelopeReceipt refuses unsafe policy and echoed encrypted payload', async () => {
  await assert.rejects(() => createPayloadEnvelopeReceipt({
    plaintext: 'local only',
    passphrase: 'test-passphrase',
    storage: makeStorage(),
    fetchImpl: async () => jsonResponse({ kind: 'context-ledger.private-payload-envelope.policy.v1', boundaries: { acceptsPlaintextPayload: true } }),
  }), /policy does not prove no-custody/);

  await assert.rejects(() => createPayloadEnvelopeReceipt({
    plaintext: 'local only',
    passphrase: 'test-passphrase',
    storage: makeStorage(),
    fetchImpl: async (url, options = {}) => {
      if (!options.method) return policyResponse();
      const sent = JSON.parse(options.body);
      return jsonResponse({ kind: 'context-ledger.private-payload-envelope.receipt.v1', receiptId: 'bad', echoed: sent.encryptedPayloadBase64 });
    },
  }), /server echoed encrypted payload/);
});
