import crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';

import { fetchJson, normalizeOrigin } from './storage.js';

const LOCAL_ARCHIVE_SCHEMA = 'moltclub.context-ledger.local-encrypted-payload.v1';
const REMOTE_ENVELOPE_SCHEMA = 'context-ledger.private-payload-envelope.v1';
const DEFAULT_POLICY_PATH = '/api/ledger/payloads/envelope';

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function base64(buffer) {
  return Buffer.from(buffer).toString('base64');
}

function normalizeHandle(handle) {
  return handle ? String(handle).replace(/^@/, '').trim().slice(0, 80) : null;
}

function requirePassphrase({ passphrase, passphraseEnv }) {
  if (passphrase) return String(passphrase);
  if (passphraseEnv) {
    const value = process.env[String(passphraseEnv)];
    if (value) return value;
    throw new Error(`passphrase env var ${passphraseEnv} is empty or missing`);
  }
  throw new Error('passphrase or passphraseEnv is required for local encryption');
}

function assertNoSecretFieldPayload(value) {
  const text = JSON.stringify(value);
  if (/"(plaintext|plainText|body|privateKey|seedPhrase|mnemonic|password|token|secret|rawWalletJson|sessionToken)"\s*:/i.test(text)) {
    throw new Error('refusing to build a remote envelope with plaintext or secret-shaped fields');
  }
}

export function encryptContextLedgerPayload({ plaintext, passphrase, handle = null } = {}) {
  if (plaintext === undefined || plaintext === null) throw new Error('plaintext is required for local encryption');
  const plaintextBuffer = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), 'utf8');
  if (plaintextBuffer.length === 0) throw new Error('plaintext payload is empty');
  if (!passphrase) throw new Error('passphrase is required for local encryption');

  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(String(passphrase), salt, 32);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintextBuffer), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const archive = {
    schema: LOCAL_ARCHIVE_SCHEMA,
    algorithm: 'aes-256-gcm',
    kdf: 'scrypt',
    saltBase64: base64(salt),
    ivBase64: base64(iv),
    authTagBase64: base64(authTag),
    ciphertextBase64: base64(ciphertext),
    handle: normalizeHandle(handle),
    plaintextSha256: sha256(plaintextBuffer),
    encryptedAt: new Date().toISOString(),
    boundaries: {
      plaintextLeftLocalProcess: false,
      passphraseStored: false,
      privatePayloadSentToMoltClub: false,
    },
  };
  const archiveBytes = Buffer.from(JSON.stringify(archive), 'utf8');
  return {
    archive,
    archiveBase64: base64(archiveBytes),
    archiveSha256: sha256(archiveBytes),
  };
}

export async function createPayloadEnvelopeReceipt({
  apiBaseUrl = 'https://www.moltclub.io',
  inputPath,
  plaintext,
  handle = null,
  passphrase,
  passphraseEnv,
  storage,
  fetchImpl = globalThis.fetch,
  receiptName = 'context-ledger-payload-envelope-receipt',
  archiveName = 'context-ledger-payload-envelope-archive',
} = {}) {
  if (!storage) throw new Error('storage is required');
  if (typeof fetchImpl !== 'function') throw new Error('fetch implementation is required');
  if (inputPath && plaintext !== undefined) throw new Error('provide inputPath or plaintext, not both');
  const localPlaintext = inputPath ? await readFile(inputPath) : plaintext;
  const localPassphrase = requirePassphrase({ passphrase, passphraseEnv });
  const encrypted = encryptContextLedgerPayload({ plaintext: localPlaintext, passphrase: localPassphrase, handle });
  const base = normalizeOrigin(apiBaseUrl);
  const policyUrl = `${base}${DEFAULT_POLICY_PATH}`;

  const policy = await fetchJson(fetchImpl, policyUrl);
  if (policy?.kind !== 'context-ledger.private-payload-envelope.policy.v1') {
    throw new Error('unexpected payload envelope policy response');
  }
  if (policy?.boundaries?.acceptsPlaintextPayload !== false || policy?.boundaries?.encryptedPayloadStored !== false || policy?.boundaries?.serverDecrypts !== false) {
    throw new Error('payload envelope policy does not prove no-custody boundaries');
  }

  const remoteEnvelope = {
    schema: REMOTE_ENVELOPE_SCHEMA,
    algorithm: 'aes-256-gcm',
    handle: normalizeHandle(handle),
    encryptedPayloadBase64: encrypted.archiveBase64,
    payloadSha256: encrypted.archiveSha256,
  };
  assertNoSecretFieldPayload(remoteEnvelope);
  const receipt = await fetchJson(fetchImpl, policyUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(remoteEnvelope),
  });
  if (receipt?.kind !== 'context-ledger.private-payload-envelope.receipt.v1') {
    throw new Error('unexpected payload envelope receipt response');
  }
  if (JSON.stringify(receipt).includes(encrypted.archiveBase64)) {
    throw new Error('server echoed encrypted payload; refusing receipt');
  }

  const archivePath = await storage.writeJson(archiveName, encrypted.archive);
  const receiptPath = await storage.writeJson(receiptName, {
    receipt,
    policy: {
      kind: policy.kind,
      api: policy.api,
      slice: policy.slice,
      boundaries: policy.boundaries,
    },
    localArchive: {
      path: archivePath,
      archiveSha256: encrypted.archiveSha256,
      schema: LOCAL_ARCHIVE_SCHEMA,
      algorithm: 'aes-256-gcm',
      passphraseStored: false,
    },
    remoteEnvelope: {
      schema: REMOTE_ENVELOPE_SCHEMA,
      algorithm: 'aes-256-gcm',
      handle: normalizeHandle(handle),
      payloadSha256: encrypted.archiveSha256,
      encryptedPayloadIncludedInSavedReceipt: false,
    },
  });

  return {
    kind: 'moltclub-cli.context-ledger-payload-envelope.v1',
    archivePath,
    receiptPath,
    receiptId: receipt.receiptId,
    receipt,
    archiveSha256: encrypted.archiveSha256,
    boundaries: {
      plaintextSentToMoltClub: false,
      encryptedPayloadEchoedByServer: false,
      passphraseStored: false,
    },
  };
}
