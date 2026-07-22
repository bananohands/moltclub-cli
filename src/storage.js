import { chmod, mkdir, readFile, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

export function createNodeStorage(baseDir = path.join(os.homedir(), '.moltclub')) {
  async function preparePrivateDirectory() {
    await mkdir(baseDir, { recursive: true, mode: 0o700 });
    await chmod(baseDir, 0o700);
  }

  async function writePrivate(target, value) {
    await writeFile(target, value, { encoding: 'utf8', mode: 0o600 });
    await chmod(target, 0o600);
  }

  return {
    baseDir,
    async readJson(name) {
      try {
        return JSON.parse(await readFile(path.join(baseDir, `${name}.json`), 'utf8'));
      } catch {
        return null;
      }
    },
    async writeJson(name, value) {
      await preparePrivateDirectory();
      const target = path.join(baseDir, `${name}.json`);
      await writePrivate(target, `${JSON.stringify(value, null, 2)}\n`);
      return target;
    },
    async writeText(name, value) {
      await preparePrivateDirectory();
      const target = path.join(baseDir, name);
      await writePrivate(target, `${String(value).trim()}\n`);
      return target;
    },
  };
}

export async function fetchJson(fetchImpl, url, options = {}) {
  const response = await fetchImpl(url, options);
  let payload = null;
  if (typeof response.text === 'function') {
    const text = await response.text();
    try {
      payload = text ? JSON.parse(text) : null;
    } catch {
      payload = { raw: text };
    }
  } else if (typeof response.json === 'function') {
    payload = await response.json();
  } else {
    payload = response;
  }
  if (!response.ok) {
    throw new Error(payload?.error || payload?.message || `Request failed: ${response.status || 'unknown status'} ${url}`);
  }
  return payload;
}

export function bearerHeaders(token) {
  return {
    'content-type': 'application/json',
    authorization: `Bearer ${token}`,
  };
}

export function normalizeOrigin(apiBaseUrl) {
  if (!apiBaseUrl) throw new Error('apiBaseUrl is required');
  return String(apiBaseUrl).replace(/\/$/, '');
}
