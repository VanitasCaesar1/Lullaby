import { describe, expect, test } from 'vitest';

import { createSealer, SealError } from '../../src/web';

const SECRET = 'a-test-secret-that-is-at-least-32-characters-long';

describe('sealing a session cookie', () => {
  test('round-trips a payload', async () => {
    const sealer = createSealer({ secret: SECRET });
    const sealed = await sealer.seal({ a: 1, nested: { b: ['x'] } });
    expect(await sealer.unseal(sealed)).toEqual({ a: 1, nested: { b: ['x'] } });
  });

  test('is url-safe and different every time (fresh IV)', async () => {
    const sealer = createSealer({ secret: SECRET });
    const a = await sealer.seal({ a: 1 });
    const b = await sealer.seal({ a: 1 });
    expect(a).not.toBe(b);
    expect(a).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  test('is refused with another secret', async () => {
    const sealed = await createSealer({ secret: SECRET }).seal({ a: 1 });
    await expect(createSealer({ secret: SECRET + 'x' }).unseal(sealed)).rejects.toBeInstanceOf(SealError);
  });

  test('is refused with another salt (an app cannot read another app\'s cookie)', async () => {
    const sealed = await createSealer({ secret: SECRET, salt: 'app-a' }).seal({ a: 1 });
    await expect(createSealer({ secret: SECRET, salt: 'app-b' }).unseal(sealed)).rejects.toBeInstanceOf(SealError);
  });

  test('is refused when a byte was changed, when truncated, and when it is junk', async () => {
    const sealer = createSealer({ secret: SECRET });
    const sealed = await sealer.seal({ a: 1 });
    const flipped = sealed.slice(0, 20) + (sealed[20] === 'A' ? 'B' : 'A') + sealed.slice(21);
    await expect(sealer.unseal(flipped)).rejects.toBeInstanceOf(SealError);
    await expect(sealer.unseal(sealed.slice(0, 10))).rejects.toBeInstanceOf(SealError);
    await expect(sealer.unseal('!!!not base64!!!')).rejects.toBeInstanceOf(SealError);
    await expect(sealer.unseal('')).rejects.toBeInstanceOf(SealError);
  });

  test('refuses a secret that is too short to be one', () => {
    expect(() => createSealer({ secret: 'short' })).toThrow(/at least 32/);
    expect(() => createSealer({ secret: '' })).toThrow();
  });

  test('stays readable by the unversioned cookie format (PBKDF2 100000 x SHA-256, AES-GCM, IV first)', async () => {
    // An app that sealed with salt "example-portal-session" before adopting the package keeps its people signed in.
    const encoder = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey('raw', encoder.encode(SECRET), { name: 'PBKDF2' }, false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: encoder.encode('example-portal-session'), iterations: 100000, hash: 'SHA-256' },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoder.encode(JSON.stringify({ legacy: true }))));
    const combined = new Uint8Array(12 + data.length);
    combined.set(iv);
    combined.set(data, 12);
    const legacy = Buffer.from(combined).toString('base64url');
    expect(await createSealer({ secret: SECRET, salt: 'example-portal-session' }).unseal(legacy)).toEqual({ legacy: true });
  });

  async function legacyValue(payload: object, firstIvByte?: number): Promise<string> {
    const encoder = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey('raw', encoder.encode(SECRET), { name: 'PBKDF2' }, false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: encoder.encode('example-portal-session'), iterations: 100000, hash: 'SHA-256' },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    const iv = crypto.getRandomValues(new Uint8Array(12));
    if (firstIvByte !== undefined) iv[0] = firstIvByte;
    const data = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoder.encode(JSON.stringify(payload))));
    const combined = new Uint8Array(12 + data.length);
    combined.set(iv);
    combined.set(data, 12);
    return Buffer.from(combined).toString('base64url');
  }

  test('a new value starts with a version byte', async () => {
    const sealed = await createSealer({ secret: SECRET }).seal({ a: 1 });
    expect(Buffer.from(sealed, 'base64url')[0]).toBe(1);
  });

  test('a legacy value whose first IV byte happens to equal the version byte still opens', async () => {
    const legacy = await legacyValue({ legacy: true }, 1);
    expect(await createSealer({ secret: SECRET, salt: 'example-portal-session' }).unseal(legacy)).toEqual({ legacy: true });
  });

  test('a value sealed for one purpose is refused by another purpose and by the session sealer', async () => {
    const sealer = createSealer({ secret: SECRET });
    const mfa = sealer.for('passkey-mfa');
    const sealed = await mfa.seal({ mfa_token: 'm' });
    expect(await mfa.unseal(sealed)).toEqual({ mfa_token: 'm' });
    await expect(sealer.for('oauth-state').unseal(sealed)).rejects.toBeInstanceOf(SealError);
    await expect(sealer.unseal(sealed)).rejects.toBeInstanceOf(SealError);
    // and the other way: a session cookie is not an MFA cookie
    const session = await sealer.seal({ access_token: 'a' });
    await expect(mfa.unseal(session)).rejects.toBeInstanceOf(SealError);
  });

  test('a purpose sealer never opens the unversioned legacy format', async () => {
    const legacy = await legacyValue({ legacy: true });
    const sealer = createSealer({ secret: SECRET, salt: 'example-portal-session' });
    await expect(sealer.for('passkey-mfa').unseal(legacy)).rejects.toBeInstanceOf(SealError);
    expect(await sealer.unseal(legacy)).toEqual({ legacy: true });
  });

  test('a versioned value cannot be reopened by stripping the version byte', async () => {
    const sealer = createSealer({ secret: SECRET });
    const bytes = Buffer.from(await sealer.seal({ a: 1 }), 'base64url');
    await expect(sealer.unseal(bytes.subarray(1).toString('base64url'))).rejects.toBeInstanceOf(SealError);
  });

  test('for() refuses the session purpose and an empty name: no purpose sealer can be the session sealer', async () => {
    const sealer = createSealer({ secret: SECRET });
    expect(() => sealer.for('session')).toThrow();
    expect(() => sealer.for('')).toThrow();
    expect(() => sealer.for('passkey-mfa').for('session')).toThrow();
  });
});
