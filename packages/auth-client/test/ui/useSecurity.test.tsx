// @vitest-environment jsdom
import { act, cleanup, renderHook, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, test } from 'vitest';

import { SecurityApiError, useSecurity } from '../../src/ui';
import { BASE, device, fakeBff } from './fake-bff';
import type { BffCall } from './fake-bff';

afterEach(cleanup);

const totpOff = { enabled: false, has_backup_codes: false, backup_codes_remaining: 0 };
const base = () => ({
  'GET /sessions': { body: { sessions: [device({ id: 'cur', is_current: true }), device({ id: 'a' })] } },
  'GET /totp': { body: totpOff },
  'GET /passkeys': { body: { passkeys: [] } },
  'GET /activity': { body: { events: [{ id: 'e1', event_type: 'login', description: 'Signed in', severity: 'info', timestamp: 't' }], next_cursor: 'c2', total: 3 } },
});

async function ready(extra: Record<string, any> = {}) { // eslint-disable-line @typescript-eslint/no-explicit-any
  const bff = fakeBff({ ...base(), ...extra });
  const hook = renderHook(() => useSecurity({ fetch: bff.fetch }));
  await waitFor(() => {
    expect(hook.result.current.sessions.status).toBe('ready');
    expect(hook.result.current.totp.status).toBe('ready');
    expect(hook.result.current.passkeys.status).toBe('ready');
    expect(hook.result.current.activity.status).toBe('ready');
  });
  return { bff, ...hook };
}

describe('loading', () => {
  test('loads sessions, authenticator status, passkeys and the first page of activity', async () => {
    const { result } = await ready();
    expect(result.current.sessions.data).toHaveLength(2);
    expect(result.current.totp.data?.enabled).toBe(false);
    expect(result.current.passkeys.data).toEqual([]);
    expect(result.current.activity.events).toHaveLength(1);
    expect(result.current.activity.hasMore).toBe(true);
  });

  test('every request goes to the base path (no token, no Lullaby)', async () => {
    const { bff } = await ready();
    expect(bff.calls.length).toBeGreaterThan(0);
    expect(bff.calls.every((c) => c.url.startsWith(BASE))).toBe(true);
    expect(bff.calls.every((c) => c.headers.authorization === undefined)).toBe(true);
  });

  test('one section failing does not take the others down, and says why', async () => {
    const bff = fakeBff({ ...base(), 'GET /passkeys': { status: 500, body: { error: 'We could not load your passkeys.' } } });
    const { result } = renderHook(() => useSecurity({ fetch: bff.fetch }));
    await waitFor(() => expect(result.current.passkeys.status).toBe('error'));
    expect(result.current.passkeys.error?.message).toBe('We could not load your passkeys.');
    await waitFor(() => expect(result.current.sessions.status).toBe('ready'));
  });

  test('activity pages: loadMore asks for the next cursor and appends', async () => {
    const { result, bff } = await ready();
    bff.set('GET /activity', { body: { events: [{ id: 'e2', event_type: 'password_change', description: 'Password changed', severity: 'info', timestamp: 't2' }], next_cursor: null, total: 3 } });
    await act(async () => {
      await result.current.activity.loadMore();
    });
    expect(result.current.activity.events.map((e) => e.id)).toEqual(['e1', 'e2']);
    expect(result.current.activity.hasMore).toBe(false);
    expect(bff.calls.at(-1)!.url).toContain('before=c2');
  });
});

describe('sessions', () => {
  test('revokeSession removes it from the list after the server says yes', async () => {
    const { result } = await ready({ 'DELETE /sessions/a': { body: { ok: true } } });
    await act(async () => {
      await result.current.revokeSession('a');
    });
    expect(result.current.sessions.data?.map((s) => s.id)).toEqual(['cur']);
  });

  test('a refused revoke keeps the list and throws the sentence', async () => {
    const { result } = await ready({ 'DELETE /sessions/a': { status: 404, body: { error: 'Not found.', code: 'not_found' } } });
    await expect(act(() => result.current.revokeSession('a'))).rejects.toBeInstanceOf(SecurityApiError);
    expect(result.current.sessions.data).toHaveLength(2);
  });

  test('revokeOthers keeps only this device and returns how many were signed out', async () => {
    const { result } = await ready({ 'POST /sessions/revoke-others': { body: { revoked_count: 1 } } });
    let count = 0;
    await act(async () => {
      count = await result.current.revokeOthers();
    });
    expect(count).toBe(1);
    expect(result.current.sessions.data?.map((s) => s.id)).toEqual(['cur']);
  });
});

describe('password', () => {
  test('changePassword returns the server\'s warnings', async () => {
    const { result, bff } = await ready({ 'POST /password': { body: { ok: true, warnings: ['Found in a data breach.'] } } });
    let out: { warnings: string[] } | undefined;
    await act(async () => {
      out = await result.current.changePassword('old', 'new');
    });
    expect(out?.warnings).toEqual(['Found in a data breach.']);
    expect(bff.callsTo('POST /password')[0]!.body).toEqual({ current_password: 'old', new_password: 'new' });
  });
});

describe('authenticator app and backup codes', () => {
  test('setup, enable (shows the backup codes once), then the status reads "on"', async () => {
    const { result, bff } = await ready({
      'POST /totp/setup': { body: { qr_code: 'data:image/png;base64,AAA', qr_uri: 'otpauth://totp/x', secret: 'SECRET' } },
      'POST /totp/enable': { body: { enabled: true, backup_codes: ['aaaa-1111', 'bbbb-2222'] } },
    });
    let setup: { secret: string } | undefined;
    await act(async () => {
      setup = await result.current.totpSetup();
    });
    expect(setup?.secret).toBe('SECRET');
    bff.set('GET /totp', { body: { enabled: true, has_backup_codes: true, backup_codes_remaining: 2 } });
    let codes: string[] = [];
    await act(async () => {
      codes = await result.current.totpEnable('123456');
    });
    expect(codes).toEqual(['aaaa-1111', 'bbbb-2222']);
    await waitFor(() => expect(result.current.totp.data?.enabled).toBe(true));
  });

  test('disable, and new backup codes', async () => {
    const { result, bff } = await ready({
      'POST /totp/disable': { body: { disabled: true } },
      'POST /backup-codes/regenerate': { body: { codes: ['n1', 'n2'], count: 2 } },
    });
    let codes: string[] = [];
    await act(async () => {
      codes = await result.current.regenerateBackupCodes();
    });
    expect(codes).toEqual(['n1', 'n2']);
    bff.set('GET /totp', { body: totpOff });
    await act(async () => {
      await result.current.totpDisable('123456');
    });
    await waitFor(() => expect(result.current.totp.data?.enabled).toBe(false));
  });
});

describe('step-up', () => {
  test('an action that needs it fails with step_up_required and the hook says a check is needed', async () => {
    const { result } = await ready({ 'POST /totp/setup': { status: 403, body: { error: 'Confirm it is you first.', code: 'step_up_required' } } });
    let error: unknown;
    await act(async () => {
      error = await result.current.totpSetup().catch((e) => e);
    });
    expect(error).toMatchObject({ code: 'step_up_required' });
    expect(result.current.stepUp.needed).toBe('factor_enrol');
  });

  test('confirming with an authenticator code keeps the proof, and the retry sends it', async () => {
    const { result, bff } = await ready({
      'POST /totp/setup': (call: BffCall) => (call.headers['x-lullaby-step-up'] ? { body: { qr_code: '', qr_uri: '', secret: 'S' } } : { status: 403, body: { error: 'Confirm it is you first.', code: 'step_up_required' } }),
      'POST /step-up': { body: { proof: 'spt_proof', expires_in: 300, purpose: 'factor_enrol' } },
    });
    await act(async () => {
      await result.current.totpSetup().catch(() => undefined);
    });
    await act(async () => {
      await result.current.stepUp.confirm({ method: 'totp', code: '123456' });
    });
    expect(bff.callsTo('POST /step-up')[0]!.body).toEqual({ purpose: 'factor_enrol', method: 'totp', code: '123456' });
    expect(result.current.stepUp.needed).toBeNull();
    await act(async () => {
      await result.current.totpSetup();
    });
    expect(bff.callsTo('POST /totp/setup')[1]!.headers['x-lullaby-step-up']).toBe('spt_proof');
  });

  test('a wrong code leaves the check open and says so', async () => {
    const { result } = await ready({
      'POST /totp/setup': { status: 403, body: { error: 'Confirm it is you first.', code: 'step_up_required' } },
      'POST /step-up': { status: 400, body: { error: 'That code is not right.', code: 'wrong_code' } },
    });
    await act(async () => {
      await result.current.totpSetup().catch(() => undefined);
    });
    let error: unknown;
    await act(async () => {
      error = await result.current.stepUp.confirm({ method: 'totp', code: '000000' }).catch((e) => e);
    });
    expect(error).toMatchObject({ code: 'wrong_code' });
    expect(result.current.stepUp.needed).toBe('factor_enrol');
  });

  test('a proof is dropped once it has expired', async () => {
    const { result, bff } = await ready({
      'POST /totp/setup': { body: { qr_code: '', qr_uri: '', secret: 'S' } },
      'POST /step-up': { body: { proof: 'spt_short', expires_in: 0, purpose: 'factor_enrol' } },
    });
    await act(async () => {
      await result.current.stepUp.confirm({ purpose: 'factor_enrol', method: 'totp', code: '1' });
    });
    await act(async () => {
      await result.current.totpSetup();
    });
    expect(bff.callsTo('POST /totp/setup')[0]!.headers['x-lullaby-step-up']).toBeUndefined();
  });
});

describe('passkeys', () => {
  test('removePasskey drops it from the list', async () => {
    const bff = fakeBff({ ...base(), 'GET /passkeys': { body: { passkeys: [{ id: 'p-1', name: 'Mac', created_at: 1, last_used_at: null }, { id: 'p-2', name: 'Phone', created_at: 2, last_used_at: null }] } }, 'DELETE /passkeys/p-1': { body: { ok: true } } });
    const { result } = renderHook(() => useSecurity({ fetch: bff.fetch }));
    await waitFor(() => expect(result.current.passkeys.status).toBe('ready'));
    await act(async () => {
      await result.current.removePasskey('p-1');
    });
    expect(result.current.passkeys.data?.map((p) => p.id)).toEqual(['p-2']);
  });
});

describe('step-up purposes from the 403 (M2)', () => {
  const needsProof = (purpose: string | undefined, ok: unknown) => (call: BffCall) =>
    call.headers['x-lullaby-step-up'] ? { body: ok } : { status: 403, body: { error: 'Confirm it is you first.', code: 'step_up_required', ...(purpose ? { purpose } : {}) } };
  type Hook = Awaited<ReturnType<typeof ready>>['result'];
  const actions: Array<{ name: string; key: string; purpose: string; ok: unknown; run: (r: Hook) => Promise<unknown> }> = [
    { name: 'revokeOthers', key: 'POST /sessions/revoke-others', purpose: 'revoke_other_sessions', ok: { revoked_count: 1 }, run: (r) => r.current.revokeOthers() },
    { name: 'changePassword', key: 'POST /password', purpose: 'password_change', ok: { ok: true, warnings: [] }, run: (r) => r.current.changePassword('a', 'b') },
    { name: 'totpDisable', key: 'POST /totp/disable', purpose: 'mfa_change', ok: { disabled: true }, run: (r) => r.current.totpDisable('123456') },
    { name: 'regenerateBackupCodes', key: 'POST /backup-codes/regenerate', purpose: 'mfa_change', ok: { codes: ['x'], count: 1 }, run: (r) => r.current.regenerateBackupCodes() },
    { name: 'removePasskey', key: 'DELETE /passkeys/p-1', purpose: 'passkey_change', ok: { ok: true }, run: (r) => r.current.removePasskey('p-1') },
  ];

  for (const a of actions) {
    test(`${a.name}: the purpose in the 403 is what the check asks for and mints, and the retry sends the proof`, async () => {
      const { result, bff } = await ready({
        [a.key]: needsProof(a.purpose, a.ok),
        'POST /step-up': { body: { proof: 'spt_minted', expires_in: 300, purpose: a.purpose } },
      });
      let error: unknown;
      await act(async () => {
        error = await a.run(result).catch((e) => e);
      });
      expect(error).toMatchObject({ code: 'step_up_required', purpose: a.purpose });
      expect(result.current.stepUp.needed).toBe(a.purpose);
      await act(async () => {
        await result.current.stepUp.confirm({ method: 'totp', code: '123456' });
      });
      expect(bff.callsTo('POST /step-up')[0]!.body).toEqual({ purpose: a.purpose, method: 'totp', code: '123456' });
      await act(async () => {
        await a.run(result);
      });
      expect(bff.callsTo(a.key).at(-1)!.headers['x-lullaby-step-up']).toBe('spt_minted');
    });
  }

  test('a 403 with no purpose falls back to factor_enrol', async () => {
    const { result } = await ready({ 'POST /totp/disable': needsProof(undefined, { disabled: true }) });
    await act(async () => {
      await result.current.totpDisable('123456').catch(() => undefined);
    });
    expect(result.current.stepUp.needed).toBe('factor_enrol');
  });

  test('a proof for one purpose is not sent with an action that asked for another', async () => {
    const { result, bff } = await ready({
      'POST /totp/disable': needsProof('mfa_change', { disabled: true }),
      'POST /sessions/revoke-others': { body: { revoked_count: 0 } },
      'POST /step-up': { body: { proof: 'spt_minted', expires_in: 300, purpose: 'mfa_change' } },
    });
    await act(async () => {
      await result.current.totpDisable('1').catch(() => undefined);
    });
    await act(async () => {
      await result.current.stepUp.confirm({ method: 'totp', code: '123456' });
    });
    await act(async () => {
      await result.current.revokeOthers();
    });
    expect(bff.callsTo('POST /sessions/revoke-others')[0]!.headers['x-lullaby-step-up']).toBeUndefined();
  });
});

describe('an unrelated refusal keeps the proof held for another action', () => {
  test('a step_up_required for another action does not drop a proof this call did not send', async () => {
    const { result, bff } = await ready({
      'POST /totp/disable': (call: BffCall) => (call.headers['x-lullaby-step-up'] ? { body: { disabled: true } } : { status: 403, body: { error: 'Confirm it is you first.', code: 'step_up_required', purpose: 'mfa_change' } }),
      'POST /sessions/revoke-others': { status: 403, body: { error: 'Confirm it is you first.', code: 'step_up_required', purpose: 'revoke_other_sessions' } },
      'POST /step-up': { body: { proof: 'spt_mfa', expires_in: 300, purpose: 'mfa_change' } },
    });
    await act(async () => {
      await result.current.totpDisable('1').catch(() => undefined);
    });
    await act(async () => {
      await result.current.stepUp.confirm({ method: 'totp', code: '123456' });
    });
    expect(result.current.stepUp.hasProof).toBe(true);
    await act(async () => {
      await result.current.revokeOthers().catch(() => undefined);
    });
    expect(bff.callsTo('POST /sessions/revoke-others')[0]!.headers['x-lullaby-step-up']).toBeUndefined();
    expect(result.current.stepUp.needed).toBe('revoke_other_sessions');
    expect(result.current.stepUp.hasProof).toBe(true);
    await act(async () => {
      await result.current.totpDisable('1');
    });
    expect(bff.callsTo('POST /totp/disable').at(-1)!.headers['x-lullaby-step-up']).toBe('spt_mfa');
  });

  test('a proof this call sent and Lullaby refused is dropped', async () => {
    const { result } = await ready({
      'POST /totp/disable': { status: 403, body: { error: 'Confirm it is you first.', code: 'step_up_required', purpose: 'mfa_change' } },
      'POST /step-up': { body: { proof: 'spt_bad', expires_in: 300, purpose: 'mfa_change' } },
    });
    await act(async () => {
      await result.current.totpDisable('1').catch(() => undefined);
    });
    await act(async () => {
      await result.current.stepUp.confirm({ method: 'totp', code: '123456' });
    });
    expect(result.current.stepUp.hasProof).toBe(true);
    await act(async () => {
      await result.current.totpDisable('1').catch(() => undefined);
    });
    expect(result.current.stepUp.hasProof).toBe(false);
  });
});

describe('a spent proof is cleared (Minor 7)', () => {
  test('after the action it was for succeeds, the hook holds no proof and the next call sends none', async () => {
    const { result, bff } = await ready({
      'POST /totp/setup': (call: BffCall) => (call.headers['x-lullaby-step-up'] ? { body: { qr_code: '', qr_uri: '', secret: 'S' } } : { status: 403, body: { error: 'Confirm it is you first.', code: 'step_up_required', purpose: 'factor_enrol' } }),
      'POST /step-up': { body: { proof: 'spt_once', expires_in: 300, purpose: 'factor_enrol' } },
    });
    await act(async () => {
      await result.current.totpSetup().catch(() => undefined);
    });
    await act(async () => {
      await result.current.stepUp.confirm({ method: 'totp', code: '123456' });
    });
    expect(result.current.stepUp.hasProof).toBe(true);
    await act(async () => {
      await result.current.totpSetup();
    });
    expect(result.current.stepUp.hasProof).toBe(false);
    await act(async () => {
      await result.current.totpSetup().catch(() => undefined);
    });
    expect(bff.callsTo('POST /totp/setup')[2]!.headers['x-lullaby-step-up']).toBeUndefined();
  });
});

describe('a session that ended clears what was loaded (Minor 7)', () => {
  test('a reload that finds the session over leaves no device list on screen', async () => {
    const { result, bff } = await ready();
    expect(result.current.sessions.data).toHaveLength(2);
    bff.set('GET /sessions', { status: 401, body: { error: 'Your session has ended.', code: 'session_ended' } });
    await act(async () => {
      await result.current.sessions.reload();
    });
    expect(result.current.sessions.status).toBe('error');
    expect(result.current.sessions.data).toBeUndefined();
  });

  test('an ordinary failure still keeps what was loaded', async () => {
    const { result, bff } = await ready();
    bff.set('GET /sessions', { status: 500, body: { error: 'Oops.' } });
    await act(async () => {
      await result.current.sessions.reload();
    });
    expect(result.current.sessions.status).toBe('error');
    expect(result.current.sessions.data).toHaveLength(2);
  });
});
