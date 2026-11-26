import { describe, expect, test } from 'vitest';

import { AuthApiError } from '../../src';
import { STEP_UP_HEADER, createStepUpProofs, stepUpHeaders, stepUpPurposeOf, withStepUp } from '../../src/native';

const stepUp = (purpose?: string) =>
  new AuthApiError({ status: 403, body: { error: 'step_up_required', message: 'Confirm it is you', ...(purpose ? { purpose } : {}) } });

describe('withStepUp', () => {
  test('a call that succeeds is not touched', async () => {
    let minted = 0;
    const out = await withStepUp(async () => 'ok', { getProof: async () => { minted += 1; return 'P'; } });
    expect(out).toBe('ok');
    expect(minted).toBe(0);
  });

  test('403 step_up_required naming a purpose: mint for that purpose, retry once with the proof', async () => {
    const seen: (string | undefined)[] = [];
    const asked: string[] = [];
    const out = await withStepUp(
      async (proof) => {
        seen.push(proof);
        if (!proof) throw stepUp('passkey_delete');
        return 'deleted';
      },
      { getProof: async (purpose) => { asked.push(purpose); return 'P1'; } },
    );
    expect(out).toBe('deleted');
    expect(asked).toEqual(['passkey_delete']);
    expect(seen).toEqual([undefined, 'P1']);
  });

  test('the retry is bounded to one: a second step_up_required comes back and nothing is minted again', async () => {
    let runs = 0;
    let minted = 0;
    const error = await withStepUp(
      async () => { runs += 1; throw stepUp('passkey_delete'); },
      { getProof: async () => { minted += 1; return 'P'; } },
    ).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AuthApiError);
    expect(runs).toBe(2);
    expect(minted).toBe(1);
  });

  test('a refusal that names no purpose is not guessed at', async () => {
    let minted = 0;
    await expect(withStepUp(async () => { throw stepUp(); }, { getProof: async () => { minted += 1; return 'P'; } })).rejects.toBeInstanceOf(AuthApiError);
    expect(minted).toBe(0);
  });

  test('an odd purpose is not minted for', async () => {
    let minted = 0;
    await expect(withStepUp(async () => { throw stepUp('Drop Table; --'); }, { getProof: async () => { minted += 1; return 'P'; } })).rejects.toBeInstanceOf(AuthApiError);
    expect(minted).toBe(0);
  });

  test('other errors pass through: a 401 wrong code, a 403 with another code, a 500', async () => {
    for (const error of [
      new AuthApiError({ status: 401, body: { error: 'Invalid code' } }),
      new AuthApiError({ status: 403, body: { error: 'forbidden', message: 'No', purpose: 'x' } }),
      new AuthApiError({ status: 500, body: { error: 'boom' } }),
      new Error('plain'),
    ]) {
      let minted = 0;
      await expect(withStepUp(async () => { throw error; }, { getProof: async () => { minted += 1; return 'P'; } })).rejects.toBe(error);
      expect(minted).toBe(0);
    }
  });

  test('when the person cancels the proof, that is what comes back, and the call is not retried', async () => {
    let runs = 0;
    const cancel = new Error('cancelled');
    await expect(
      withStepUp(async () => { runs += 1; throw stepUp('passkey_delete'); }, { getProof: async () => { throw cancel; } }),
    ).rejects.toBe(cancel);
    expect(runs).toBe(1);
  });

  test('a proof held already is sent on the first try', async () => {
    const seen: (string | undefined)[] = [];
    await withStepUp(async (proof) => { seen.push(proof); return 1; }, { proof: 'HELD', getProof: async () => 'NEW' });
    expect(seen).toEqual(['HELD']);
  });

  test('a StepUpProof object is accepted from getProof', async () => {
    const seen: (string | undefined)[] = [];
    await withStepUp(
      async (proof) => { seen.push(proof); if (!proof) throw stepUp('totp_disable'); return 1; },
      { getProof: async (purpose) => ({ token: 'T', purpose, expiresAt: Date.now() + 1000 }) },
    );
    expect(seen).toEqual([undefined, 'T']);
  });

  test('works for the app\'s own error type, which carries status, code and purpose', async () => {
    const own = Object.assign(new Error('x'), { status: 403, code: 'step_up_required', body: { purpose: 'account_delete' } });
    const asked: string[] = [];
    await withStepUp(async (p) => { if (!p) throw own; return 1; }, { getProof: async (purpose) => { asked.push(purpose); return 'P'; } });
    expect(asked).toEqual(['account_delete']);
  });
});

describe('stepUpPurposeOf', () => {
  test('reads the purpose of a step_up_required 403 only', () => {
    expect(stepUpPurposeOf(stepUp('factor_enrol'))).toBe('factor_enrol');
    expect(stepUpPurposeOf(stepUp())).toBeUndefined();
    expect(stepUpPurposeOf(new AuthApiError({ status: 401, body: { error: 'step_up_required', message: 'm', purpose: 'x' } }))).toBeUndefined();
    expect(stepUpPurposeOf('nope')).toBeUndefined();
  });
});

describe('proof header and cache', () => {
  test('the header is X-Lullaby-Step-Up', () => {
    expect(STEP_UP_HEADER).toBe('X-Lullaby-Step-Up');
    expect(stepUpHeaders('P')).toEqual({ 'X-Lullaby-Step-Up': 'P' });
    expect(stepUpHeaders(undefined)).toEqual({});
  });

  test('a held proof is for one purpose and one use, and ends when it expires', () => {
    let now = 1_000;
    const proofs = createStepUpProofs(() => now);
    proofs.set({ token: 'P', purpose: 'passkey_delete', expiresAt: now + 60_000 });
    expect(proofs.take('totp_disable')).toBeUndefined(); // wrong purpose: and it is dropped
    expect(proofs.take('passkey_delete')).toBeUndefined();

    proofs.set({ token: 'P', purpose: 'passkey_delete', expiresAt: now + 60_000 });
    expect(proofs.take('passkey_delete')).toBe('P');
    expect(proofs.take('passkey_delete')).toBeUndefined(); // spent

    proofs.set({ token: 'P', purpose: 'passkey_delete', expiresAt: now + 60_000 });
    now += 61_000;
    expect(proofs.take('passkey_delete')).toBeUndefined();
  });

  test('clear forgets a held proof (sign-out)', () => {
    const proofs = createStepUpProofs();
    proofs.set({ token: 'P', purpose: 'a', expiresAt: Date.now() + 60_000 });
    proofs.clear();
    expect(proofs.take('a')).toBeUndefined();
  });
});

describe("stepUpPurposeOf reads Health's nested shape", () => {
  // example-health's own backend: {"error":{"code":"step_up_required","message":"…","purpose":"…"}}, status 428
  // (src/lib/api/http-client.ts); Lullaby's /v1 routes use the same envelope with 403.
  const nested = (status: number, purpose?: string) =>
    new AuthApiError({ status, body: { error: { code: 'step_up_required', message: 'Confirm it is you', ...(purpose ? { purpose } : {}) } } });

  test('an AuthApiError with the nested body, 403 or 428', () => {
    expect(stepUpPurposeOf(nested(403, 'mfa_change'))).toBe('mfa_change');
    expect(stepUpPurposeOf(nested(428, 'account_delete'))).toBe('account_delete');
  });

  test("the app's own error class, by shape: the code and purpose only inside body.error", () => {
    const own = Object.assign(new Error('x'), { status: 428, body: { error: { code: 'step_up_required', purpose: 'factor_enrol' } } });
    expect(stepUpPurposeOf(own)).toBe('factor_enrol');
  });

  test('no purpose, an odd purpose, another code, or another status is not a step-up', () => {
    expect(stepUpPurposeOf(nested(403))).toBeUndefined();
    expect(stepUpPurposeOf(nested(403, 'Not A Purpose'))).toBeUndefined();
    expect(stepUpPurposeOf(new AuthApiError({ status: 403, body: { error: { code: 'forbidden', purpose: 'mfa_change' } } }))).toBeUndefined();
    expect(stepUpPurposeOf(nested(401, 'mfa_change'))).toBeUndefined();
  });

  test('withStepUp retries once on the nested shape', async () => {
    const seen: (string | undefined)[] = [];
    const out = await withStepUp(
      async (proof) => {
        seen.push(proof);
        if (!proof) throw nested(428, 'account_delete');
        return 'ok';
      },
      { getProof: async (purpose) => (purpose === 'account_delete' ? 'P' : 'wrong') },
    );
    expect(out).toBe('ok');
    expect(seen).toEqual([undefined, 'P']);
  });
});
