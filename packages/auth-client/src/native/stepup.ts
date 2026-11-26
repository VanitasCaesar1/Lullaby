/** Treato ID's header for a step-up proof, on the route that asked for it. */
export const STEP_UP_HEADER = 'X-Treato-Step-Up';

/** A proof Treato ID minted for one purpose. */
export interface StepUpProof {
  token: string;
  purpose: string;
  /** Epoch ms. */
  expiresAt: number;
}

export const stepUpHeaders = (proof: string | undefined): Record<string, string> => (proof ? { [STEP_UP_HEADER]: proof } : {});

const PURPOSE = /^[a-z][a-z0-9_]{0,63}$/;
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * The purpose a `step_up_required` refusal names, or `undefined` when the error is anything else (or names no purpose, or
 * an odd one). Reads `AuthApiError` and, by shape, the app's own error (`status`, `code`, `body.purpose` or `purpose`).
 * Both bodies are read: Treato ID's `{ error: 'step_up_required', purpose }` (403) and Health's nested
 * `{ error: { code: 'step_up_required', purpose } }` (treato-health's backend answers it with 428, Treato ID's `/v1`
 * routes with 403).
 */
export function stepUpPurposeOf(error: unknown): string | undefined {
  if (!isRecord(error) && !(error instanceof Error)) return undefined;
  const e = error as { status?: unknown; code?: unknown; body?: unknown; purpose?: unknown };
  if (e.status !== 403 && e.status !== 428) return undefined;
  const body = isRecord(e.body) ? e.body : undefined;
  const nested = body && isRecord(body.error) ? body.error : undefined;
  const code = e.code ?? nested?.code;
  if (code !== 'step_up_required') return undefined;
  const raw = [body?.purpose, nested?.purpose, e.purpose].find((value) => typeof value === 'string');
  return typeof raw === 'string' && PURPOSE.test(raw) ? raw : undefined;
}

export interface WithStepUpOptions {
  /** Mints a proof for the purpose Treato ID named (a passkey or authenticator prompt). Rejecting (a cancel) ends the call. */
  getProof: (purpose: string) => Promise<string | StepUpProof>;
  /** A proof already held for this call: sent on the first try. */
  proof?: string;
}

/**
 * Runs `run`; when it fails with `403 step_up_required` naming a purpose, mints a proof for that purpose and runs it
 * once more with the proof. The retry is bounded to one: whatever the second run does, it is the answer.
 */
export async function withStepUp<T>(run: (proof?: string) => Promise<T>, options: WithStepUpOptions): Promise<T> {
  try {
    return await run(options.proof);
  } catch (error) {
    const purpose = stepUpPurposeOf(error);
    if (!purpose) throw error;
    const proof = await options.getProof(purpose);
    return run(typeof proof === 'string' ? proof : proof.token);
  }
}

/** One held proof, for one purpose, used once, until it expires: what a screen keeps between the prompt and the call. */
export function createStepUpProofs(now: () => number = Date.now) {
  let held: StepUpProof | null = null;
  return {
    set(proof: StepUpProof): void {
      held = proof;
    },
    /** The token for `purpose`, spent by taking it. Taking for another purpose drops the held proof too. */
    take(purpose: string): string | undefined {
      const proof = held;
      held = null;
      return proof && proof.purpose === purpose && proof.expiresAt > now() ? proof.token : undefined;
    },
    clear(): void {
      held = null;
    },
  };
}
