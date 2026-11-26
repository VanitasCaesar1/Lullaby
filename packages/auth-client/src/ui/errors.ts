import { SecurityApiError } from './api';

/** The parts of a `PasskeyError` (from `/web`) the screens read. Matched by name: the ui and web entries are separate bundles. */
export interface PasskeyErrorLike extends Error {
  code: string;
  serverCode?: string;
  purpose?: string;
}

export function isPasskeyError(error: unknown): error is PasskeyErrorLike {
  return error instanceof Error && error.name === 'PasskeyError';
}

/** Whether an error says the action needs a step-up proof first. */
export function needsStepUp(error: unknown): boolean {
  if (error instanceof SecurityApiError) return error.code === 'step_up_required';
  return isPasskeyError(error) && error.serverCode === 'step_up_required';
}

/** The purpose the server named with a `step_up_required` refusal, if it named one. */
export function stepUpPurpose(error: unknown): string | undefined {
  if (!needsStepUp(error)) return undefined;
  return error instanceof SecurityApiError ? error.purpose : (error as PasskeyErrorLike).purpose;
}

/** The person closed the passkey prompt: not an error worth a message. */
export function isCancelled(error: unknown): boolean {
  return isPasskeyError(error) && error.code === 'cancelled';
}
