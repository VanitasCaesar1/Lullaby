// @vitest-environment jsdom
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, test, vi } from 'vitest';

import { SecurityCenter } from '../../src/ui';
import { BASE, device, fakeBff } from './fake-bff';

afterEach(cleanup);

const totpOff = { enabled: false, has_backup_codes: false, backup_codes_remaining: 0 };
const totpOn = { enabled: true, has_backup_codes: true, backup_codes_remaining: 6 };
const routes = (extra: Record<string, any> = {}) => ({ // eslint-disable-line @typescript-eslint/no-explicit-any
  'GET /sessions': { body: { sessions: [device({ id: 'cur', is_current: true, browser: 'Safari', os: 'macOS' }), device({ id: 'a', browser: 'Chrome', os: 'Windows' })] } },
  'GET /totp': { body: totpOff },
  'GET /passkeys': { body: { passkeys: [] } },
  'GET /activity': { body: { events: [{ id: 'e1', event_type: 'login', description: 'Signed in from Pune', severity: 'info', timestamp: '2027-02-01T09:00:00Z', location: 'Pune, IN' }], next_cursor: null, total: 1 } },
  ...extra,
});

async function open(extra: Record<string, any> = {}, props: Record<string, unknown> = {}) { // eslint-disable-line @typescript-eslint/no-explicit-any
  const bff = fakeBff(routes(extra));
  const user = userEvent.setup();
  const view = render(<SecurityCenter fetch={bff.fetch} {...props} />);
  await screen.findByText('Signed in from Pune');
  return { bff, user, ...view };
}

describe('layout', () => {
  test('has a section for devices, password, authenticator app, passkeys and activity, each with a heading', async () => {
    await open();
    for (const name of ['Where you are signed in', 'Password', 'Authenticator app', 'Passkeys', 'Recent activity']) {
      expect(screen.getByRole('heading', { name })).toBeTruthy();
    }
  });

  test('the app picks which sections show', async () => {
    const bff = fakeBff(routes());
    render(<SecurityCenter fetch={bff.fetch} sections={['sessions', 'password']} />);
    await screen.findByText(/Safari on macOS/);
    expect(screen.queryByRole('heading', { name: 'Passkeys' })).toBeNull();
    expect(bff.callsTo('GET /passkeys')).toHaveLength(0);
  });

  test('imposes no styling, and the app themes it through classNames', async () => {
    const bff = fakeBff(routes());
    const { container, rerender } = render(<SecurityCenter fetch={bff.fetch} />);
    await screen.findByText(/Safari on macOS/);
    expect(container.querySelector('[style]')).toBeNull();
    expect(container.querySelector('[class]')).toBeNull();
    rerender(<SecurityCenter fetch={bff.fetch} className="stack" classNames={{ section: 'panel', heading: 'h', button: 'btn', input: 'field' }} />);
    expect(container.querySelector('.stack')).toBeTruthy();
    expect(container.querySelectorAll('.panel').length).toBe(5);
    expect(container.querySelector('.btn')).toBeTruthy();
  });

  test('a section that cannot load says so with a way to try again', async () => {
    const bff = fakeBff(routes({ 'GET /passkeys': { status: 500, body: { error: 'We could not load your passkeys.' } } }));
    render(<SecurityCenter fetch={bff.fetch} />);
    const alert = await screen.findByText('We could not load your passkeys.');
    expect(alert.getAttribute('role')).toBe('alert');
    bff.set('GET /passkeys', { body: { passkeys: [{ id: 'p', name: 'Mac', created_at: 1, last_used_at: null }] } });
    await userEvent.click(within(alert.closest('section')!).getByRole('button', { name: 'Try again' }));
    await screen.findByText('Mac');
  });

  test('talks only to its base path', async () => {
    const { bff } = await open();
    expect(bff.calls.every((c) => c.url.startsWith(BASE))).toBe(true);
  });
});

describe('devices', () => {
  test('signing one out sends the request and removes the row', async () => {
    const { bff, user } = await open({ 'DELETE /sessions/a': { body: { ok: true } } });
    await user.click(screen.getByRole('button', { name: 'Sign out Chrome on Windows' }));
    await waitFor(() => expect(screen.queryByText(/Chrome on Windows/)).toBeNull());
    expect(bff.callsTo('DELETE /sessions/a')).toHaveLength(1);
  });

  test('signing out all other devices', async () => {
    const { bff, user } = await open({ 'POST /sessions/revoke-others': { body: { revoked_count: 1 } } });
    await user.click(screen.getByRole('button', { name: 'Sign out all other devices' }));
    await screen.findByText('You are not signed in anywhere else.');
    expect(bff.callsTo('POST /sessions/revoke-others')).toHaveLength(1);
  });
});

describe('password', () => {
  test('changes it and says so; the fields are cleared', async () => {
    const { bff, user } = await open({ 'POST /password': { body: { ok: true, warnings: [] } } });
    await user.type(screen.getByLabelText('Current password'), 'old-pass');
    await user.type(screen.getByLabelText('New password'), 'new-pass-123');
    await user.click(screen.getByRole('button', { name: 'Change password' }));
    expect((await screen.findByRole('status')).textContent).toContain('Your password was changed.');
    expect(bff.callsTo('POST /password')[0]!.body).toEqual({ current_password: 'old-pass', new_password: 'new-pass-123' });
    expect((screen.getByLabelText('Current password') as HTMLInputElement).value).toBe('');
  });

  test('a wrong current password shows the sentence and keeps what was typed', async () => {
    const { user } = await open({ 'POST /password': { status: 400, body: { error: 'That is not your current password.', code: 'wrong_password' } } });
    await user.type(screen.getByLabelText('Current password'), 'nope');
    await user.type(screen.getByLabelText('New password'), 'new-pass-123');
    await user.click(screen.getByRole('button', { name: 'Change password' }));
    expect((await screen.findByRole('alert')).textContent).toBe('That is not your current password.');
    expect((screen.getByLabelText('New password') as HTMLInputElement).value).toBe('new-pass-123');
  });

  test('does not send an empty form', async () => {
    const { bff, user } = await open();
    await user.click(screen.getByRole('button', { name: 'Change password' }));
    expect(bff.callsTo('POST /password')).toHaveLength(0);
  });

  test('password fields are password inputs with the right autocomplete', async () => {
    await open();
    expect(screen.getByLabelText('Current password').getAttribute('type')).toBe('password');
    expect(screen.getByLabelText('Current password').getAttribute('autocomplete')).toBe('current-password');
    expect(screen.getByLabelText('New password').getAttribute('autocomplete')).toBe('new-password');
  });
});

describe('authenticator app', () => {
  const setupRoute = { body: { qr_code: 'data:image/png;base64,AAA', qr_uri: 'otpauth://totp/Lullaby:a', secret: 'JBSWY3DPEHPK3PXP' } };

  test('set up: shows the QR and the secret, takes the code, then shows the backup codes once', async () => {
    const { bff, user } = await open({
      'POST /totp/setup': setupRoute,
      'POST /totp/enable': { body: { enabled: true, backup_codes: ['aaaa-1111', 'bbbb-2222'] } },
    });
    await user.click(screen.getByRole('button', { name: 'Set up authenticator app' }));
    const qr = await screen.findByRole('img', { name: /QR code/ });
    expect(qr.getAttribute('src')).toBe('data:image/png;base64,AAA');
    expect(screen.getByText('JBSWY3DPEHPK3PXP')).toBeTruthy();
    bff.set('GET /totp', { body: totpOn });
    await user.type(screen.getByLabelText('Code from your app'), '123456');
    await user.click(screen.getByRole('button', { name: 'Turn on' }));
    expect(await screen.findByText('aaaa-1111')).toBeTruthy();
    expect(screen.getByText('bbbb-2222')).toBeTruthy();
    expect(screen.getByText(/we will not show them again/i)).toBeTruthy();
    expect(bff.callsTo('POST /totp/enable')[0]!.body).toEqual({ code: '123456' });
    await user.click(screen.getByRole('button', { name: 'I have saved them' }));
    expect(screen.queryByText('aaaa-1111')).toBeNull();
  });

  test('only a data: image is shown as the QR (a server mistake cannot load a remote picture)', async () => {
    const { user } = await open({ 'POST /totp/setup': { body: { qr_code: 'https://evil.example/x.png', qr_uri: 'otpauth://x', secret: 'S' } } });
    await user.click(screen.getByRole('button', { name: 'Set up authenticator app' }));
    await screen.findByText('S');
    expect(screen.queryByRole('img', { name: /QR code/ })).toBeNull();
  });

  test('a wrong code shows the sentence and leaves the box open', async () => {
    const { user } = await open({ 'POST /totp/setup': setupRoute, 'POST /totp/enable': { status: 400, body: { error: 'That code is not right. Try the next one.', code: 'wrong_code' } } });
    await user.click(screen.getByRole('button', { name: 'Set up authenticator app' }));
    await user.type(await screen.findByLabelText('Code from your app'), '000000');
    await user.click(screen.getByRole('button', { name: 'Turn on' }));
    expect((await screen.findByRole('alert')).textContent).toBe('That code is not right. Try the next one.');
    expect(screen.getByLabelText('Code from your app')).toBeTruthy();
  });

  test('when it is on: says so, how many backup codes are left, and offers turn off and new codes', async () => {
    await open({ 'GET /totp': { body: totpOn } });
    expect(await screen.findByText('Turned on.')).toBeTruthy();
    expect(screen.getByText('6 backup codes left')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Turn off' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Make new backup codes' })).toBeTruthy();
  });

  test('turn off asks for a code, then sends it', async () => {
    const { bff, user } = await open({ 'GET /totp': { body: totpOn }, 'POST /totp/disable': { body: { disabled: true } } });
    await user.click(await screen.findByRole('button', { name: 'Turn off' }));
    await user.type(screen.getByLabelText('Code from your app or a backup code'), '654321');
    bff.set('GET /totp', { body: totpOff });
    await user.click(screen.getByRole('button', { name: 'Turn off authenticator app' }));
    await screen.findByText('Not turned on.');
    expect(bff.callsTo('POST /totp/disable')[0]!.body).toEqual({ code: '654321' });
  });

  test('new backup codes are shown once', async () => {
    const { user } = await open({ 'GET /totp': { body: totpOn }, 'POST /backup-codes/regenerate': { body: { codes: ['new1-aaaa', 'new2-bbbb'], count: 2 } } });
    await user.click(await screen.findByRole('button', { name: 'Make new backup codes' }));
    expect(await screen.findByText('new1-aaaa')).toBeTruthy();
    expect(screen.getByText(/Your old codes no longer work/)).toBeTruthy();
  });

  test('the account has a passkey: setup asks it is you first, with an authenticator code or a passkey, then carries on', async () => {
    const { bff, user } = await open({
      'GET /passkeys': { body: { passkeys: [{ id: 'p-1', name: 'Mac', created_at: 1, last_used_at: null }] } },
      'GET /totp': { body: totpOff },
      'POST /totp/setup': (call: { headers: Record<string, string> }) => (call.headers['x-lullaby-step-up'] ? setupRoute : { status: 403, body: { error: 'Confirm it is you first.', code: 'step_up_required' } }),
      'POST /step-up': { body: { proof: 'spt_proof', expires_in: 300, purpose: 'factor_enrol' } },
    }, { passkey: { isSupported: () => true, stepUp: vi.fn(async () => ({ proof: 'spt_pk', expires_in: 300, purpose: 'factor_enrol' })), register: vi.fn(), signIn: vi.fn() } });
    await screen.findByText('Mac');
    await user.click(screen.getByRole('button', { name: 'Set up authenticator app' }));
    expect(await screen.findByRole('heading', { name: 'Confirm it is you' })).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Use a passkey' }));
    expect(await screen.findByRole('img', { name: /QR code/ })).toBeTruthy();
    expect(bff.callsTo('POST /totp/setup')[1]!.headers['x-lullaby-step-up']).toBe('spt_pk');
  });
});

describe('passkeys', () => {
  const passkeys = { body: { passkeys: [{ id: 'p-1', name: 'My Mac', created_at: 1_800_000_000, last_used_at: null }] } };

  test('lists them and removes one', async () => {
    const { bff, user } = await open({ 'GET /passkeys': passkeys, 'DELETE /passkeys/p-1': { body: { ok: true } } });
    await screen.findByText('My Mac');
    await user.click(screen.getByRole('button', { name: 'Remove My Mac' }));
    await waitFor(() => expect(screen.queryByText('My Mac')).toBeNull());
    expect(bff.callsTo('DELETE /passkeys/p-1')).toHaveLength(1);
  });

  test('adds one through the passkey client with the name typed, then lists it', async () => {
    const register = vi.fn(async () => ({ id: 'p-9', name: 'Work laptop' }));
    const { bff, user } = await open({}, { passkey: { isSupported: () => true, register, stepUp: vi.fn(), signIn: vi.fn() } });
    bff.set('GET /passkeys', { body: { passkeys: [{ id: 'p-9', name: 'Work laptop', created_at: 1, last_used_at: null }] } });
    await user.type(screen.getByLabelText('Name for this passkey'), 'Work laptop');
    await user.click(screen.getByRole('button', { name: 'Add a passkey' }));
    await screen.findByText('Work laptop');
    expect(register).toHaveBeenCalledWith({ name: 'Work laptop', stepUpProof: undefined });
  });

  test('without passkey support in the browser, says so instead of a dead button', async () => {
    await open({}, { passkey: { isSupported: () => false, register: vi.fn(), stepUp: vi.fn(), signIn: vi.fn() } });
    expect(screen.queryByRole('button', { name: 'Add a passkey' })).toBeNull();
    expect(screen.getByText(/does not support passkeys/)).toBeTruthy();
  });
});

describe('activity', () => {
  test('shows the first page and loads more', async () => {
    const { bff, user } = await open({
      'GET /activity': { body: { events: [{ id: 'e1', event_type: 'login', description: 'Signed in from Pune', severity: 'info', timestamp: '2027-02-01T09:00:00Z' }], next_cursor: 'c2', total: 2 } },
    });
    bff.set('GET /activity', { body: { events: [{ id: 'e2', event_type: 'password_change', description: 'Password changed', severity: 'warning', timestamp: '2027-01-31T09:00:00Z' }], next_cursor: null, total: 2 } });
    await user.click(screen.getByRole('button', { name: 'Show more' }));
    await screen.findByText('Password changed');
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull();
  });
});

describe('the session ending under the person', () => {
  test('a 401 session_ended from any section calls onSignedOut so the app can send them to sign-in', async () => {
    const onSignedOut = vi.fn();
    const bff = fakeBff(routes({ 'GET /sessions': { status: 401, body: { error: 'Your session has ended. Please sign in again.', code: 'session_ended' } } }));
    render(<SecurityCenter fetch={bff.fetch} onSignedOut={onSignedOut} />);
    await waitFor(() => expect(onSignedOut).toHaveBeenCalled());
  });
});

describe('actions that Lullaby gates behind a check (M2)', () => {
  const gated = (purpose: string, ok: unknown) => (call: { headers: Record<string, string> }) =>
    call.headers['x-lullaby-step-up'] ? { body: ok } : { status: 403, body: { error: 'Confirm it is you first.', code: 'step_up_required', purpose } };
  const stepUp = (purpose: string) => ({ 'POST /step-up': { body: { proof: 'spt_proof', expires_in: 300, purpose } } });
  const confirmWithCode = async (user: ReturnType<typeof userEvent.setup>) => {
    expect(await screen.findByRole('heading', { name: 'Confirm it is you' })).toBeTruthy();
    await user.type(screen.getByLabelText('Code from your authenticator app'), '123456');
    await user.click(screen.getByRole('button', { name: 'Confirm' }));
  };

  test('turning the authenticator app off: the check opens for the purpose named, then the action is retried with the proof', async () => {
    const { bff, user } = await open({ 'GET /totp': { body: totpOn }, 'POST /totp/disable': gated('mfa_change', { disabled: true }), ...stepUp('mfa_change') });
    await user.click(screen.getByRole('button', { name: 'Turn off' }));
    await user.type(screen.getByLabelText(/code/i), '654321');
    await user.click(screen.getByRole('button', { name: 'Turn off authenticator app' }));
    // the check's own code field (the disable form's field is still on screen too)
    expect(await screen.findByRole('heading', { name: 'Confirm it is you' })).toBeTruthy();
    await user.type(screen.getByLabelText('Code from your authenticator app'), '123456');
    await user.click(screen.getByRole('button', { name: 'Confirm' }));
    await waitFor(() => expect(bff.callsTo('POST /totp/disable')).toHaveLength(2));
    expect(bff.callsTo('POST /step-up')[0]!.body).toMatchObject({ purpose: 'mfa_change' });
    expect(bff.callsTo('POST /totp/disable')[1]!.headers['x-lullaby-step-up']).toBe('spt_proof');
  });

  test('new backup codes, removing a passkey, signing the other devices out and changing the password do the same', async () => {
    const { bff, user } = await open({
      'GET /totp': { body: totpOn },
      'GET /passkeys': { body: { passkeys: [{ id: 'p-1', name: 'My Mac', created_at: 1_800_000_000, last_used_at: null }] } },
      'POST /backup-codes/regenerate': gated('mfa_change', { codes: ['n1'], count: 1 }),
      'DELETE /passkeys/p-1': gated('passkey_change', { ok: true }),
      'POST /sessions/revoke-others': gated('revoke_other_sessions', { revoked_count: 1 }),
      'POST /password': gated('password_change', { ok: true, warnings: [] }),
      'POST /step-up': (call: { body: { purpose: string } }) => ({ body: { proof: 'spt_proof', expires_in: 300, purpose: call.body.purpose } }),
    });
    await screen.findByText('My Mac');
    const settled = async (path: string) => waitFor(() => expect(bff.callsTo(path)).toHaveLength(2));

    await user.click(screen.getByRole('button', { name: 'Make new backup codes' }));
    await confirmWithCode(user);
    await settled('POST /backup-codes/regenerate');
    await user.click(await screen.findByRole('button', { name: /saved|done|continue/i }));

    await user.click(screen.getByRole('button', { name: /Remove My Mac/ }));
    await confirmWithCode(user);
    await settled('DELETE /passkeys/p-1');

    await user.click(screen.getByRole('button', { name: 'Sign out all other devices' }));
    await confirmWithCode(user);
    await settled('POST /sessions/revoke-others');

    await user.type(screen.getByLabelText('Current password'), 'old-pass');
    await user.type(screen.getByLabelText('New password'), 'new-pass-9');
    await user.click(screen.getByRole('button', { name: 'Change password' }));
    await confirmWithCode(user);
    await settled('POST /password');
    expect(bff.callsTo('POST /step-up').map((c) => c.body.purpose)).toEqual(['mfa_change', 'passkey_change', 'revoke_other_sessions', 'password_change']);
  });

  test('cancelling the check leaves no prompt and no retry behind', async () => {
    const { bff, user } = await open({ 'GET /totp': { body: totpOn }, 'POST /backup-codes/regenerate': gated('mfa_change', { codes: ['n1'], count: 1 }), ...stepUp('mfa_change') });
    await user.click(screen.getByRole('button', { name: 'Make new backup codes' }));
    expect(await screen.findByRole('heading', { name: 'Confirm it is you' })).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /Cancel/ }));
    expect(screen.queryByRole('heading', { name: 'Confirm it is you' })).toBeNull();
    expect(bff.callsTo('POST /backup-codes/regenerate')).toHaveLength(1);
  });
});
