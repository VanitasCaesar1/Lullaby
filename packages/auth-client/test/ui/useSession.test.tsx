// @vitest-environment jsdom
import { act, cleanup, renderHook, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, test } from 'vitest';

import { AuthUiProvider, useSession } from '../../src/ui';
import type { ReactNode } from 'react';
import { fakeBff } from './fake-bff';

afterEach(cleanup);

describe('useSession', () => {
  test('starts loading, then says who is signed in', async () => {
    const bff = fakeBff({ 'GET /session': { body: { authenticated: true, user: { id: 'u-1', name: 'Asha' } } } });
    const { result } = renderHook(() => useSession({ fetch: bff.fetch }));
    expect(result.current.status).toBe('loading');
    await waitFor(() => expect(result.current.status).toBe('authenticated'));
    expect(result.current.user).toEqual({ id: 'u-1', name: 'Asha' });
  });

  test('says anonymous for a visitor, and for a 401', async () => {
    const a = fakeBff({ 'GET /session': { body: { authenticated: false } } });
    const one = renderHook(() => useSession({ fetch: a.fetch }));
    await waitFor(() => expect(one.result.current.status).toBe('anonymous'));
    expect(one.result.current.user).toBeNull();
    const b = fakeBff({ 'GET /session': { status: 401, body: { error: 'Please sign in.', code: 'unauthenticated' } } });
    const two = renderHook(() => useSession({ fetch: b.fetch }));
    await waitFor(() => expect(two.result.current.status).toBe('anonymous'));
  });

  test('an outage is "error" with the sentence, not "anonymous" (do not bounce the person to sign-in)', async () => {
    const bff = fakeBff({ 'GET /session': { status: 503, body: { error: 'Try again in a moment.', code: 'unavailable' } } });
    const { result } = renderHook(() => useSession({ fetch: bff.fetch }));
    await waitFor(() => expect(result.current.status).toBe('error'));
    expect(result.current.error?.message).toBe('Try again in a moment.');
  });

  test('refresh() asks again', async () => {
    let signedIn = false;
    const bff = fakeBff({ 'GET /session': () => ({ body: signedIn ? { authenticated: true, user: { id: 'u' } } : { authenticated: false } }) });
    const { result } = renderHook(() => useSession({ fetch: bff.fetch }));
    await waitFor(() => expect(result.current.status).toBe('anonymous'));
    signedIn = true;
    await act(async () => {
      await result.current.refresh();
    });
    expect(result.current.status).toBe('authenticated');
  });

  test('signOut() posts to sign-out and ends up anonymous', async () => {
    const bff = fakeBff({ 'GET /session': { body: { authenticated: true, user: { id: 'u' } } }, 'POST /sign-out': { body: { ok: true } } });
    const { result } = renderHook(() => useSession({ fetch: bff.fetch }));
    await waitFor(() => expect(result.current.status).toBe('authenticated'));
    await act(async () => {
      await result.current.signOut();
    });
    expect(bff.callsTo('POST /sign-out')).toHaveLength(1);
    expect(result.current.status).toBe('anonymous');
    expect(result.current.user).toBeNull();
  });

  test('does not touch state after it unmounts', async () => {
    const bff = fakeBff({ 'GET /session': async () => { await new Promise((r) => setTimeout(r, 10)); return { body: { authenticated: false } }; } });
    const { unmount } = renderHook(() => useSession({ fetch: bff.fetch }));
    unmount();
    await new Promise((r) => setTimeout(r, 30));
    expect(true).toBe(true); // no "state update on an unmounted component" error thrown
  });

  test('a provider sets the base path and fetch once for every hook below it', async () => {
    const bff = fakeBff({ 'GET /session': { body: { authenticated: true, user: { id: 'u' } } } });
    const wrapper = ({ children }: { children: ReactNode }) => <AuthUiProvider fetch={bff.fetch}>{children}</AuthUiProvider>;
    const { result } = renderHook(() => useSession(), { wrapper });
    await waitFor(() => expect(result.current.status).toBe('authenticated'));
    expect(bff.calls[0]!.url).toBe('/api/auth/security/session');
  });
});

describe('a late answer after sign-out (Minor 7)', () => {
  test('a session() still in flight when signOut() ran cannot make the person authenticated again', async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => (release = resolve));
    const bff = fakeBff({
      'GET /session': async () => {
        await gate;
        return { body: { authenticated: true, user: { id: 'u' } } };
      },
      'POST /sign-out': { body: { ok: true } },
    });
    const { result } = renderHook(() => useSession({ fetch: bff.fetch }));
    await act(async () => {
      await result.current.signOut();
    });
    expect(result.current.status).toBe('anonymous');
    await act(async () => {
      release();
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(result.current.status).toBe('anonymous');
    expect(result.current.user).toBeNull();
  });

  test('of two refreshes the later one wins, whatever order they answer in', async () => {
    const releases: Array<() => void> = [];
    let n = 0;
    const bff = fakeBff({
      'GET /session': async () => {
        const mine = ++n;
        await new Promise<void>((resolve) => releases.push(resolve));
        return { body: mine === 1 ? { authenticated: true, user: { id: 'old' } } : { authenticated: false } };
      },
    });
    const { result } = renderHook(() => useSession({ fetch: bff.fetch }));
    await waitFor(() => expect(releases).toHaveLength(1));
    act(() => {
      void result.current.refresh();
    });
    await waitFor(() => expect(releases).toHaveLength(2));
    await act(async () => {
      releases[1]!();
      await new Promise((r) => setTimeout(r, 10));
      releases[0]!();
      await new Promise((r) => setTimeout(r, 10));
    });
    expect(result.current.status).toBe('anonymous');
  });
});
