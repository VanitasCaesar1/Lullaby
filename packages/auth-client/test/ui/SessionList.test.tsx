// @vitest-environment jsdom
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, test, vi } from 'vitest';

import { SessionList } from '../../src/ui';
import { device } from './fake-bff';

afterEach(cleanup);

const sessions = [
  device({ id: 'cur', is_current: true, browser: 'Safari', os: 'macOS', location: 'Mumbai, IN' }),
  device({ id: 'a', browser: 'Chrome', os: 'Windows', location: 'Pune, IN' }),
  device({ id: 'b', device_name: 'Asha\'s iPhone', browser: null, os: null, location: null, city: null, country: null }),
];

describe('SessionList', () => {
  test('lists every device, names this one, and shows where and when', () => {
    render(<SessionList sessions={sessions} onRevoke={vi.fn()} />);
    const items = screen.getAllByRole('listitem');
    expect(items).toHaveLength(3);
    expect(within(items[0]!).getByText('This device')).toBeTruthy();
    expect(within(items[0]!).getByText(/Safari on macOS/)).toBeTruthy();
    expect(within(items[0]!).getByText(/Mumbai, IN/)).toBeTruthy();
    expect(within(items[2]!).getByText(/Asha's iPhone/)).toBeTruthy();
  });

  test('has no sign-out button for this device, one for each other', () => {
    render(<SessionList sessions={sessions} onRevoke={vi.fn()} />);
    expect(screen.getAllByRole('button', { name: /^Sign out / })).toHaveLength(2);
    expect(screen.queryByRole('button', { name: /Sign out Safari/ })).toBeNull();
    expect(screen.getByRole('button', { name: 'Sign out Chrome on Windows' })).toBeTruthy();
  });

  test('signing one device out calls onRevoke with its id and disables the button while it works', async () => {
    let finish: () => void = () => {};
    const onRevoke = vi.fn(() => new Promise<void>((resolve) => (finish = resolve)));
    render(<SessionList sessions={sessions} onRevoke={onRevoke} />);
    const button = screen.getByRole('button', { name: 'Sign out Chrome on Windows' });
    await userEvent.click(button);
    expect(onRevoke).toHaveBeenCalledWith('a');
    expect((button as HTMLButtonElement).disabled).toBe(true);
    finish();
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
  });

  test('"Sign out all other devices" is offered only when there is another one', async () => {
    const onRevokeOthers = vi.fn(async () => {});
    const { rerender } = render(<SessionList sessions={sessions} onRevoke={vi.fn()} onRevokeOthers={onRevokeOthers} />);
    await userEvent.click(screen.getByRole('button', { name: 'Sign out all other devices' }));
    expect(onRevokeOthers).toHaveBeenCalledTimes(1);
    rerender(<SessionList sessions={[sessions[0]!]} onRevoke={vi.fn()} onRevokeOthers={onRevokeOthers} />);
    expect(screen.queryByRole('button', { name: 'Sign out all other devices' })).toBeNull();
    expect(screen.getByText('You are not signed in anywhere else.')).toBeTruthy();
  });

  test('a failed sign-out shows its sentence next to the list', async () => {
    const onRevoke = vi.fn(async () => {
      throw new Error('We could not sign that device out.');
    });
    render(<SessionList sessions={sessions} onRevoke={onRevoke} />);
    await userEvent.click(screen.getByRole('button', { name: 'Sign out Chrome on Windows' }));
    expect((await screen.findByRole('alert')).textContent).toBe('We could not sign that device out.');
  });

  test('imposes no styling: no style attributes and no class names, unless the app gives them', () => {
    const { container } = render(<SessionList sessions={sessions} onRevoke={vi.fn()} onRevokeOthers={vi.fn()} />);
    expect(container.querySelector('[style]')).toBeNull();
    expect(container.querySelector('[class]')).toBeNull();
  });

  test('the app themes it through className and slots', () => {
    const { container } = render(
      <SessionList
        sessions={sessions}
        onRevoke={vi.fn()}
        onRevokeOthers={vi.fn()}
        className="card"
        classNames={{ list: 'rows', item: 'row', current: 'row-current', button: 'btn', badge: 'pill' }}
      />,
    );
    expect(container.querySelector('.card')).toBeTruthy();
    expect(container.querySelectorAll('.row')).toHaveLength(3);
    expect(container.querySelectorAll('.row-current')).toHaveLength(1);
    expect(container.querySelectorAll('.btn').length).toBeGreaterThanOrEqual(3);
    expect(container.querySelector('.pill')?.textContent).toBe('This device');
  });

  test('words are the app\'s to change (labels), and each row says whether it is current for CSS and tests', () => {
    const { container } = render(<SessionList sessions={sessions} onRevoke={vi.fn()} labels={{ thisDevice: 'Ye device', signOutDevice: 'Log out' }} />);
    expect(screen.getByText('Ye device')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Log out Chrome on Windows' })).toBeTruthy();
    expect(container.querySelector('[data-current="true"]')).toBeTruthy();
  });

  test('a custom row renderer replaces the default text', () => {
    render(<SessionList sessions={sessions} onRevoke={vi.fn()} renderDevice={(s) => <span>custom {s.id}</span>} />);
    expect(screen.getByText('custom cur')).toBeTruthy();
  });
});
