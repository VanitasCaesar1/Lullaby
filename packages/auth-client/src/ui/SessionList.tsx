import { useState } from 'react';
import type { ReactNode } from 'react';

import { cx, resolveLabels } from './labels';
import type { Labels } from './labels';
import type { DeviceSession } from './types';

export interface SessionListClassNames {
  root?: string;
  list?: string;
  item?: string;
  /** Added to the item that is this device. */
  current?: string;
  device?: string;
  badge?: string;
  meta?: string;
  actions?: string;
  button?: string;
  error?: string;
  empty?: string;
}

export interface SessionListProps {
  sessions: readonly DeviceSession[];
  /** Sign one device out. Reject with an Error to show its message. */
  onRevoke: (id: string) => Promise<void> | void;
  /** Sign every other device out. When given and there is another device, a button for it is shown. */
  onRevokeOthers?: () => Promise<unknown> | void;
  className?: string;
  classNames?: SessionListClassNames;
  labels?: Partial<Labels>;
  /** Replaces the text of a row (the sign-out button stays). */
  renderDevice?: (session: DeviceSession) => ReactNode;
  /** Formats a timestamp (default: the browser's locale). */
  formatTime?: (iso: string) => string;
}

export function deviceLabel(session: DeviceSession, fallback: string): string {
  if (session.device_name) return session.device_name;
  const parts = [session.browser, session.os].filter(Boolean);
  return parts.length > 0 ? parts.join(' on ') : fallback;
}

function placeOf(session: DeviceSession): string | undefined {
  return session.location || [session.city, session.country].filter(Boolean).join(', ') || undefined;
}

const defaultTime = (iso: string): string => {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
};

/** The devices a person is signed in on. Unstyled: `className`, `classNames` slots and `data-current` are the hooks. */
export function SessionList(props: SessionListProps): ReactNode {
  const labels = resolveLabels(props.labels);
  const cn = props.classNames ?? {};
  const format = props.formatTime ?? defaultTime;
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = async (key: string, action: () => Promise<unknown> | void): Promise<void> => {
    setBusy(key);
    setError(null);
    try {
      await action();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Something went wrong. Please try again.');
    } finally {
      setBusy(null);
    }
  };

  const others = props.sessions.filter((s) => !s.is_current);

  return (
    <div className={cx(props.className, cn.root)}>
      <ul className={cx(cn.list)}>
        {props.sessions.map((session) => {
          const name = deviceLabel(session, labels.unknownDevice);
          const place = placeOf(session);
          const when = session.last_used_at ?? session.last_used ?? session.created_at;
          return (
            <li key={session.id} className={cx(cn.item, session.is_current && cn.current)} data-current={session.is_current ? 'true' : 'false'}>
              {props.renderDevice ? (
                props.renderDevice(session)
              ) : (
                <div className={cx(cn.device)}>
                  <span>{name}</span>
                  {session.is_current ? <span className={cx(cn.badge)}>{labels.thisDevice}</span> : null}
                  <span className={cx(cn.meta)}>
                    {[place, when ? `${labels.lastUsed} ${format(when)}` : undefined].filter(Boolean).join(' · ')}
                  </span>
                </div>
              )}
              {session.is_current ? null : (
                <div className={cx(cn.actions)}>
                  <button
                    type="button"
                    className={cx(cn.button)}
                    aria-label={`${labels.signOutDevice} ${name}`}
                    disabled={busy !== null}
                    onClick={() => void run(session.id, () => props.onRevoke(session.id))}
                  >
                    {labels.signOutDevice}
                  </button>
                </div>
              )}
            </li>
          );
        })}
      </ul>
      {others.length === 0 ? <p className={cx(cn.empty)}>{labels.noOtherDevices}</p> : null}
      {props.onRevokeOthers && others.length > 0 ? (
        <button type="button" className={cx(cn.button)} disabled={busy !== null} onClick={() => void run('*', () => props.onRevokeOthers!())}>
          {labels.signOutOthers}
        </button>
      ) : null}
      {error ? (
        <p role="alert" className={cx(cn.error)}>
          {error}
        </p>
      ) : null}
    </div>
  );
}
