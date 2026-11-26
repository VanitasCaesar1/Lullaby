import { useEffect, useId, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';

import { isCancelled, needsStepUp } from './errors';
import { cx, resolveLabels } from './labels';
import type { Labels } from './labels';
import { SessionList } from './SessionList';
import type { SessionListClassNames } from './SessionList';
import { ALL_SECTIONS, useSecurity } from './useSecurity';
import type { Resource, SecuritySection, UseSecurity, UseSecurityOptions } from './useSecurity';
import type { TotpSetup } from './types';

export interface SecurityCenterClassNames extends SessionListClassNames {
  /** Each `<section>`. */
  section?: string;
  /** Each section's `<h2>`. */
  heading?: string;
  subheading?: string;
  form?: string;
  field?: string;
  label?: string;
  input?: string;
  status?: string;
  qr?: string;
  secret?: string;
  codes?: string;
  code?: string;
  note?: string;
  activityList?: string;
  activityItem?: string;
  stepUp?: string;
}

export interface SecurityCenterProps extends UseSecurityOptions {
  className?: string;
  classNames?: SecurityCenterClassNames;
  labels?: Partial<Labels>;
  /** Which sections to show, in this order (default: all). */
  sections?: readonly SecuritySection[];
  formatTime?: (iso: string) => string;
}

const message = (error: unknown): string => (error instanceof Error ? error.message : 'Something went wrong. Please try again.');
const defaultTime = (iso: string): string => {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
};

interface Shared {
  s: UseSecurity;
  labels: Labels;
  cn: SecurityCenterClassNames;
  formatTime: (iso: string) => string;
}

function Section(props: { title: string; shared: Shared; children: ReactNode }): ReactNode {
  const id = useId();
  return (
    <section className={cx(props.shared.cn.section)} aria-labelledby={id}>
      <h2 id={id} className={cx(props.shared.cn.heading)}>
        {props.title}
      </h2>
      {props.children}
    </section>
  );
}

/** The state of a section's data: loading, an error with a way to retry, or `children` once it is there. */
function Loaded(props: { resource: Pick<Resource<unknown>, 'status' | 'error' | 'reload'>; shared: Shared; children: ReactNode }): ReactNode {
  const { resource, shared } = props;
  if (resource.status === 'error' && resource.error) {
    return (
      <div>
        <p role="alert" className={cx(shared.cn.error)}>
          {resource.error.message}
        </p>
        <button type="button" className={cx(shared.cn.button)} onClick={() => void resource.reload()}>
          {shared.labels.tryAgain}
        </button>
      </div>
    );
  }
  if (resource.status === 'loading' || resource.status === 'idle') return <p className={cx(shared.cn.status)}>{shared.labels.loading}</p>;
  return <>{props.children}</>;
}

function Field(props: { label: string; shared: Shared; children: (id: string) => ReactNode }): ReactNode {
  const id = useId();
  return (
    <div className={cx(props.shared.cn.field)}>
      <label htmlFor={id} className={cx(props.shared.cn.label)}>
        {props.label}
      </label>
      {props.children(id)}
    </div>
  );
}

function CodeInput(props: { id: string; value: string; onChange: (v: string) => void; shared: Shared }): ReactNode {
  return (
    <input
      id={props.id}
      className={cx(props.shared.cn.input)}
      type="text"
      inputMode="numeric"
      autoComplete="one-time-code"
      value={props.value}
      onChange={(e) => props.onChange(e.target.value)}
    />
  );
}

// ── password ───────────────────────────────────────────────────────────────────────────────────────────────────

function PasswordSection({ shared }: { shared: Shared }): ReactNode {
  const { s, labels, cn } = shared;
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string[] | null>(null);
  const check = useCheckThenRetry(shared);

  const change = async (): Promise<void> => {
    setBusy(true);
    setError(null);
    try {
      const out = await s.changePassword(current, next);
      setCurrent('');
      setNext('');
      setDone(out.warnings);
    } catch (failure) {
      if (!check.offer(failure, () => void change())) setError(message(failure));
    } finally {
      setBusy(false);
    }
  };

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setDone(null);
    if (!current || !next) {
      setError(labels.passwordFieldsMissing);
      return;
    }
    await change();
  };

  return (
    <Section title={labels.passwordTitle} shared={shared}>
      <form className={cx(cn.form)} onSubmit={(e) => void submit(e)}>
        <Field label={labels.currentPassword} shared={shared}>
          {(id) => <input id={id} className={cx(cn.input)} type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />}
        </Field>
        <Field label={labels.newPassword} shared={shared}>
          {(id) => <input id={id} className={cx(cn.input)} type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />}
        </Field>
        <button type="submit" className={cx(cn.button)} disabled={busy}>
          {labels.changePassword}
        </button>
      </form>
      {check.prompt}
      {error ? (
        <p role="alert" className={cx(cn.error)}>
          {error}
        </p>
      ) : null}
      {done ? (
        <div role="status" className={cx(cn.status)}>
          <p>{labels.passwordChanged}</p>
          {done.map((warning) => (
            <p key={warning}>{warning}</p>
          ))}
        </div>
      ) : null}
    </Section>
  );
}

// ── step-up ────────────────────────────────────────────────────────────────────────────────────────────────────

function StepUpPrompt(props: { shared: Shared; onConfirmed: () => void }): ReactNode {
  const { s, labels, cn } = props.shared;
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const headingId = useId();
  const canPasskey = s.passkeySupported && (s.passkeys.data?.length ?? 0) > 0;
  const canCode = s.totp.data?.enabled === true;

  const confirm = async (input: Parameters<typeof s.stepUp.confirm>[0]): Promise<void> => {
    setBusy(true);
    setError(null);
    try {
      await s.stepUp.confirm(input);
      setCode('');
      props.onConfirmed();
    } catch (failure) {
      if (!isCancelled(failure)) setError(message(failure));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div role="group" aria-labelledby={headingId} className={cx(cn.stepUp)}>
      <h3 id={headingId} className={cx(cn.subheading)}>
        {labels.stepUpTitle}
      </h3>
      <p>{labels.stepUpText}</p>
      {canPasskey ? (
        <button type="button" className={cx(cn.button)} disabled={busy} onClick={() => void confirm({ method: 'passkey' })}>
          {labels.stepUpWithPasskey}
        </button>
      ) : null}
      {canCode ? (
        <form
          className={cx(cn.form)}
          onSubmit={(e) => {
            e.preventDefault();
            void confirm({ method: 'totp', code });
          }}
        >
          <Field label={labels.stepUpCode} shared={props.shared}>
            {(id) => <CodeInput id={id} value={code} onChange={setCode} shared={props.shared} />}
          </Field>
          <button type="submit" className={cx(cn.button)} disabled={busy || code === ''}>
            {labels.stepUpConfirm}
          </button>
        </form>
      ) : null}
      <button type="button" className={cx(cn.button)} onClick={() => s.stepUp.cancel()}>
        {labels.stepUpCancel}
      </button>
      {error ? (
        <p role="alert" className={cx(cn.error)}>
          {error}
        </p>
      ) : null}
    </div>
  );
}

/**
 * For an action Treato ID may gate behind a check: `offer(failure, retry)` opens the check when `failure` is a
 * `step_up_required` (true: nothing more to say) and runs `retry` once the person has confirmed. Cancelling drops it.
 */
function useCheckThenRetry(shared: Shared): { offer: (failure: unknown, retry: () => void) => boolean; prompt: ReactNode } {
  const needed = shared.s.stepUp.needed;
  const [again, setAgain] = useState<(() => void) | null>(null);
  useEffect(() => {
    if (!needed) setAgain(null);
  }, [needed]);
  return {
    offer(failure, retry) {
      if (!needsStepUp(failure)) return false;
      setAgain(() => retry);
      return true;
    },
    prompt:
      again && needed ? (
        <StepUpPrompt
          shared={shared}
          onConfirmed={() => {
            const retry = again;
            setAgain(null);
            retry();
          }}
        />
      ) : null,
  };
}

// ── authenticator app ──────────────────────────────────────────────────────────────────────────────────────────

function BackupCodes(props: { codes: string[]; replaced: boolean; onSaved: () => void; shared: Shared }): ReactNode {
  const { labels, cn } = props.shared;
  return (
    <div className={cx(cn.codes)}>
      <h3 className={cx(cn.subheading)}>{labels.backupCodesTitle}</h3>
      <p className={cx(cn.note)}>{labels.backupCodesNote}</p>
      {props.replaced ? <p className={cx(cn.note)}>{labels.backupCodesReplaced}</p> : null}
      <ul>
        {props.codes.map((code) => (
          <li key={code} className={cx(cn.code)}>
            <code>{code}</code>
          </li>
        ))}
      </ul>
      <button type="button" className={cx(cn.button)} onClick={props.onSaved}>
        {labels.backupCodesSaved}
      </button>
    </div>
  );
}

type TotpMode = { kind: 'idle' } | { kind: 'enrolling'; setup: TotpSetup } | { kind: 'disabling' };

function TotpSection({ shared }: { shared: Shared }): ReactNode {
  const { s, labels, cn } = shared;
  const [mode, setMode] = useState<TotpMode>({ kind: 'idle' });
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState<{ list: string[]; replaced: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const check = useCheckThenRetry(shared);

  const attempt = async <R,>(run: () => Promise<R>, then: (out: R) => void, retryable = false): Promise<boolean> => {
    setBusy(true);
    setError(null);
    try {
      then(await run());
      return true;
    } catch (failure) {
      // Turning it off and new backup codes retry themselves after the check; setup has its own prompt (below).
      if (retryable && check.offer(failure, () => void attempt(run, then, true))) return false;
      if (!needsStepUp(failure) && !isCancelled(failure)) setError(message(failure));
      return false;
    } finally {
      setBusy(false);
    }
  };

  const startSetup = async (): Promise<void> => {
    setPending(true);
    const ok = await attempt(() => s.totpSetup(), (setup) => setMode({ kind: 'enrolling', setup }));
    if (ok) setPending(false);
  };

  const status = s.totp.data;
  const imageSafe = (src: string): boolean => src.startsWith('data:image/');

  return (
    <Section title={labels.totpTitle} shared={shared}>
      <Loaded resource={s.totp} shared={shared}>
        {codes ? (
          <BackupCodes codes={codes.list} replaced={codes.replaced} onSaved={() => setCodes(null)} shared={shared} />
        ) : mode.kind === 'enrolling' ? (
          <div>
            <p>{labels.totpScan}</p>
            {imageSafe(mode.setup.qr_code) ? <img className={cx(cn.qr)} src={mode.setup.qr_code} alt={labels.totpQrAlt} /> : null}
            <p>{labels.totpOrType}</p>
            <code className={cx(cn.secret)}>{mode.setup.secret}</code>
            <form
              className={cx(cn.form)}
              onSubmit={(e) => {
                e.preventDefault();
                void attempt(() => s.totpEnable(code), (list) => {
                  setCode('');
                  setMode({ kind: 'idle' });
                  setCodes({ list, replaced: false });
                });
              }}
            >
              <Field label={labels.totpCode} shared={shared}>
                {(id) => <CodeInput id={id} value={code} onChange={setCode} shared={shared} />}
              </Field>
              <button type="submit" className={cx(cn.button)} disabled={busy || code === ''}>
                {labels.totpConfirm}
              </button>
              <button type="button" className={cx(cn.button)} onClick={() => { setMode({ kind: 'idle' }); setCode(''); setError(null); }}>
                {labels.totpCancel}
              </button>
            </form>
          </div>
        ) : status?.enabled ? (
          <div>
            <p className={cx(cn.status)}>{labels.totpOn}</p>
            <p>{labels.backupCodesLeft(status.backup_codes_remaining)}</p>
            {mode.kind === 'disabling' ? (
              <form
                className={cx(cn.form)}
                onSubmit={(e) => {
                  e.preventDefault();
                  void attempt(() => s.totpDisable(code), () => {
                    setCode('');
                    setMode({ kind: 'idle' });
                  }, true);
                }}
              >
                <Field label={labels.totpDisableCode} shared={shared}>
                  {(id) => <CodeInput id={id} value={code} onChange={setCode} shared={shared} />}
                </Field>
                <button type="submit" className={cx(cn.button)} disabled={busy || code === ''}>
                  {labels.totpDisableConfirm}
                </button>
                <button type="button" className={cx(cn.button)} onClick={() => { setMode({ kind: 'idle' }); setCode(''); setError(null); }}>
                  {labels.totpCancel}
                </button>
              </form>
            ) : (
              <div>
                <button type="button" className={cx(cn.button)} onClick={() => setMode({ kind: 'disabling' })}>
                  {labels.totpDisable}
                </button>
                <button type="button" className={cx(cn.button)} disabled={busy} onClick={() => void attempt(() => s.regenerateBackupCodes(), (list) => setCodes({ list, replaced: true }), true)}>
                  {labels.backupCodesRegenerate}
                </button>
              </div>
            )}
          </div>
        ) : (
          <div>
            <p className={cx(cn.status)}>{labels.totpOff}</p>
            <button type="button" className={cx(cn.button)} disabled={busy} onClick={() => void startSetup()}>
              {labels.totpSetup}
            </button>
          </div>
        )}
      </Loaded>
      {pending && s.stepUp.needed ? <StepUpPrompt shared={shared} onConfirmed={() => void startSetup()} /> : null}
      {check.prompt}
      {error ? (
        <p role="alert" className={cx(cn.error)}>
          {error}
        </p>
      ) : null}
    </Section>
  );
}

// ── passkeys ───────────────────────────────────────────────────────────────────────────────────────────────────

function PasskeySection({ shared }: { shared: Shared }): ReactNode {
  const { s, labels, cn, formatTime } = shared;
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const check = useCheckThenRetry(shared);

  const add = async (): Promise<void> => {
    setBusy(true);
    setError(null);
    setPending(true);
    try {
      await s.addPasskey(name.trim() || labels.passkeyDefaultName);
      setName('');
      setPending(false);
    } catch (failure) {
      const needsCheck = needsStepUp(failure);
      if (!needsCheck) setPending(false);
      if (!needsCheck && !isCancelled(failure)) setError(message(failure));
    } finally {
      setBusy(false);
    }
  };

  const remove = async (id: string): Promise<void> => {
    setBusy(true);
    setError(null);
    try {
      await s.removePasskey(id);
    } catch (failure) {
      if (!check.offer(failure, () => void remove(id))) setError(message(failure));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title={labels.passkeysTitle} shared={shared}>
      <Loaded resource={s.passkeys} shared={shared}>
        {(s.passkeys.data?.length ?? 0) === 0 ? (
          <p className={cx(cn.empty)}>{labels.passkeysNone}</p>
        ) : (
          <ul className={cx(cn.list)}>
            {s.passkeys.data!.map((passkey) => (
              <li key={passkey.id} className={cx(cn.item)}>
                <span>{passkey.name}</span>
                <span className={cx(cn.meta)}>{`${labels.addedOn} ${formatTime(new Date(passkey.created_at * 1000).toISOString())}`}</span>
                <button type="button" className={cx(cn.button)} aria-label={`${labels.removePasskey} ${passkey.name}`} disabled={busy} onClick={() => void remove(passkey.id)}>
                  {labels.removePasskey}
                </button>
              </li>
            ))}
          </ul>
        )}
        {s.passkeySupported ? (
          <form
            className={cx(cn.form)}
            onSubmit={(e) => {
              e.preventDefault();
              void add();
            }}
          >
            <Field label={labels.passkeyName} shared={shared}>
              {(id) => <input id={id} className={cx(cn.input)} type="text" value={name} onChange={(e) => setName(e.target.value)} />}
            </Field>
            <button type="submit" className={cx(cn.button)} disabled={busy}>
              {labels.addPasskey}
            </button>
          </form>
        ) : (
          <p className={cx(cn.note)}>{labels.passkeyUnsupported}</p>
        )}
      </Loaded>
      {pending && s.stepUp.needed ? <StepUpPrompt shared={shared} onConfirmed={() => void add()} /> : null}
      {check.prompt}
      {error ? (
        <p role="alert" className={cx(cn.error)}>
          {error}
        </p>
      ) : null}
    </Section>
  );
}

// ── activity ───────────────────────────────────────────────────────────────────────────────────────────────────

function ActivitySection({ shared }: { shared: Shared }): ReactNode {
  const { s, labels, cn, formatTime } = shared;
  return (
    <Section title={labels.activityTitle} shared={shared}>
      <Loaded resource={{ status: s.activity.status, error: s.activity.error, reload: s.activity.reload }} shared={shared}>
        {s.activity.events.length === 0 ? (
          <p className={cx(cn.empty)}>{labels.activityNone}</p>
        ) : (
          <ul className={cx(cn.activityList)}>
            {s.activity.events.map((event) => (
              <li key={event.id} className={cx(cn.activityItem)} data-severity={event.severity}>
                <span>{event.description}</span>
                <span className={cx(cn.meta)}>{[event.location, formatTime(event.timestamp)].filter(Boolean).join(' · ')}</span>
              </li>
            ))}
          </ul>
        )}
        {s.activity.hasMore ? (
          <button type="button" className={cx(cn.button)} onClick={() => void s.activity.loadMore()}>
            {labels.showMore}
          </button>
        ) : null}
      </Loaded>
    </Section>
  );
}

// ── devices ────────────────────────────────────────────────────────────────────────────────────────────────────

function SessionsSection({ shared }: { shared: Shared }): ReactNode {
  const { s, labels, cn, formatTime } = shared;
  const check = useCheckThenRetry(shared);
  const revokeOthers = async (): Promise<void> => {
    try {
      await s.revokeOthers();
    } catch (failure) {
      // The check is shown below; the list says nothing until the person has confirmed and it is retried.
      if (!check.offer(failure, () => void revokeOthers().catch(() => undefined))) throw failure;
    }
  };
  return (
    <Section title={labels.sessionsTitle} shared={shared}>
      <Loaded resource={s.sessions} shared={shared}>
        <SessionList
          sessions={s.sessions.data ?? []}
          onRevoke={s.revokeSession}
          onRevokeOthers={revokeOthers}
          classNames={cn}
          labels={labels}
          formatTime={formatTime}
        />
      </Loaded>
      {check.prompt}
    </Section>
  );
}

/**
 * A whole security centre: devices, password, authenticator app with backup codes, passkeys, recent activity. It
 * talks to the app's own BFF routes (`basePath`, default `/api/auth/security`), so tokens never reach the browser.
 * Unstyled: nothing here sets a style or a class; the app themes it with `className`, `classNames` and `labels`.
 */
export function SecurityCenter(props: SecurityCenterProps): ReactNode {
  const sections = props.sections ?? ALL_SECTIONS;
  const s = useSecurity({ ...props, sections });
  const shared: Shared = { s, labels: resolveLabels(props.labels), cn: props.classNames ?? {}, formatTime: props.formatTime ?? defaultTime };
  const views: Record<SecuritySection, ReactNode> = {
    sessions: <SessionsSection key="sessions" shared={shared} />,
    password: <PasswordSection key="password" shared={shared} />,
    totp: <TotpSection key="totp" shared={shared} />,
    passkeys: <PasskeySection key="passkeys" shared={shared} />,
    activity: <ActivitySection key="activity" shared={shared} />,
  };
  return <div className={cx(props.className)}>{sections.map((name) => views[name])}</div>;
}

export { Field as SecurityField, PasswordSection, TotpSection, PasskeySection, ActivitySection, SessionsSection, StepUpPrompt, BackupCodes };
