import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Send, Settings2 } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import {
  Notice, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, TintTag,
} from '@/components/soft/soft-kit'
import {
  ConfirmDialog, Field, FormDialog, ListSkeleton, SelectField, type MintProof,
} from '@/components/dashboard/shared'
import { adminErrorText, getMessaging, resetMessaging, saveMessaging, testMessaging } from '@/lib/api-helpers'
import {
  CHANGE_PURPOSE, channelName, clearedSecrets, deliveryLine, destination, formFromView, providerLabel, saveRequest,
  secretFields, secretLines, sender, sourceTag, testOutcome, testTargetProblem, validateForm, type Channel,
  type ChannelView, type MessagingView, type Provider, type ProviderForm, type SmtpSecurity,
} from '@/lib/messaging'

const SECURITY: { id: SmtpSecurity; label: string }[] = [
  { id: 'starttls', label: 'STARTTLS (port 587)' },
  { id: 'tls', label: 'TLS (port 465)' },
  { id: 'none', label: 'None (a mail catcher on this machine)' },
]

function when(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
}

/** The quiet line under the provider: where it comes from. */
function sourceLine(view: ChannelView): string {
  if (view.source === 'database' && view.saved) return `Saved here ${when(view.saved.updated_at)}`
  if (view.source === 'environment') return 'From config.toml and the environment'
  return view.channel === 'email' ? 'No provider: email is not sent' : 'No provider: SMS codes are off'
}

/**
 * Email and SMS: which provider delivers each channel's messages (sign-in codes, links, alerts), where that comes from,
 * how the last delivery went, and every message Lullaby sends. A provider saved here wins over the environment and
 * takes effect without a restart. The rules (rows, the form, what it sends) are in `lib/messaging.ts`.
 */
export default function Messaging() {
  const [data, setData] = useState<MessagingView | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [notice, setNotice] = useState<{ tone: 'positive' | 'error'; text: string } | null>(null)
  const [form, setForm] = useState<{ channel: Channel; values: ProviderForm } | null>(null)
  const [saving, setSaving] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)
  const [test, setTest] = useState<{ channel: Channel; to: string } | null>(null)
  const [testing, setTesting] = useState(false)
  const [testError, setTestError] = useState<string | null>(null)
  const [toReset, setToReset] = useState<Channel | null>(null)
  const [resetting, setResetting] = useState(false)
  const [resetError, setResetError] = useState<string | null>(null)

  const load = useCallback(() => {
    getMessaging()
      .then((d) => { setData(d); setLoadError(null) })
      .catch((err) => setLoadError(adminErrorText(err)))
  }, [])
  useEffect(() => { load() }, [load])

  const patch = (p: Partial<ProviderForm>) => setForm((f) => (f ? { ...f, values: { ...f.values, ...p } } : f))
  const patchSecret = (name: string, value: string) =>
    setForm((f) => (f ? { ...f, values: { ...f.values, secrets: { ...f.values.secrets, [name]: value } } } : f))

  const openForm = (channel: Channel) => {
    if (!data) return
    setFormError(null)
    setForm({ channel, values: formFromView(data[channel]) })
  }

  const submit = async (mintProof: MintProof) => {
    if (!form || !data) return
    const view = data[form.channel]
    const invalid = validateForm(view, form.channel, form.values, data.production)
    if (invalid) { setFormError(invalid); return }
    setSaving(true); setFormError(null)
    try {
      const proof = await mintProof()
      const saved = await saveMessaging(form.channel, saveRequest(form.channel, form.values), proof)
      setForm((f) => (f ? { ...f, values: clearedSecrets(f.values) } : f))
      setForm(null)
      setData((d) => (d ? { ...d, [form.channel]: saved } : d))
      setNotice({ tone: 'positive', text: `${channelName(form.channel)} now goes through ${providerLabel(saved.provider)}.` })
    } catch (err) {
      setFormError(adminErrorText(err))
    } finally { setSaving(false) }
  }

  const sendTest = async () => {
    if (!test) return
    const problem = testTargetProblem(test.channel, test.to)
    if (problem) { setTestError(problem); return }
    setTesting(true); setTestError(null)
    try {
      const answer = await testMessaging(test.channel, test.to.trim())
      setNotice(testOutcome(test.channel, test.to, answer))
      setTest(null)
      load()
    } catch (err) { setTestError(adminErrorText(err)) } finally { setTesting(false) }
  }

  const reset = async (proof?: string) => {
    if (!toReset) return
    setResetting(true); setResetError(null)
    try {
      const view = await resetMessaging(toReset, proof)
      setData((d) => (d ? { ...d, [toReset]: view } : d))
      setNotice({ tone: 'positive', text: `${channelName(toReset)} runs from the environment again.` })
      setToReset(null)
    } catch (err) { setResetError(adminErrorText(err)) } finally { setResetting(false) }
  }

  const header = <SoftPageHeader title="Email and SMS" subtitle="The providers that deliver sign-in codes, links and security alerts." />

  if (loadError) {
    return <SoftPage>{header}<ErrorMessage error={`Could not load the email and SMS settings: ${loadError}`} /></SoftPage>
  }
  if (!data) {
    return <SoftPage>{header}<ListSkeleton rows={4} label="Loading email and SMS settings" /></SoftPage>
  }

  const channelSection = (channel: Channel) => {
    const view = data[channel]
    const settings = view.source === 'database' && view.saved ? view.saved.settings : view.environment.settings
    const tag = sourceTag(view)
    const where = destination(view.provider, settings)
    const from = channel === 'email' ? sender(settings) : null
    const delivery = deliveryLine(view)
    return (
      <SoftSection
        key={channel}
        title={channelName(channel)}
        action={(
          <>
            <Button variant="ghost" size="sm" aria-label={`Send a test ${channel === 'email' ? 'email' : 'SMS'}`} disabled={!view.provider} title={view.provider ? undefined : 'No provider to test'} onClick={() => { setTestError(null); setTest({ channel, to: '' }) }}>
              <Send /> <span className="max-sm:sr-only">Send test</span>
            </Button>
            <Button variant="outline" size="sm" aria-label={`${view.saved ? 'Change' : 'Set'} the ${channel === 'email' ? 'email' : 'SMS'} provider`} onClick={() => openForm(channel)}>
              <Settings2 /> <span className="max-sm:sr-only">{view.saved ? 'Change' : 'Set provider'}</span>
            </Button>
          </>
        )}
        footnote={view.saved ? (
          <>
            Saved here, so it wins over config.toml and the environment.{' '}
            <button type="button" className="cursor-pointer font-medium text-[var(--lx-accent-fg)] outline-none hover:underline focus-visible:underline" onClick={() => { setResetError(null); setToReset(channel) }}>
              Use the environment instead
            </button>
          </>
        ) : null}
      >
        {view.load_error && (
          <Notice tone="error">
            The provider saved here is not in use: {view.load_error}. {channelName(channel)} runs from the environment until it is saved again.
          </Notice>
        )}
        <SoftList>
          <SoftListRow
            title={providerLabel(view.provider)}
            subtitle={sourceLine(view)}
            trailing={<TintTag tone={tag.tone}>{tag.label}</TintTag>}
          />
          {from && <SoftListRow title="Sender" subtitle={<span className="break-all">{from}</span>} />}
          {where && <SoftListRow title="Sends to" subtitle={<span className="break-all">{where}</span>} />}
          {secretLines(view).map((s) => (
            <SoftListRow key={s.label} title={s.label} detail={s.text} />
          ))}
          {delivery && (
            <SoftListRow
              title="Last delivery"
              subtitle={<span className="break-words">{delivery.text}</span>}
              trailing={<TintTag tone={delivery.tone}>{delivery.tone === 'error' ? 'Failed' : 'Delivered'}</TintTag>}
            />
          )}
        </SoftList>
      </SoftSection>
    )
  }

  const formView = form ? data[form.channel] : null
  const secrets = form && formView ? secretFields(formView, form.channel, form.values) : []
  const providerOptions = formView
    ? formView.providers.filter((p) => p.allowed).map((p) => ({ id: p.id, label: providerLabel(p.id) }))
    : []
  const testView = test ? data[test.channel] : null

  return (
    <SoftPage>
      {header}
      {notice && <Notice tone={notice.tone}>{notice.text}</Notice>}
      {!data.secrets_encrypted && (
        <Notice tone="warning">SECRETS_MASTER_KEYS is not set, so keys saved here are stored unencrypted.</Notice>
      )}

      {channelSection('email')}
      {channelSection('sms')}

      <SoftSection title="Messages" footnote="Each message goes through its channel's provider. With no email provider, mail is skipped; with no SMS provider, phone codes are off.">
        <SoftList>
          {data.message_kinds.map((k) => (
            <SoftListRow
              key={k.id}
              title={<span className="whitespace-normal">{k.name}</span>}
              subtitle={k.description}
              trailing={<TintTag>{channelName(k.channel)}</TintTag>}
            />
          ))}
        </SoftList>
      </SoftSection>

      <FormDialog
        open={!!form}
        wide
        title={form ? `${channelName(form.channel)} provider` : ''}
        formId="messaging-form"
        submitLabel="Save"
        busy={saving}
        error={formError}
        stepUp={CHANGE_PURPOSE}
        onSubmit={submit}
        onClose={() => setForm(null)}
      >
        {form && formView && (
          <>
            <SelectField
              label="Provider"
              value={form.values.provider}
              options={providerOptions}
              onChange={(provider: Provider) => patch({ provider, secrets: {} })}
            />
            {form.channel === 'email' && (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <Field label="Sender address">
                  <Input type="email" autoComplete="off" placeholder="no-reply@example.com" value={form.values.from_email} onChange={(e) => patch({ from_email: e.target.value })} required />
                </Field>
                <Field label="Sender name (optional)" hint="Default: the product name">
                  <Input maxLength={100} value={form.values.from_name} onChange={(e) => patch({ from_name: e.target.value })} />
                </Field>
              </div>
            )}
            {form.values.provider === 'resend' && (
              <Notice tone="info">The sender address's domain must be verified in Resend, or Resend refuses the mail.</Notice>
            )}
            {form.values.provider === 'smtp' && (
              <>
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-[1fr_8rem]">
                  <Field label="SMTP host">
                    <Input autoComplete="off" placeholder="smtp.example.com" value={form.values.smtp_host} onChange={(e) => patch({ smtp_host: e.target.value })} required />
                  </Field>
                  <Field label="Port (optional)">
                    <Input inputMode="numeric" className="tabular-nums" placeholder={form.values.smtp_security === 'tls' ? '465' : form.values.smtp_security === 'none' ? '25' : '587'} value={form.values.smtp_port} onChange={(e) => patch({ smtp_port: e.target.value })} />
                  </Field>
                </div>
                <SelectField label="Encryption" value={form.values.smtp_security} options={SECURITY} onChange={(smtp_security) => patch({ smtp_security })} />
                <Field label="User name (optional)">
                  <Input autoComplete="off" value={form.values.smtp_username} onChange={(e) => patch({ smtp_username: e.target.value })} />
                </Field>
              </>
            )}
            {form.values.provider === 'webhook' && (
              <Field label="Webhook URL" hint={`Lullaby POSTs signed JSON to it: ${form.channel === 'email' ? 'the message kind, recipient, subject, HTML and text' : 'the number, text, code and purpose'}.`}>
                <Input type="url" autoComplete="off" placeholder="https://messages.example.com/lullaby" value={form.values.webhook_url} onChange={(e) => patch({ webhook_url: e.target.value })} required />
              </Field>
            )}
            {form.values.provider === 'twilio' && (
              <>
                <Field label="Account SID">
                  <Input autoComplete="off" spellCheck={false} placeholder="AC…" value={form.values.twilio_account_sid} onChange={(e) => patch({ twilio_account_sid: e.target.value })} required />
                </Field>
                <SelectField
                  label="Send from"
                  value={form.values.twilio_sender}
                  options={[{ id: 'from', label: 'A phone number' }, { id: 'service', label: 'A messaging service' }]}
                  onChange={(twilio_sender) => patch({ twilio_sender })}
                />
                {form.values.twilio_sender === 'from' ? (
                  <Field label="Sender number">
                    <Input type="tel" autoComplete="off" placeholder="+14155550100" value={form.values.twilio_from} onChange={(e) => patch({ twilio_from: e.target.value })} required />
                  </Field>
                ) : (
                  <Field label="Messaging service SID">
                    <Input autoComplete="off" spellCheck={false} placeholder="MG…" value={form.values.twilio_messaging_service_sid} onChange={(e) => patch({ twilio_messaging_service_sid: e.target.value })} required />
                  </Field>
                )}
              </>
            )}
            {form.values.provider === 'message_central' && (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-[1fr_10rem]">
                <Field label="Customer id">
                  <Input autoComplete="off" value={form.values.message_central_customer_id} onChange={(e) => patch({ message_central_customer_id: e.target.value })} required />
                </Field>
                <Field label="Account country code" hint="Digits only, such as 44">
                  <Input inputMode="numeric" className="tabular-nums" maxLength={3} value={form.values.message_central_country} onChange={(e) => patch({ message_central_country: e.target.value })} required />
                </Field>
              </div>
            )}
            {form.values.provider === 'log' && (
              <Notice tone="warning">Messages, codes included, go to the server log and nowhere else. For local development only.</Notice>
            )}
            {secrets.map((s) => (
              <Field key={s.spec.name} label={s.spec.label} hint={s.hint || undefined}>
                <Input
                  type="password"
                  autoComplete="new-password"
                  spellCheck={false}
                  value={form.values.secrets[s.spec.name] ?? ''}
                  onChange={(e) => patchSecret(s.spec.name, e.target.value)}
                  required={s.required}
                />
              </Field>
            ))}
          </>
        )}
      </FormDialog>

      <FormDialog
        open={!!test}
        title={test ? `Send a test ${test.channel === 'email' ? 'email' : 'SMS'}` : ''}
        formId="messaging-test"
        submitLabel="Send test"
        busy={testing}
        error={testError}
        onSubmit={() => { void sendTest() }}
        onClose={() => setTest(null)}
      >
        {test && testView && (
          <>
            <p className="m-0 text-body leading-6 text-[var(--lx-fg-muted)]">
              {testView.provider === 'message_central'
                ? 'Message Central sends one of its own verification codes; it is never checked.'
                : `One message with no code or link, through ${providerLabel(testView.provider)}.`}
            </p>
            <Field label="Send to">
              <Input
                type={test.channel === 'email' ? 'email' : 'tel'}
                autoComplete={test.channel === 'email' ? 'email' : 'tel'}
                placeholder={test.channel === 'email' ? 'you@example.com' : '+14155550100'}
                value={test.to}
                onChange={(e) => setTest((t) => (t ? { ...t, to: e.target.value } : t))}
                required
              />
            </Field>
          </>
        )}
      </FormDialog>

      <ConfirmDialog
        isOpen={!!toReset}
        title="Use the environment's settings"
        confirmLabel="Remove saved provider"
        stepUp={CHANGE_PURPOSE}
        pending={resetting}
        error={resetError}
        onConfirm={reset}
        onCancel={() => setToReset(null)}
      >
        <p>
          Remove the {toReset ? channelName(toReset).toLowerCase() : ''} provider saved here?{' '}
          {toReset && data[toReset].environment.provider
            ? `${channelName(toReset)} goes back to ${providerLabel(data[toReset].environment.provider)} from config.toml and the environment.`
            : `Nothing is set in the environment, so ${toReset === 'sms' ? 'phone codes stop' : 'mail stops'} until a provider is saved again.`}
        </p>
      </ConfirmDialog>
    </SoftPage>
  )
}
