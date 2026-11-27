import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { EmptyState, Notice, SoftList, TintTag } from '@/components/soft/soft-kit'
import { ApiError, orgApi, type Domain, type DomainMethod, type Organization } from '@/lib/api'
import { fmt } from '@/lib/utils'
import { CheckCircle, Globe, Plus } from 'lucide-react'
import { CopyButton, Field, ListSkeleton, SelectField } from './shared'

const METHODS: { id: DomainMethod; label: string }[] = [
  { id: 'dns_text', label: 'DNS TXT record' },
  { id: 'dns_cname', label: 'DNS CNAME record' },
  { id: 'http_file', label: 'File on your website' },
]

/** What the check found, as a sentence. Codes come from POST .../domains/:id/verify. */
const DETAIL: Record<string, string> = {
  txt_not_found: 'We did not find the TXT record yet. DNS changes can take a few minutes to spread.',
  txt_mismatch: 'A TXT record exists at that name, but its value is not your verification token.',
  cname_not_found: 'We did not find the CNAME record yet. DNS changes can take a few minutes to spread.',
  cname_mismatch: 'A CNAME record exists at that name, but it does not point to the target shown.',
  http_not_found: 'We could not find the file. It must answer 200 over HTTPS at that exact address, without redirects.',
  http_mismatch: 'The file exists, but its content is not exactly your verification token.',
  dns_error: 'The DNS lookup failed or timed out. Try again in a minute.',
  http_error: 'We could not read the file: the site did not answer, is not public, or the file is over 4 KiB.',
}

/** The record to publish: label and value pairs, each copyable. */
function recordRows(d: Domain): { label: string; value: string }[] {
  const name = `_lullaby-verification.${d.domain}`
  switch (d.verification_method) {
    case 'dns_cname':
      return [
        { label: 'Type', value: 'CNAME' },
        { label: 'Name', value: name },
        { label: 'Target', value: d.cname_target ?? d.instructions },
      ]
    case 'http_file':
      return [
        { label: 'URL', value: `https://${d.domain}/.well-known/lullaby-verification.txt` },
        { label: 'File content', value: d.verification_token },
      ]
    default:
      return [
        { label: 'Type', value: 'TXT' },
        { label: 'Name', value: name },
        { label: 'Value', value: d.verification_token },
      ]
  }
}

function errorText(err: unknown): string {
  return err instanceof ApiError || err instanceof Error ? err.message : 'Something went wrong. Try again.'
}

export default function OrgDomains({ org }: { org: Organization }) {
  const [domains, setDomains] = useState<Domain[] | null>(null)
  const [newDomain, setNewDomain] = useState('')
  const [method, setMethod] = useState<DomainMethod>('dns_text')
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  // Per domain id: what the last check said (pending reason).
  const [notes, setNotes] = useState<Record<string, string>>({})

  const load = useCallback(async () => {
    try {
      setDomains(await orgApi.domains(org.id))
    } catch (err) {
      setDomains([])
      setError(errorText(err))
    }
  }, [org.id])

  useEffect(() => { setDomains(null); setNotes({}); setError(null); void load() }, [load])

  const add = async () => {
    const domain = newDomain.trim()
    if (!domain) return
    setBusy('add'); setError(null)
    try {
      await orgApi.addDomain(org.id, domain, method)
      setNewDomain('')
      await load()
    } catch (err) { setError(errorText(err)) } finally { setBusy(null) }
  }

  const verify = async (d: Domain) => {
    setBusy(d.id); setError(null)
    try {
      const res = await orgApi.verifyDomain(org.id, d.id)
      setNotes((n) => ({
        ...n,
        [d.id]: res.verified ? '' : (DETAIL[res.detail ?? ''] ?? 'The domain is not verified yet.'),
      }))
      await load()
    } catch (err) {
      // 429 (checked a moment ago), 409 (another organization holds it) and 503 carry their own text.
      setError(errorText(err))
    } finally { setBusy(null) }
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-end gap-2">
        <Field label="Domain" className="min-w-0 flex-1">
          <Input placeholder="example.com" value={newDomain} onChange={(e) => setNewDomain(e.target.value)} />
        </Field>
        <SelectField label="Method" value={method} options={METHODS} onChange={setMethod} className="w-48 shrink-0" />
        <Button onClick={add} loading={busy === 'add'}><Plus /> Add</Button>
      </div>
      <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">
        Verify a domain you own so people with an address on it can join through SSO. Shared mail
        providers such as gmail.com are not accepted.
      </p>

      <ErrorMessage error={error} />

      {domains === null ? <ListSkeleton rows={2} label="Loading domains" /> :
        domains.length === 0 ? <EmptyState title="No domains">Add one above to start verifying it.</EmptyState> : (
          <SoftList>
            {domains.map((d) => (
              <div key={d.id} className="py-2.5">
                <div className="flex min-h-10 items-center justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <Globe aria-hidden className="size-4 shrink-0 text-[var(--lx-fg-muted)]" />
                    <span className="truncate text-body font-medium">{d.domain}</span>
                  </div>
                  {d.verified
                    ? <TintTag tone="positive"><CheckCircle className="size-3" aria-hidden /> Verified{d.verified_at ? ` ${fmt.date(d.verified_at)}` : ''}</TintTag>
                    : <Button variant="outline" onClick={() => verify(d)} disabled={busy === d.id}>{busy === d.id ? 'Checking...' : 'Verify'}</Button>}
                </div>
                {!d.verified && (
                  <div className="mt-2 flex flex-col gap-2">
                    <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">
                      {d.verification_method === 'http_file'
                        ? 'Publish this file, then press Verify.'
                        : 'Add this record at your DNS provider, then press Verify.'}
                    </p>
                    <div className="flex flex-col divide-y divide-[var(--lx-border)] rounded-2xl bg-[var(--lx-bg-subtle)]">
                      {recordRows(d).map((row) => (
                        <div key={row.label} className="flex items-center gap-2 py-1.5 pl-3.5 pr-1.5">
                          <div className="min-w-0 flex-1">
                            <p className="m-0 text-caption leading-4 text-[var(--lx-fg-muted)]">{row.label}</p>
                            <p className="m-0 truncate font-mono text-label leading-5" title={row.value}>{row.value}</p>
                          </div>
                          <CopyButton text={row.value} label={`Copy ${row.label}`} />
                        </div>
                      ))}
                    </div>
                    {notes[d.id] && <Notice tone="warning">{notes[d.id]}</Notice>}
                  </div>
                )}
              </div>
            ))}
          </SoftList>
        )}
    </div>
  )
}
