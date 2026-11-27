import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { KeyRound, RefreshCw, Users } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Card, Notice, SoftList, SoftListRow, SoftRows, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'
import { directoryApi } from '@/lib/api/directory'
import { describeError } from '@/lib/errors'
import {
  MAX_LIVE_TOKENS, TOKEN_ONCE_NOTE, attentionLines, directoryUnavailable, errorLine, linkStateLabel, liveTokens,
  noDirectoryYet, stateCopy, tokenLine, type DirectoryGroup, type DirectorySummary, type DirectoryUser,
} from '@/lib/scimAdmin'
import { ConfirmDialog, CopyValue, Field, FormDialog, ListSkeleton } from './shared'

const PAGE = 25
const FORM_ID = 'make-directory-token'

/**
 * "Directory sync": an owner connects the organization's identity provider (Entra ID, Okta) so its people and groups
 * arrive by SCIM. This card shows the directory's state, its tokens and what arrived; making the directory and a token
 * needs an anchored `scim_manage` proof for this organization. While the server has directory sync switched off the
 * card is not shown at all.
 */
export default function DirectorySyncCard({ orgId, orgName, canManage }: { orgId: string; orgName: string; canManage: boolean }) {
  const [summary, setSummary] = useState<DirectorySummary | null | undefined>(undefined)
  const [hidden, setHidden] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [creating, setCreating] = useState(false)
  const [tokenDialog, setTokenDialog] = useState(false)
  const [label, setLabel] = useState('')
  const [formError, setFormError] = useState<string | null>(null)
  const [fresh, setFresh] = useState<string | null>(null)
  const [revoking, setRevoking] = useState<string | null>(null)
  const [users, setUsers] = useState<DirectoryUser[]>([])
  const [userTotal, setUserTotal] = useState(0)
  const [groups, setGroups] = useState<DirectoryGroup[]>([])

  const load = useCallback(async () => {
    try {
      const res = await directoryApi.get(orgId)
      setSummary(res); setHidden(false)
      const [u, g] = await Promise.all([directoryApi.users(orgId, 0, PAGE), directoryApi.groups(orgId, 0, PAGE)])
      setUsers(u.users); setUserTotal(u.total); setGroups(g.groups)
    } catch (err) {
      if (directoryUnavailable(err)) { setHidden(true); setSummary(null); return }
      if (noDirectoryYet(err)) { setSummary(null); return }
      setSummary(null); setError(describeError(err, 'Could not load directory sync.'))
    }
  }, [orgId])

  useEffect(() => { setSummary(undefined); setHidden(false); setError(null); setFresh(null); void load() }, [load])

  const moreUsers = async () => {
    try {
      const res = await directoryApi.users(orgId, users.length, PAGE)
      setUsers((cur) => [...cur, ...res.users]); setUserTotal(res.total)
    } catch (err) { setError(describeError(err, 'Could not load more people.')) }
  }

  const create = async (proof?: string) => {
    setBusy(true); setError(null)
    try {
      await directoryApi.create(orgId, proof)
      setCreating(false)
      await load()
    } catch (err) { setError(describeError(err, 'Could not set up directory sync.')) } finally { setBusy(false) }
  }

  const makeToken = async (mintProof: () => Promise<string | undefined>) => {
    setBusy(true); setFormError(null)
    try {
      const proof = await mintProof()
      const res = await directoryApi.createToken(orgId, label.trim(), proof)
      setFresh(res.token); setTokenDialog(false); setLabel('')
      await load()
    } catch (err) { setFormError(describeError(err, 'Could not make the token.')) } finally { setBusy(false) }
  }

  const revoke = async (proof?: string) => {
    if (!revoking) return
    setBusy(true); setError(null)
    try {
      await directoryApi.revokeToken(orgId, revoking, proof)
      setRevoking(null)
      await load()
    } catch (err) { setError(describeError(err, 'Could not revoke the token.')) } finally { setBusy(false) }
  }

  if (hidden) return null
  const copy = summary ? stateCopy(summary.state, summary.resume_state) : null
  const live = summary ? liveTokens(summary.tokens) : []
  const attention = summary ? attentionLines(summary) : []

  return (
    <SoftSection
      title="Directory sync"
      footnote="Connect Entra ID or Okta so your people and groups arrive on their own. Lullaby never changes an owner's access from the directory; everyone else, administrators included, follows it."
    >
      <Tray>
        <Card className="flex flex-col gap-3">
          <ErrorMessage error={error} />
          {summary === undefined ? <ListSkeleton rows={1} label="Loading directory sync" /> : summary === null ? (
            <>
              <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">Directory sync is not set up. {canManage ? 'Set it up to get a connection address and a token for your identity provider.' : 'An owner can set it up.'}</p>
              {canManage && <div><Button onClick={() => { setError(null); setCreating(true) }}><RefreshCw aria-hidden /> Set up directory sync</Button></div>}
            </>
          ) : (
            <>
              {copy && <Notice tone={copy.tone} title={copy.label}><p className="m-0">{copy.detail}</p></Notice>}
              {attention.length > 0 && (
                <Notice tone="warning" title="Needs a look"><ul className="m-0 list-disc pl-5 text-label">{attention.map((l) => <li key={l}>{l}</li>)}</ul></Notice>
              )}
              <SoftRows rows={[
                { label: 'People', value: `${summary.counts.active} active of ${summary.counts.users}` },
                { label: 'Groups', value: summary.counts.groups },
                { label: 'Seat changes waiting', value: summary.queue.pending },
              ]} />
              <Field label="Connection address" hint="Paste it into your identity provider as the tenant URL.">
                <CopyValue value={summary.base_url} label="Copy the connection address" />
              </Field>
              {fresh && (
                <Notice tone="positive" title="Your new token">
                  <p className="m-0 mb-2">{TOKEN_ONCE_NOTE}</p>
                  <CopyValue value={fresh} label="Copy the token" />
                </Notice>
              )}
              <div className="flex flex-col">
                {summary.tokens.map((t) => (
                  <div key={t.id} className="flex min-h-11 items-center justify-between gap-3 border-t border-[var(--lx-border)] py-2 first:border-t-0">
                    <span className="min-w-0 text-body-sm leading-5"><KeyRound aria-hidden className="mr-1.5 inline size-4 text-[var(--lx-fg-muted)]" />{tokenLine(t)}</span>
                    {canManage && !t.revoked_at && <Button variant="outline" size="sm" onClick={() => { setError(null); setRevoking(t.id) }}>Revoke</Button>}
                  </div>
                ))}
              </div>
              {canManage && (
                <div>
                  <Button variant="outline" disabled={live.length >= MAX_LIVE_TOKENS} onClick={() => { setLabel(''); setFormError(null); setTokenDialog(true) }}>
                    <KeyRound aria-hidden /> Make a token
                  </Button>
                  {live.length >= MAX_LIVE_TOKENS && <p className="m-0 mt-1 text-label text-[var(--lx-fg-muted)]">A directory holds two tokens at most. Revoke one to make another.</p>}
                </div>
              )}
              {summary.last_errors.length > 0 && (
                <div className="flex flex-col gap-1">
                  <p className="m-0 text-body-sm font-medium">Recent problems</p>
                  <ul className="m-0 list-none p-0 text-label text-[var(--lx-fg-muted)]">{summary.last_errors.slice(0, 5).map((e, i) => <li key={`${e.at}-${i}`}>{errorLine(e)}</li>)}</ul>
                </div>
              )}
            </>
          )}
        </Card>
      </Tray>

      {summary && (
        <>
          <Tray>
            <p className="m-0 px-1 text-body-sm font-medium"><Users aria-hidden className="mr-1.5 inline size-4" />People from the directory</p>
            {users.length === 0 ? (
              <Card><p className="m-0 text-body-sm text-[var(--lx-fg-muted)]">Nobody has arrived yet.</p></Card>
            ) : (
              <SoftList>
                {users.map((u) => {
                  const s = linkStateLabel(u.link_state)
                  return (
                    <SoftListRow
                      key={u.id}
                      title={u.name ?? u.user_name_masked}
                      subtitle={`${u.email_masked ?? 'No address'}${u.groups.length ? ` · ${u.groups.map((g) => g.display_name).join(', ')}` : ''}`}
                      detail={<span className="inline-flex items-center gap-2">{!u.active && <TintTag>Inactive</TintTag>}<TintTag tone={s.tone === 'positive' ? 'positive' : s.tone === 'warning' ? 'warning' : s.tone === 'info' ? 'blue' : 'neutral'} title={s.hint}>{s.label}</TintTag></span>}
                    />
                  )
                })}
              </SoftList>
            )}
            {users.length < userTotal && <div><Button variant="outline" onClick={() => void moreUsers()}>Show more ({userTotal - users.length} left)</Button></div>}
          </Tray>
          {groups.length > 0 && (
            <Tray>
              <p className="m-0 px-1 text-body-sm font-medium">Groups</p>
              <SoftList>
                {groups.map((g) => (
                  <SoftListRow
                    key={g.id}
                    title={g.display_name}
                    subtitle={g.mappings.length ? `Gives ${g.mappings.map((m) => (m.grants_admin ? `${m.role} (administrator)` : m.role)).join(', ')}` : 'No role is given by this group'}
                    detail={`${g.members} ${g.members === 1 ? 'person' : 'people'}`}
                  />
                ))}
              </SoftList>
            </Tray>
          )}
        </>
      )}

      <ConfirmDialog
        isOpen={creating}
        title={`Set up directory sync for ${orgName}?`}
        confirmLabel="Set up"
        danger={false}
        stepUp="scim_manage"
        stepUpOrganizationId={orgId}
        pending={busy}
        error={error}
        onConfirm={(proof) => void create(proof)}
        onCancel={() => setCreating(false)}
      >
        <p>This makes a connection address for your identity provider. It stores what the provider sends and changes nothing for anyone until an owner switches it on. Every owner is emailed.</p>
      </ConfirmDialog>

      <FormDialog
        open={tokenDialog}
        title="Make a token"
        formId={FORM_ID}
        submitLabel="Make the token"
        busy={busy}
        error={formError}
        stepUp="scim_manage"
        stepUpOrganizationId={orgId}
        onSubmit={(mint) => void makeToken(mint)}
        onClose={() => setTokenDialog(false)}
      >
        <Field label="A name for it" hint="For example the provider that will use it. Optional.">
          <Input maxLength={80} value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Entra ID" />
        </Field>
        <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">Passkeys and authenticator apps added to your organization's people after single sign-on was set up will not count as proof for it.</p>
      </FormDialog>

      <ConfirmDialog
        isOpen={revoking !== null}
        title="Revoke this token?"
        confirmLabel="Revoke"
        stepUp="scim_manage"
        stepUpOrganizationId={orgId}
        pending={busy}
        error={error}
        onConfirm={(proof) => void revoke(proof)}
        onCancel={() => setRevoking(null)}
      >
        <p>An identity provider that uses it can no longer send changes. Make a new token and paste it into the provider to carry on.</p>
      </ConfirmDialog>
    </SoftSection>
  )
}
