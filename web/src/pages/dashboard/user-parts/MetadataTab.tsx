import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { usersApi, jsonBytes, type UserMetadata } from '@/lib/api/users'
import { ConfirmDialog, ListSkeleton, Field } from '@/components/dashboard/shared'
import { Textarea } from '@/components/shadcn/textarea'
import { Card, CardTitleRow, Notice } from '@/components/soft/soft-kit'
import { fmt } from '@/lib/utils'

type Which = 'public_metadata' | 'private_metadata'

const pretty = (v: unknown) => JSON.stringify(v ?? {}, null, 2)

function parseObject(text: string): { ok: true; value: Record<string, unknown> } | { ok: false; message: string } {
  try {
    const v = JSON.parse(text.trim() === '' ? '{}' : text)
    if (!v || typeof v !== 'object' || Array.isArray(v)) return { ok: false, message: 'Must be a JSON object, like {"plan": "pro"}.' }
    return { ok: true, value: v as Record<string, unknown> }
  } catch {
    return { ok: false, message: 'This is not valid JSON.' }
  }
}

/** public_metadata (apps can read it, it can ride in tokens) and private_metadata (server only). */
export function MetadataTab({ userId, readOnlyNote }: { userId: string; readOnlyNote?: string }) {
  const [data, setData] = useState<UserMetadata | null>(null)
  const [loadError, setLoadError] = useState('')
  const [drafts, setDrafts] = useState<Record<Which, string>>({ public_metadata: '{}', private_metadata: '{}' })
  const [busy, setBusy] = useState<Which | null>(null)
  const [errors, setErrors] = useState<Partial<Record<Which, string>>>({})
  const [saved, setSaved] = useState<Which | null>(null)
  // The save waits for a step-up proof (`console_metadata_change`), asked for in a dialog.
  const [confirming, setConfirming] = useState<Which | null>(null)

  const load = useCallback(() => {
    usersApi.getMetadata(userId)
      .then((m) => { setData(m); setDrafts({ public_metadata: pretty(m.public_metadata), private_metadata: pretty(m.private_metadata) }); setLoadError('') })
      .catch((err) => setLoadError(err?.message || 'Could not load metadata.'))
  }, [userId])
  useEffect(() => { load() }, [load])

  const save = async (which: Which, proof?: string) => {
    const parsed = parseObject(drafts[which])
    if (!parsed.ok) { setConfirming(null); setErrors((e) => ({ ...e, [which]: parsed.message })); return }
    setBusy(which); setErrors((e) => ({ ...e, [which]: undefined })); setSaved(null)
    try {
      const m = await usersApi.setMetadata(userId, { [which]: parsed.value }, proof)
      setConfirming(null)
      setData(m)
      setDrafts((d) => ({ ...d, [which]: pretty(m[which]) }))
      setSaved(which)
    } catch (err: any) {
      setConfirming(null)
      setErrors((e) => ({ ...e, [which]: err?.status === 413 ? err.message : err?.status === 403 ? 'Only a super admin can change another administrator.' : err?.message || 'Could not save.' }))
    } finally {
      setBusy(null)
    }
  }

  if (!data) return loadError ? <ErrorMessage error={loadError} /> : <ListSkeleton rows={2} label="Loading metadata" />

  const card = (which: Which, title: string, subtitle: string, max: number) => {
    const parsed = parseObject(drafts[which])
    const size = parsed.ok ? jsonBytes(parsed.value) : null
    const over = size !== null && size > max
    const dirty = parsed.ok ? JSON.stringify(parsed.value) !== JSON.stringify(data[which]) : true
    return (
      <Card key={which}>
        <CardTitleRow title={title} subtitle={subtitle} />
        <Field
          className="mt-3"
          label={<span className="sr-only">{title} (JSON)</span>}
          error={errors[which] || (parsed.ok ? (over ? `Over the limit of ${max} bytes.` : undefined) : parsed.message)}
          hint={size !== null ? `${size} of ${max} bytes` : undefined}
        >
          <Textarea
            rows={9}
            spellCheck={false}
            className="font-mono text-label leading-5"
            value={drafts[which]}
            onChange={(e) => { setDrafts((d) => ({ ...d, [which]: e.target.value })); setSaved(null) }}
          />
        </Field>
        <div className="mt-3 flex items-center gap-3">
          <Button loading={busy === which} disabled={!dirty || !parsed.ok || over || busy !== null} onClick={() => setConfirming(which)}>Save {which === 'public_metadata' ? 'public' : 'private'}</Button>
          {saved === which && <span role="status" className="text-label text-[var(--lx-success-fg)]">Saved</span>}
        </div>
      </Card>
    )
  }

  return (
    <div className="flex flex-col gap-4">
      {readOnlyNote && <Notice tone="info">{readOnlyNote}</Notice>}
      <div className="grid gap-4 lg:grid-cols-2">
        {card('public_metadata', 'Public metadata', 'Apps can read it. It goes into tokens as lullaby.public_metadata.', data.max_public_bytes)}
        {card('private_metadata', 'Private metadata', 'Server only. Never in a token or a response to the person.', data.max_private_bytes)}
      </div>
      <ConfirmDialog
        isOpen={!!confirming}
        title="Save metadata?"
        confirmLabel="Save metadata"
        danger={false}
        stepUp="console_metadata_change"
        pending={busy !== null}
        onConfirm={(proof) => { if (confirming) void save(confirming, proof) }}
        onCancel={() => setConfirming(null)}
      >
        <p>{confirming === 'public_metadata' ? 'Apps read public metadata and it goes into the person\'s tokens.' : 'Private metadata stays on the server.'} Confirm it is you to save it.</p>
      </ConfirmDialog>
      <p className="m-0 px-1 text-label leading-5 text-[var(--lx-fg-muted)]">
        A change reaches apps when the person's token is next refreshed.
        {data.updated_at ? ` Last changed ${fmt.datetime(data.updated_at)}.` : ' Nothing stored yet.'}
      </p>
    </div>
  )
}
