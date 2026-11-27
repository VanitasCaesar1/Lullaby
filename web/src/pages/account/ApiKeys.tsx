import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'
import { apiKeysApi, type ApiKey } from '@/lib/api'
import { Key, Plus, Trash2, Copy } from 'lucide-react'
import { fmt } from '@/lib/utils'
import { EmptyState, ListSkeleton, Notice, SoftField, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, Tray } from '@/components/soft/soft-kit'
import { useConfirm } from '@/components/dashboard/shared'

/**
 * Nothing on the server accepts a personal API key as a credential yet (no middleware reads
 * them; organization API keys are the real ones). Creating one would hand out a secret that
 * opens nothing, so the control is off. Existing keys can still be listed and revoked.
 */
const KEYS_AUTHENTICATE = false

export function ApiKeys() {
  const [keys, setKeys] = useState<ApiKey[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [showCreate, setShowCreate] = useState(false)
  const [newKeyName, setNewKeyName] = useState('')
  const [createdKey, setCreatedKey] = useState('')
  const [creating, setCreating] = useState(false)
  const { confirm, dialog } = useConfirm()

  const fetchKeys = useCallback(() => {
    apiKeysApi.list()
      .then((list) => { setKeys(list); setError('') })
      .catch((err) => setError(err?.message || 'Could not load your API keys.'))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => { fetchKeys() }, [fetchKeys])

  const createKey = async () => {
    if (!newKeyName.trim()) return
    setCreating(true); setError('')
    try {
      const data = await apiKeysApi.create(newKeyName)
      setCreatedKey(data.key)
      setNewKeyName('')
      fetchKeys()
    } catch (err: any) { setError(err.message) }
    finally { setCreating(false) }
  }

  const revokeKey = async (id: string) => {
    if (!await confirm({ title: 'Revoke this API key?', description: 'This cannot be undone.', confirmLabel: 'Revoke', destructive: true })) return
    try {
      await apiKeysApi.revoke(id)
      fetchKeys()
      setSuccess('API key revoked')
      setTimeout(() => setSuccess(''), 3000)
    } catch (err: any) { setError(err.message) }
  }

  const closeCreate = () => { setShowCreate(false); setCreatedKey('') }

  return (
    <SoftPage>
      <SoftPageHeader
        title="API keys"
        subtitle="Manage programmatic access to your account"
        actions={
          <Button disabled={!KEYS_AUTHENTICATE} onClick={() => setShowCreate(true)}>
            <Plus /> Create key
          </Button>
        }
      />

      {!KEYS_AUTHENTICATE && (
        <Notice tone="info" title="API keys belong to an organization">
          Lullaby has no personal API keys: a key owned by a person would outlive their seat. An Owner or Admin creates a key for a service under the organization's Developers tab. Any personal key you made earlier does not sign anything in and can be revoked below.
        </Notice>
      )}

      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />

      {loading ? <ListSkeleton rows={3} /> : keys.length > 0 ? (
        <SoftSection title="Keys" footnote="Revoking a key cannot be undone.">
          <Tray>
            <SoftList>
              {keys.map((key) => (
                <SoftListRow
                  key={key.id}
                  leading={<Key />}
                  title={key.name}
                  subtitle={<span className="font-mono">{key.prefix}{key.last_used && ` · Last used ${fmt.relative(key.last_used)}`}</span>}
                  trailing={
                    <Button variant="ghost" size="icon-sm" onClick={() => revokeKey(key.id)} aria-label="Revoke API key" className="text-[var(--lx-fg-muted)] hover:text-[var(--lx-danger-fg)]">
                      <Trash2 />
                    </Button>
                  }
                />
              ))}
            </SoftList>
          </Tray>
        </SoftSection>
      ) : (
        <EmptyState title="No API keys created">Keys you create for scripts and tools are listed here.</EmptyState>
      )}

      <Dialog open={showCreate} onOpenChange={(open) => { if (!open) closeCreate() }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="text-title-sm font-semibold leading-6">{createdKey ? 'API key created' : 'Create API key'}</DialogTitle>
            {!createdKey && <DialogDescription>Name the key after what will use it.</DialogDescription>}
          </DialogHeader>
          {createdKey ? (
            <div className="flex flex-col gap-4">
              <Notice tone="warning">Copy this key now. You won't be able to see it again.</Notice>
              <div className="flex items-center gap-2 rounded-2xl bg-[var(--lx-bg-subtle)] p-3">
                <code className="min-w-0 flex-1 break-all font-mono text-label">{createdKey}</code>
                <Button variant="ghost" size="icon-sm" onClick={() => navigator.clipboard.writeText(createdKey)} aria-label="Copy key">
                  <Copy />
                </Button>
              </div>
            </div>
          ) : (
            <SoftField label="Key name" htmlFor="api-key-name">
              <Input
                id="api-key-name"
                aria-label="Key name"
                placeholder="e.g. CI/CD Pipeline"
                value={newKeyName}
                onChange={(e) => setNewKeyName(e.target.value)}
              />
            </SoftField>
          )}
          <DialogFooter>
            {createdKey ? (
              <Button onClick={closeCreate}>Done</Button>
            ) : (
              <>
                <Button variant="ghost" onClick={() => setShowCreate(false)}>Cancel</Button>
                <Button onClick={createKey} disabled={creating} loading={creating}>Create</Button>
              </>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {dialog}
    </SoftPage>
  )
}
