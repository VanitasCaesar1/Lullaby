import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { groupApi, type Group, type GroupMember } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'
import { Input } from '@/components/shadcn/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/shadcn/table'
import { EmptyState, SoftPage, SoftPageHeader } from '@/components/soft/soft-kit'
import { fmt } from '@/lib/utils'
import { Link } from 'react-router'
import { ConfirmDialog, Field, FormDialog, ListSkeleton, linkClass } from '@/components/dashboard/shared'
import { Plus, Trash2, UserPlus, X } from 'lucide-react'

export default function Groups() {
  const [showCreate, setShowCreate] = useState(false)
  const [name, setName] = useState('')
  const [desc, setDesc] = useState('')
  const [creating, setCreating] = useState(false)
  const [selectedGroup, setSelectedGroup] = useState<Group | null>(null)
  const [members, setMembers] = useState<GroupMember[]>([])
  const [loadingMembers, setLoadingMembers] = useState(false)
  const [addUserId, setAddUserId] = useState('')
  const [groups, setGroups] = useState<Group[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [createError, setCreateError] = useState('')
  const [memberError, setMemberError] = useState('')
  const [toDelete, setToDelete] = useState<Group | null>(null)
  const [deleting, setDeleting] = useState(false)
  const [deleteError, setDeleteError] = useState('')

  const fetchGroups = useCallback(() => {
    setLoading(true)
    groupApi.list().then((g) => { setGroups(g); setError('') }).catch((err) => setError(err?.message || 'Could not load groups.')).finally(() => setLoading(false))
  }, [])

  useEffect(() => { fetchGroups() }, [fetchGroups])

  const handleCreate = async () => {
    setCreating(true); setCreateError('')
    try {
      await groupApi.create({ name: name.trim(), description: desc.trim() || undefined })
      setShowCreate(false); setName(''); setDesc('')
      fetchGroups()
    } catch (err: any) {
      setCreateError(err?.message || 'Could not create the group.')
    } finally { setCreating(false) }
  }

  const handleDelete = async () => {
    if (!toDelete) return
    setDeleting(true); setDeleteError('')
    try {
      await groupApi.delete(toDelete.id)
      setToDelete(null)
      fetchGroups()
    } catch (err: any) {
      setDeleteError(err?.message || 'Could not delete the group.')
    } finally { setDeleting(false) }
  }

  const openGroup = async (group: Group) => {
    setSelectedGroup(group)
    setLoadingMembers(true); setMemberError('')
    try { setMembers(await groupApi.members(group.id)) }
    catch (err: any) { setMembers([]); setMemberError(err?.message || 'Could not load members.') }
    finally { setLoadingMembers(false) }
  }

  const addMember = async () => {
    if (!selectedGroup || !addUserId.trim()) return
    setMemberError('')
    try {
      await groupApi.addMember(selectedGroup.id, addUserId.trim())
      setAddUserId('')
      setMembers(await groupApi.members(selectedGroup.id))
    } catch (err: any) { setMemberError(err?.message || 'Could not add the member.') }
  }

  const removeMember = async (userId: string) => {
    if (!selectedGroup) return
    setMemberError('')
    try {
      await groupApi.removeMember(selectedGroup.id, userId)
      setMembers(m => m.filter(x => x.user_id !== userId))
    } catch (err: any) { setMemberError(err?.message || 'Could not remove the member.') }
  }

  return (
    <SoftPage className="soft-skin">
      <SoftPageHeader
        title="Groups"
        subtitle="Groups you belong to or created. Add people by user ID."
        actions={<Button onClick={() => { setCreateError(''); setShowCreate(true) }}><Plus /> New Group</Button>}
      />

      <ErrorMessage error={error} />

      {loading ? (
        <ListSkeleton rows={5} label="Loading groups" />
      ) : groups.length === 0 ? (
        <EmptyState title="No groups yet" action={<Button onClick={() => { setCreateError(''); setShowCreate(true) }}><Plus /> New Group</Button>}>
          A group collects people so they can be managed together.
        </EmptyState>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Group</TableHead>
              <TableHead className="hidden md:table-cell">Description</TableHead>
              <TableHead>Created</TableHead>
              <TableHead className="w-12"><span className="sr-only">Actions</span></TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {groups.map((group) => (
              <TableRow key={group.id}>
                <TableCell>
                  <button type="button" onClick={() => openGroup(group)} className={`${linkClass} cursor-pointer rounded-md text-body`}>{group.name}</button>
                </TableCell>
                <TableCell className="hidden max-w-[26rem] truncate text-body-sm text-[var(--lx-fg-muted)] md:table-cell" title={group.description ?? undefined}>{group.description || '—'}</TableCell>
                <TableCell className="text-body-sm text-[var(--lx-fg-muted)]">{fmt.date(group.created_at)}</TableCell>
                <TableCell>
                  <Button variant="ghost" size="icon-sm"
                    onClick={() => { setDeleteError(''); setToDelete(group) }}
                    aria-label={`Delete group ${group.name}`}
                    title="Delete group"
                    className="text-[var(--lx-danger-fg)] hover:text-[var(--lx-danger-fg)]"
                  >
                    <Trash2 />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}

      <FormDialog open={showCreate} title="Create Group" formId="create-group" submitLabel="Create" busy={creating} error={createError} onSubmit={handleCreate} onClose={() => setShowCreate(false)}>
        <Field label="Group Name"><Input placeholder="e.g. Admins" value={name} onChange={(e) => setName(e.target.value)} required /></Field>
        <Field label="Description"><Input placeholder="Optional description" value={desc} onChange={(e) => setDesc(e.target.value)} /></Field>
      </FormDialog>

      <Dialog open={!!selectedGroup} onOpenChange={(o) => { if (!o) setSelectedGroup(null) }}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="pr-8 text-title-sm leading-6 font-semibold">{selectedGroup?.name ?? 'Group'}</DialogTitle>
          </DialogHeader>
          {selectedGroup && (
            <div className="flex flex-col gap-4">
              {selectedGroup.description && <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">{selectedGroup.description}</p>}
              <div className="flex items-end gap-2">
                <Field label="User ID to add" className="flex-1">
                  <Input aria-label="User ID to add" placeholder="User ID" value={addUserId} onChange={(e) => setAddUserId(e.target.value)} className="font-mono text-label" />
                </Field>
                <Button onClick={addMember} disabled={!addUserId.trim()}><UserPlus /> Add</Button>
              </div>
              <ErrorMessage error={memberError} />
              {loadingMembers ? (
                <ListSkeleton rows={2} label="Loading members" />
              ) : members.length === 0 ? (
                <EmptyState compact title="No members" />
              ) : (
                <div className="flex max-h-64 flex-col overflow-y-auto [&>*+*]:border-t [&>*+*]:border-[var(--lx-border)]">
                  {members.map((m) => (
                    <div key={m.user_id} className="flex items-center justify-between gap-3 py-2">
                      <div className="min-w-0">
                        <Link to={`/dashboard/users/${m.user_id}`} className={`${linkClass} block truncate font-mono text-label`}>{m.user_id}</Link>
                        <p className="m-0 text-label text-[var(--lx-fg-muted)]">{m.role} · joined {fmt.date(m.joined_at)}</p>
                      </div>
                      <Button variant="ghost" size="icon-sm" onClick={() => removeMember(m.user_id)} aria-label="Remove member" title="Remove member" className="text-[var(--lx-danger-fg)] hover:text-[var(--lx-danger-fg)]">
                        <X />
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        isOpen={!!toDelete}
        title={`Delete group "${toDelete?.name ?? ''}"?`}
        confirmLabel="Delete group"
        pending={deleting}
        error={deleteError}
        onConfirm={handleDelete}
        onCancel={() => setToDelete(null)}
      >
        <p>The group and its memberships are removed. The users themselves are not changed.</p>
      </ConfirmDialog>
    </SoftPage>
  )
}
