import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { recoveryApi, type RecoveryContact } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/shadcn/select'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'
import { Phone, Plus, Trash2 } from 'lucide-react'
import { fmt } from '@/lib/utils'
import { describeError } from '@/lib/errors'
import { EmptyState, ListSkeleton, SoftField, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, Tray } from '@/components/soft/soft-kit'
import { useConfirm } from '@/components/dashboard/shared'

const MAX_CONTACTS = 3
const RELATIONSHIPS = ['Family', 'Friend', 'Colleague', 'Other']
const RELATIONSHIP_ITEMS = RELATIONSHIPS.map((r) => ({ value: r, label: r }))

export function RecoveryContacts() {
  const [contacts, setContacts] = useState<RecoveryContact[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [showAdd, setShowAdd] = useState(false)
  const [phone, setPhone] = useState('')
  const [name, setName] = useState('')
  const [relationship, setRelationship] = useState(RELATIONSHIPS[0])
  const [adding, setAdding] = useState(false)
  const { confirm, dialog } = useConfirm()

  const fetchData = useCallback(async () => {
    try {
      const data = await recoveryApi.listContacts()
      setContacts(data.filter((c) => c.is_active))
    } catch (err) { setError(describeError(err, 'Could not load your recovery contacts.')) }
    finally { setLoading(false) }
  }, [])

  useEffect(() => { fetchData() }, [fetchData])

  const handleAdd = async () => {
    const number = phone.replace(/[\s-]/g, '')
    if (!name.trim()) { setError('Enter the contact\'s name'); return }
    if (!/^\+\d{10,15}$/.test(number)) { setError('Enter a phone number with country code (e.g. +14155550123)'); return }
    setAdding(true); setError('')
    try {
      await recoveryApi.addContact({ contact_phone: number, contact_name: name.trim(), relationship })
      setSuccess('Recovery contact added.')
      setShowAdd(false); setPhone(''); setName(''); setRelationship(RELATIONSHIPS[0])
      fetchData()
    } catch (err) { setError(describeError(err, 'Could not add the contact.')) }
    finally { setAdding(false) }
  }

  const handleRemove = async (id: string) => {
    if (!await confirm({
      title: 'Remove this recovery contact?',
      description: 'You may lose access to your account if you get locked out.',
      confirmLabel: 'Remove',
      destructive: true,
    })) return
    setError(''); setSuccess('')
    try {
      await recoveryApi.removeContact(id)
      setSuccess('Recovery contact removed')
      fetchData()
    } catch (err) { setError(describeError(err, 'Could not remove the contact.')) }
  }

  const openAdd = () => { setShowAdd(true); setError(''); setSuccess('') }

  return (
    <SoftPage>
      <SoftPageHeader
        title="Recovery contacts"
        subtitle="Backup ways to regain access if you're locked out"
        actions={
          <Button disabled={contacts.length >= MAX_CONTACTS} onClick={openAdd}>
            <Plus /> Add contact
          </Button>
        }
      />

      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={showAdd ? '' : error} />

      {loading ? <ListSkeleton rows={3} /> : (
        <SoftSection
          title="Contacts"
          footnote={`People you trust, by phone number. If you are locked out of your account, they can help you get back in. You can add up to ${MAX_CONTACTS}.`}
        >
          {contacts.length > 0 ? (
            <Tray>
              <SoftList>
                {contacts.map((contact) => (
                  <SoftListRow
                    key={contact.id}
                    leading={<Phone />}
                    title={contact.contact_name}
                    subtitle={`${contact.contact_phone} · ${contact.relationship} · Added ${fmt.date(contact.created_at)}`}
                    trailing={
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        onClick={() => handleRemove(contact.id)}
                        aria-label={`Remove ${contact.contact_name}`}
                        className="text-[var(--lx-fg-muted)] hover:text-[var(--lx-danger-fg)]"
                      >
                        <Trash2 />
                      </Button>
                    }
                  />
                ))}
              </SoftList>
            </Tray>
          ) : (
            <EmptyState
              title="No recovery contacts yet"
              action={<Button onClick={openAdd}><Plus /> Add your first recovery contact</Button>}
            >
              A trusted person who can help you back in.
            </EmptyState>
          )}
        </SoftSection>
      )}

      <Dialog open={showAdd} onOpenChange={setShowAdd}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="text-title-sm font-semibold leading-6">Add recovery contact</DialogTitle>
            <DialogDescription>This person is only used to help you get back into your account.</DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-4">
            <SoftField label="Name" htmlFor="rc-name">
              <Input id="rc-name" autoComplete="off" value={name} onChange={(e) => { setName(e.target.value); setError('') }} />
            </SoftField>
            <SoftField label="Phone number" htmlFor="rc-phone">
              <Input id="rc-phone" type="tel" autoComplete="off" placeholder="+1 415 555 0123" value={phone} onChange={(e) => { setPhone(e.target.value); setError('') }} />
            </SoftField>
            <SoftField label="Relationship" htmlFor="rc-rel">
              <Select items={RELATIONSHIP_ITEMS} value={relationship} onValueChange={(v) => v && setRelationship(v)}>
                <SelectTrigger id="rc-rel" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {RELATIONSHIP_ITEMS.map((r) => <SelectItem key={r.value} value={r.value}>{r.label}</SelectItem>)}
                </SelectContent>
              </Select>
            </SoftField>
            {showAdd && error ? <ErrorMessage error={error} /> : null}
          </div>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setShowAdd(false)}>Cancel</Button>
            <Button onClick={handleAdd} disabled={adding} loading={adding}>Add contact</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {dialog}
    </SoftPage>
  )
}
