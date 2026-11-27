import { useState, useEffect, type FormEvent } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { authApi, type User } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Camera } from 'lucide-react'
import { Card, ListSkeleton, SoftField, SoftPage, SoftPageHeader, SoftRows, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'
import { OpenAppLink } from './_parts/OpenAppLink'

export function MyProfile() {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [name, setName] = useState('')
  const [success, setSuccess] = useState('')
  const [error, setError] = useState('')

  useEffect(() => {
    authApi.profile()
      .then((profile) => { setUser(profile); setName(profile.name || '') })
      .catch(() => setError('Failed to load profile'))
      .finally(() => setLoading(false))
  }, [])

  const handleSave = async (e: FormEvent) => {
    e.preventDefault()
    setSaving(true); setError(''); setSuccess('')
    try {
      await authApi.updateProfile({ name })
      setSuccess('Profile updated')
      const profile = await authApi.profile()
      setUser(profile)
    } catch (err: any) { setError(err.message || 'Failed to update') }
    finally { setSaving(false) }
  }

  return (
    <SoftPage>
      <SoftPageHeader title="Profile" subtitle="Manage your personal information" />

      <OpenAppLink app={user?.sso_app} />
      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />

      {loading ? <ListSkeleton rows={2} /> : (
        <>
          <SoftSection title="You" footnote="Your name is what other people see in the apps you sign in to.">
            <Tray>
              <Card className="flex flex-col gap-6 p-5">
                <div className="flex items-center gap-4">
                  <div className="relative shrink-0">
                    <div className="grid size-16 place-items-center rounded-full bg-[var(--lx-fill)] text-title font-semibold text-[var(--lx-fg)]">
                      {user?.name?.[0]?.toUpperCase() ?? user?.email?.[0]?.toUpperCase() ?? 'U'}
                    </div>
                    <Button
                      variant="outline"
                      size="icon-xs"
                      disabled
                      aria-label="Change avatar"
                      className="absolute -bottom-1 -right-1 rounded-full"
                    >
                      <Camera />
                    </Button>
                  </div>
                  <div className="min-w-0">
                    <p className="m-0 truncate text-title-sm font-semibold leading-6">{user?.name || 'No name set'}</p>
                    <p className="m-0 truncate text-body-sm text-[var(--lx-fg-muted)]">{user?.email}</p>
                  </div>
                </div>

                <form onSubmit={handleSave} className="flex flex-col gap-4">
                  <SoftField label="Display name" htmlFor="profile-name">
                    <Input
                      id="profile-name"
                      aria-label="Display name"
                      placeholder="Your name"
                      autoComplete="name"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                    />
                  </SoftField>
                  <div className="flex justify-end">
                    <Button type="submit" disabled={saving} loading={saving}>
                      Save changes
                    </Button>
                  </div>
                </form>
              </Card>
            </Tray>
          </SoftSection>

          <SoftSection title="Account">
            <Tray>
              <Card className="px-5 py-2">
                <SoftRows
                  rows={[
                    { label: 'Email', value: <span className="font-medium">{user?.email}</span> },
                    {
                      label: 'Email status',
                      value: user?.email_verified
                        ? <TintTag tone="positive">Verified</TintTag>
                        : <TintTag tone="warning">Not verified</TintTag>,
                      hint: user?.email_verified ? undefined : 'Check your inbox for the link',
                    },
                    { label: 'Account type', value: <span className="capitalize">{user?.role} account</span> },
                  ]}
                />
              </Card>
            </Tray>
          </SoftSection>
        </>
      )}
    </SoftPage>
  )
}
