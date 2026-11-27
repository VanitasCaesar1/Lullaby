import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { credentialsApi, securityApi, type Credential, type SecurityScore } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { Link } from 'react-router'
import { describeError } from '@/lib/errors'
import { Mail, Phone, Key, Trash2, Star, Shield } from 'lucide-react'
import { fmt } from '@/lib/utils'
import { Card, EmptyState, ListSkeleton, SoftList, SoftListRow, SoftMeter, SoftPage, SoftPageHeader, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'
import { useConfirm } from '@/components/dashboard/shared'

const typeIcon = (t: string) => {
  if (t === 'email') return Mail
  if (t === 'phone') return Phone
  return Key
}

const typeLabel = (t: string) => {
  if (t === 'email') return 'Email'
  if (t === 'phone') return 'Phone'
  return 'Passkey'
}

export function Credentials() {
  const [creds, setCreds] = useState<Credential[]>([])
  const [score, setScore] = useState<SecurityScore | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const { confirm, dialog } = useConfirm()

  const fetchData = useCallback(async () => {
    try {
      setError('')
      const [credsData, scoreData] = await Promise.all([
        credentialsApi.list(),
        securityApi.securityScore().catch(() => null),
      ])
      setCreds(credsData)
      setScore(scoreData)
    } catch (err) { setError(describeError(err, 'Couldn\'t load your sign-in methods.')) }
    finally { setLoading(false) }
  }, [])

  useEffect(() => { fetchData() }, [fetchData])

  const handleRemove = async (id: string) => {
    if (!await confirm({ title: 'Remove this sign-in method?', description: 'You will no longer be able to sign in with it.', confirmLabel: 'Remove', destructive: true })) return
    try {
      await credentialsApi.remove(id)
      setSuccess('Credential removed')
      fetchData()
    } catch (err) { setError(describeError(err)) }
  }

  const handleSetPrimary = async (id: string) => {
    try {
      await credentialsApi.setPrimary(id)
      setSuccess('Primary credential updated')
      fetchData()
    } catch (err) { setError(describeError(err)) }
  }

  return (
    <SoftPage>
      <SoftPageHeader
        title="Sign-in methods"
        subtitle={<>How you sign in. To change your email use <Link to="/account/email" className="font-medium text-[var(--lx-accent-fg)] hover:underline">Email address</Link>.</>}
      />

      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />

      {loading ? <ListSkeleton rows={3} /> : (
        <>
          {creds.length > 0 ? (
            <SoftSection title="Methods" footnote="The primary method can't be removed. Make another verified method primary first.">
              <Tray>
                <SoftList>
                  {creds.map((cred) => {
                    const Icon = typeIcon(cred.credential_type)
                    return (
                      <SoftListRow
                        key={cred.id}
                        leading={<Icon />}
                        title={
                          <span className="flex min-w-0 items-center gap-2">
                            <span className="truncate">{cred.identifier}</span>
                            {cred.is_primary && <TintTag tone="blue">Primary</TintTag>}
                            {cred.is_verified ? <TintTag tone="positive">Verified</TintTag> : <TintTag>Unverified</TintTag>}
                          </span>
                        }
                        subtitle={`${typeLabel(cred.credential_type)} · Added ${fmt.date(cred.created_at)}`}
                        trailing={
                          <span className="flex items-center gap-1">
                            {!cred.is_primary && cred.is_verified && (
                              <Button variant="ghost" size="icon-sm" onClick={() => handleSetPrimary(cred.id)} aria-label="Set as primary">
                                <Star />
                              </Button>
                            )}
                            {!cred.is_primary && (
                              <Button variant="ghost" size="icon-sm" onClick={() => handleRemove(cred.id)} aria-label="Remove credential" className="text-[var(--lx-fg-muted)] hover:text-[var(--lx-danger-fg)]">
                                <Trash2 />
                              </Button>
                            )}
                          </span>
                        }
                      />
                    )
                  })}
                </SoftList>
              </Tray>
            </SoftSection>
          ) : error ? null : (
            <EmptyState title="No sign-in methods">Phone numbers, emails and passkeys you sign in with appear here.</EmptyState>
          )}

          {score && (
            <SoftSection
              title="Security score"
              footnote={score.recommendations.length > 0 ? undefined : 'Nothing to improve right now.'}
            >
              <Tray>
                <Card className="flex flex-col gap-4 p-5">
                  <div className="flex items-center gap-3">
                    <span aria-hidden className="grid size-9 shrink-0 place-items-center rounded-full bg-[var(--lx-info-soft)] text-[var(--lx-accent-fg)]">
                      <Shield size={18} />
                    </span>
                    <div className="min-w-0 flex-1">
                      <SoftMeter label="Security score" value={score.score} max={100} display={`${score.score}/100`} />
                    </div>
                  </div>
                  {score.recommendations.length > 0 && (
                    <div className="border-t border-[var(--lx-border)] pt-3">
                      <p className="m-0 mb-1.5 text-label font-medium text-[var(--lx-fg-muted)]">Recommendations</p>
                      <ul className="m-0 flex list-none flex-col gap-1 p-0">
                        {score.recommendations.map((rec, i) => (
                          <li key={i} className="text-body-sm leading-5 text-[var(--lx-fg-muted)]">· {rec}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </Card>
              </Tray>
            </SoftSection>
          )}
        </>
      )}
      {dialog}
    </SoftPage>
  )
}
