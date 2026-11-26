import { Component, type ErrorInfo, type ReactNode } from 'react'
import { Button } from '@/components/shadcn/button'

interface State {
  error: Error | null
}

/**
 * Catches a render error anywhere below it and shows a plain recovery screen instead of a blank
 * page. The error goes to the console; nothing is sent anywhere.
 */
export class ErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { error: null }

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('Treato ID: a page failed to render', error, info.componentStack)
  }

  render() {
    if (!this.state.error) return this.props.children
    return (
      <div className="min-h-screen flex items-center justify-center bg-[var(--surface-canvas)] p-4">
        <div role="alert" className="w-full max-w-[420px] rounded-[24px] bg-[var(--surface-raised)] p-8 text-center shadow-[var(--shadow-raised)]">
          <h1 className="text-lg font-semibold text-foreground font-sans">Something went wrong</h1>
          <p className="mt-2 text-sm text-[var(--text-secondary)]">This page could not be shown. Reload to try again, or go back to your account.</p>
          <div className="mt-6 flex justify-center gap-3">
            <Button onClick={() => window.location.reload()}>Reload</Button>
            <Button variant="ghost" onClick={() => window.location.assign('/account/profile')}>Go to my account</Button>
          </div>
        </div>
      </div>
    )
  }
}
