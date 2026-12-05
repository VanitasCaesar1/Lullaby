import Link from 'next/link'

export default function NotFound() {
  return (
    <main className="mx-auto flex max-w-xl flex-1 flex-col items-start justify-center gap-4 px-4 py-24">
      <h1 className="text-3xl font-semibold tracking-tight">Page not found</h1>
      <p className="text-fd-muted-foreground">This page does not exist. Start from the docs.</p>
      <Link className="font-medium text-fd-primary underline-offset-4 hover:underline" href="/docs">
        Read the docs
      </Link>
    </main>
  )
}
