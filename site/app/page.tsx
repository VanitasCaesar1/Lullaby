import { redirect } from 'next/navigation'

// The landing page comes next; until then the site opens on the docs.
export default function Home() {
  redirect('/docs')
}
