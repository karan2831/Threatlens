import { redirect } from 'next/navigation';
import { auth } from '@/auth';

export default async function RootPage() {
  const session = await auth();
  // Only redirect to dashboard if authenticated; otherwise middleware handles /login
  if (session) {
    redirect('/dashboard');
  } else {
    redirect('/login');
  }
}
