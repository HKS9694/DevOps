import type { Metadata } from "next";
import { safeReturnTo } from "@/lib/safe-redirect";

export const metadata: Metadata = { title: "Sign in" };

const MESSAGES: Record<string, string> = {
  failed: "Sign-in could not be completed. Please try again.",
  idp: "The sign-in service is not available right now. Please try again in a few minutes.",
  denied: "Your account is not set up for this service. Please contact your IT administrator.",
};

export default async function LoginPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const sp = await searchParams;
  const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);
  const error = MESSAGES[one(sp.error) ?? ""]; // only fixed messages are ever shown
  const returnTo = safeReturnTo(one(sp.returnTo), "/");
  const signedOut = one(sp.signedout) === "1";
  return (
    <main id="main" className="mx-auto flex min-h-screen max-w-md flex-col justify-center px-4 py-12">
      <h1 className="text-2xl font-semibold">EsyIT Manage</h1>
      <p className="mt-2 text-slate-700">Sign in with your company account to see your tickets and approvals.</p>
      {error && (
        <p role="alert" className="mt-6 rounded border border-red-300 bg-red-50 px-4 py-3 text-red-900">
          {error}
        </p>
      )}
      {signedOut && !error && (
        <p role="status" className="mt-6 rounded border border-slate-300 bg-white px-4 py-3">
          You have been signed out.
        </p>
      )}
      {/* A plain link on purpose: this must not be prefetched (it starts a login). */}
      <a
        href={`/auth/login?returnTo=${encodeURIComponent(returnTo)}`}
        className="mt-8 inline-flex min-h-11 items-center justify-center rounded bg-blue-800 px-5 py-2 font-medium text-white hover:bg-blue-900"
      >
        Sign in
      </a>
    </main>
  );
}
