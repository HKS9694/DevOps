import { LoginShell } from "@/components/login-shell";
import { esyitEnabled } from "@/lib/features";
import { PRODUCTS, type Product } from "@/lib/product";

const MESSAGES: Record<string, string> = {
  failed: "Sign-in could not be completed. Please try again.",
  idp: "The sign-in service is not available right now. Please try again in a few minutes.",
  denied: "Your account is not set up for this service. Please contact your IT administrator.",
};

/** Only fixed messages are ever shown, never text taken from the address. */
export function loginMessage(code: string | undefined): string | undefined {
  return MESSAGES[code ?? ""];
}

export function Notices({ error, signedOut }: { error?: string; signedOut?: boolean }) {
  return (
    <>
      {error && <p role="alert" className="mt-6 rounded border border-red-300 bg-red-50 px-4 py-3 text-red-900">{error}</p>}
      {signedOut && !error && <p role="status" className="mt-6 rounded border border-slate-300 bg-white px-4 py-3">You have been signed out.</p>}
    </>
  );
}

const BLURB: Record<Product, string> = {
  esyit: "Sign in with your company account to see your tickets and approvals.",
  secure: "Sign in with your company account to see your security checks. This is for company administrators.",
};

/** One product's sign-in. A plain link on purpose: it must not be prefetched, because it starts a login. */
export function LoginPanel({ product, landing, error, signedOut }: { product: Product; landing: string; error?: string; signedOut?: boolean }) {
  const p = PRODUCTS[product];
  const other = product === "esyit" ? PRODUCTS.secure : PRODUCTS.esyit;
  return (
    <LoginShell>
      <h1 className="text-3xl font-bold">{p.name}</h1>
      <p className="mt-2 text-slate-700">{BLURB[product]}</p>
      <Notices error={error} signedOut={signedOut} />
      <a href={`/auth/login?returnTo=${encodeURIComponent(landing)}`} className="mt-8 inline-flex min-h-11 items-center justify-center rounded bg-leaf-700 px-6 py-2 font-medium text-white hover:bg-leaf-800">
        Sign in
      </a>
      {(other !== PRODUCTS.esyit || esyitEnabled()) && (
        <p className="mt-6 text-sm text-slate-700">
          Looking for {other.name}? <a href={`/login/${other.slug}`} className="underline">Log in there instead</a>.
        </p>
      )}
    </LoginShell>
  );
}
