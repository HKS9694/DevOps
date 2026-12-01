"use client";
import { useActionState, useState } from "react";
import { createToken, type TokenState } from "@/app/(app)/shadow-ai/actions";
import { deploySnippet } from "@/lib/shadow";

/** The enrolment token is shown once, here, together with the policy snippet that contains it. */
export function ShadowToken() {
  const [state, action, pending] = useActionState<TokenState, FormData>(createToken, { status: "idle" });
  const [copied, setCopied] = useState(false);
  return (
    <div>
      <form action={action} className="flex flex-wrap items-end gap-3">
        <p>
          <label htmlFor="label" className="block font-medium">Name for this token</label>
          <input id="label" name="label" required maxLength={80} placeholder="All laptops" className="min-h-11 w-64 rounded border border-slate-500 px-2" />
        </p>
        <button type="submit" disabled={pending} className="min-h-11 rounded bg-blue-800 px-5 font-medium text-white hover:bg-blue-900 disabled:opacity-60">
          {pending ? "Creating…" : "Create enrolment token"}
        </button>
      </form>
      <div aria-live="polite">
        {state.status === "error" && <p role="alert" className="mt-3 rounded border border-red-300 bg-red-50 px-4 py-3 text-red-900">{state.message}</p>}
        {state.status === "done" && (
          <div className="mt-4 rounded border border-green-400 bg-green-50 p-4 text-green-950">
            <p className="font-medium">New token. It is shown only once: copy the policy below now.</p>
            <pre className="mt-2 overflow-x-auto rounded bg-white p-2 text-sm" data-testid="new-token">{deploySnippet(state.token)}</pre>
            <button type="button" onClick={() => navigator.clipboard.writeText(deploySnippet(state.token)).then(() => setCopied(true), () => setCopied(false))}
              className="mt-2 min-h-11 rounded border border-slate-700 bg-white px-4 font-medium hover:bg-slate-100">Copy policy</button>
            {copied && <span role="status" className="ml-3">Copied.</span>}
          </div>
        )}
      </div>
    </div>
  );
}
