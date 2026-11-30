"use client";
import { useActionState, useState } from "react";
import { rotateKey, type RotateState } from "@/app/(app)/settings/actions";

/** The new key lives only in this component's state: shown once, gone on navigation or reload. */
export function RotateKey() {
  const [state, action, pending] = useActionState<RotateState, FormData>(rotateKey, { status: "idle" });
  const [copied, setCopied] = useState(false);
  return (
    <div>
      <form action={action} className="space-y-3">
        <p className="flex items-start gap-2">
          <input id="confirm" type="checkbox" name="confirm" value="yes" required className="mt-1 size-5" />
          <label htmlFor="confirm">I understand the current key stops working immediately, so integrations using it must be updated.</label>
        </p>
        <button type="submit" disabled={pending} className="min-h-11 rounded bg-blue-800 px-5 font-medium text-white hover:bg-blue-900 disabled:opacity-60">
          {pending ? "Rotating…" : "Rotate API key"}
        </button>
      </form>
      <div aria-live="polite">
        {state.status === "error" && <p role="alert" className="mt-3 rounded border border-red-300 bg-red-50 px-4 py-3 text-red-900">{state.message}</p>}
        {state.status === "done" && (
          <div className="mt-4 rounded border border-green-400 bg-green-50 p-4 text-green-950">
            <p className="font-medium">New API key. It is shown only once: copy it now and store it in your secrets manager.</p>
            <p className="mt-2 break-all rounded bg-white p-2 font-mono text-sm" data-testid="new-key">{state.key}</p>
            <button
              type="button"
              onClick={() => navigator.clipboard.writeText(state.key).then(() => setCopied(true), () => setCopied(false))}
              className="mt-2 min-h-11 rounded border border-slate-700 bg-white px-4 font-medium hover:bg-slate-100"
            >
              Copy key
            </button>
            {copied && <span role="status" className="ml-3">Copied.</span>}
          </div>
        )}
      </div>
    </div>
  );
}
