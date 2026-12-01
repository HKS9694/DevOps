"use client";
import { useActionState, useState } from "react";
import { createAgent, rotateToken, type TokenState } from "@/app/(app)/agents/actions";

function Shown({ state }: { state: TokenState }) {
  const [copied, setCopied] = useState(false);
  return (
    <div aria-live="polite">
      {state.status === "error" && <p role="alert" className="mt-3 rounded border border-red-300 bg-red-50 px-4 py-3 text-red-900">{state.message}</p>}
      {state.status === "done" && (
        <div className="mt-3 rounded border border-green-400 bg-green-50 p-4 text-green-950">
          <p className="font-medium">Token for {state.name}. It is shown only once: copy it into the agent’s secret settings now.</p>
          <p className="mt-2 break-all rounded bg-white p-2 font-mono text-sm" data-testid="agent-token">{state.token}</p>
          <button type="button" onClick={() => navigator.clipboard.writeText(state.token).then(() => setCopied(true), () => setCopied(false))}
            className="mt-2 min-h-11 rounded border border-slate-700 bg-white px-4 font-medium hover:bg-slate-100">Copy token</button>
          {copied && <span role="status" className="ml-3">Copied.</span>}
        </div>
      )}
    </div>
  );
}

export function NewAgent() {
  const [state, action, pending] = useActionState<TokenState, FormData>(createAgent, { status: "idle" });
  return (
    <div>
      <form action={action} className="flex flex-wrap items-end gap-3">
        <p><label htmlFor="agent_name" className="block text-sm font-medium">Agent name</label><input id="agent_name" name="name" required maxLength={80} placeholder="Support assistant" className="min-h-11 w-64 rounded border border-slate-500 px-2" /></p>
        <p><label htmlFor="agent_approver" className="block text-sm font-medium">Who approves its risky actions (email)</label><input id="agent_approver" name="approver_email" type="email" placeholder="manager@company.com" className="min-h-11 w-72 rounded border border-slate-500 px-2" /></p>
        <button type="submit" disabled={pending} className="min-h-11 rounded bg-blue-800 px-5 font-medium text-white hover:bg-blue-900 disabled:opacity-60">{pending ? "Registering…" : "Register agent"}</button>
      </form>
      <Shown state={state} />
    </div>
  );
}

export function RotateToken({ id, name }: { id: number; name: string }) {
  const [state, action, pending] = useActionState<TokenState, FormData>(rotateToken, { status: "idle" });
  return (
    <div>
      <form action={action}>
        <input type="hidden" name="id" value={id} />
        <input type="hidden" name="name" value={name} />
        <button type="submit" disabled={pending} aria-label={`Create a new token for ${name}`} className="min-h-11 rounded border border-slate-700 bg-white px-4 font-medium hover:bg-slate-100 disabled:opacity-60">
          {pending ? "Creating…" : "New token (the old one stops working)"}
        </button>
      </form>
      <Shown state={state} />
    </div>
  );
}
