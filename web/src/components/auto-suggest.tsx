"use client";
import { useActionState } from "react";
import { suggestionText, type Suggestion } from "@/lib/compliance";

type State = { status: "idle" } | { status: "done"; suggestions: Suggestion[] } | { status: "error" };

export function AutoSuggest({ id, titles, suggestAction, applyAction, disabled }: {
  id: number;
  titles: Record<string, string>;
  suggestAction: (prev: State, formData: FormData) => Promise<State>;
  applyAction: (formData: FormData) => Promise<void>;
  disabled: boolean;
}) {
  const [state, run, pending] = useActionState(suggestAction, { status: "idle" } as State);
  return (
    <div className="mt-2 max-w-3xl rounded border border-slate-300 bg-white p-4">
      <p className="text-sm">We can look (read-only) at your identity provider and Cloud Watchdog and suggest answers. Nothing is saved until you accept a suggestion, and you can change it afterwards.</p>
      <form action={run} className="mt-3">
        <input type="hidden" name="id" value={id} />
        <button type="submit" disabled={pending || disabled} className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100 disabled:opacity-60">
          {pending ? "Checking…" : "Check my systems"}
        </button>
      </form>
      {state.status === "error" && <p role="alert" className="mt-3 rounded border border-red-300 bg-red-50 px-3 py-2 text-red-900">Could not check right now. Please try again later.</p>}
      {state.status === "done" && (
        <div role="status" className="mt-3">
          {state.suggestions.length === 0 ? <p>None of the questions in this assessment can be filled in automatically.</p> : (
            <ul className="space-y-3">
              {state.suggestions.map((s) => (
                <li key={s.control_id} className="rounded border border-slate-200 p-3">
                  <p className="font-medium">{titles[s.control_id] ?? s.control_id}</p>
                  <p className="mt-1 text-sm">{suggestionText(s)}</p>
                  {s.available && (
                    <form action={applyAction} className="mt-2">
                      <input type="hidden" name="id" value={id} />
                      <input type="hidden" name="control" value={s.control_id} />
                      <button type="submit" className="min-h-11 rounded bg-slate-900 px-4 font-medium text-white hover:bg-slate-700">Use this answer<span className="sr-only"> for {titles[s.control_id] ?? s.control_id}</span></button>
                    </form>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
