"use client";

export default function AppError({ reset }: { error: Error; reset: () => void }) {
  return (
    <div role="alert" className="rounded border border-red-300 bg-red-50 p-4 text-red-900">
      <h1 className="text-lg font-semibold">Something went wrong</h1>
      <p className="mt-1">We could not load this page. Please try again; if it keeps failing, contact your IT administrator.</p>
      <button type="button" onClick={reset} className="mt-3 min-h-11 rounded bg-red-800 px-4 text-white hover:bg-red-900">Try again</button>
    </div>
  );
}
