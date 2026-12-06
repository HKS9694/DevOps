"use client";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState, useTransition } from "react";
import { pollRole } from "@/app/(app)/cloud/actions";

const EVERY_MS = 35_000;       // the API allows one check per 30 seconds
const MAX_TRIES = 17;          // about ten minutes

/** While the customer creates the stack in AWS, look for the role by itself and refresh the page when something changes. */
export function AutoCheck() {
  const router = useRouter();
  const [tries, setTries] = useState(0);
  const [, start] = useTransition();
  const done = useRef(false);

  useEffect(() => {
    if (done.current || tries >= MAX_TRIES) return;
    const id = setTimeout(() => {
      start(async () => {
        const r = await pollRole();
        setTries((n) => n + 1);
        if (r === "connected" || r === "rejected") done.current = true;
        router.refresh();
      });
    }, tries === 0 ? 8_000 : EVERY_MS);
    return () => clearTimeout(id);
  }, [tries, router]);

  return (
    <p role="status" aria-live="polite" className="mt-3 rounded border border-slate-300 bg-slate-50 px-3 py-2 text-sm">
      {tries >= MAX_TRIES
        ? "We stopped looking for the role. Choose “Check role now” once the stack is created."
        : "Waiting for the role to appear in your AWS account. This page checks by itself about every half minute; you can leave it open."}
    </p>
  );
}
