import Link from "next/link";

/** Shown inside the signed-in shell (which already provides the <main> landmark). */
export default function AppNotFound() {
  return (
    <section aria-labelledby="nf">
      <h1 id="nf" className="text-2xl font-semibold">Not found</h1>
      <p className="mt-2">This page does not exist, or you do not have access to it.</p>
      <Link href="/overview" className="mt-4 inline-flex min-h-11 items-center underline">Back to the overview</Link>
    </section>
  );
}
