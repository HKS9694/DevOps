export function NoPermission({ what }: { what: string }) {
  return (
    <section aria-labelledby="np">
      <h1 id="np" className="text-2xl font-semibold">Not available</h1>
      <p role="status" className="mt-3 max-w-xl">{what}</p>
    </section>
  );
}
