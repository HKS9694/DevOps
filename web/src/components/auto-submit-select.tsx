"use client";
/** A dropdown that sends its form as soon as the choice changes (the form also has a normal button, so it works without scripts). */
export function AutoSubmitSelect({ id, name, defaultValue, className, children, label }: { id: string; name: string; defaultValue: string; className?: string; children: React.ReactNode; label: string }) {
  return (
    <select id={id} name={name} defaultValue={defaultValue} aria-label={label} className={className} onChange={(e) => e.currentTarget.form?.requestSubmit()}>
      {children}
    </select>
  );
}
