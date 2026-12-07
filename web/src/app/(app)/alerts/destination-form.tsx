import { saveDestination } from "./actions";
import { MODULE_LABEL, SEVERITY_LABEL, type Destination, type DestinationList, type KindSpec } from "@/lib/alerts";

const FIELD = "mt-1 min-h-11 w-full rounded border border-slate-500 px-3";

/** One form for adding and for changing a destination. The fields come from the backend's description of the kind. */
export function DestinationForm({ kind, list, dest, idPrefix }: { kind: KindSpec; list: DestinationList; dest?: Destination; idPrefix: string }) {
  const id = (n: string) => `${idPrefix}-${n}`;
  return (
    <form action={saveDestination} className="grid max-w-3xl gap-3 sm:grid-cols-2">
      {dest && <input type="hidden" name="id" value={dest.id} />}
      <input type="hidden" name="kind" value={kind.key} />
      <div className="sm:col-span-2">
        <label htmlFor={id("name")} className="block text-sm font-medium">Name</label>
        <input id={id("name")} name="name" required maxLength={80} defaultValue={dest?.name ?? ""} placeholder={kind.group === "chat" ? "For example #security-alerts" : "For example Security board"} className={FIELD} />
      </div>
      {kind.fields.map((f) => {
        const saved = dest?.secrets_set[f.name];
        const value = dest?.config[f.name] ?? f.default;
        const help = f.help ? `${id(f.name)}-help` : undefined;
        return (
          <div key={f.name} className={f.kind === "url" || f.secret ? "sm:col-span-2" : ""}>
            <label htmlFor={id(f.name)} className="block text-sm font-medium">{f.label}{saved ? " (leave empty to keep the saved one)" : ""}{!f.required ? " (optional)" : ""}</label>
            {f.kind === "choice" ? (
              <select id={id(f.name)} name={`cfg_${f.name}`} defaultValue={value} className={FIELD}>{f.choices.map((c) => <option key={c} value={c}>{c}</option>)}</select>
            ) : (
              <input id={id(f.name)} name={`cfg_${f.name}`} type={f.secret ? "password" : f.kind === "url" ? "url" : "text"} autoComplete="off" maxLength={600}
                required={f.required && !saved} defaultValue={f.secret ? "" : value} aria-describedby={help} className={FIELD} />
            )}
            {f.help && <p id={help} className="mt-1 text-xs text-slate-700">{f.help}</p>}
          </div>
        );
      })}
      <fieldset className="sm:col-span-2">
        <legend className="text-sm font-medium">Send alerts about</legend>
        <div className="mt-1 grid gap-x-6 sm:grid-cols-2">
          {list.modules.map((m) => (
            <label key={m} className="flex min-h-11 items-center gap-2 text-sm">
              <input type="checkbox" name="modules" value={m} defaultChecked={dest ? dest.modules.includes(m) : m === "cloud"} className="size-4" />
              {MODULE_LABEL[m] ?? m}
            </label>
          ))}
        </div>
      </fieldset>
      <div>
        <label htmlFor={id("sev")} className="block text-sm font-medium">Only when the severity is</label>
        <select id={id("sev")} name="min_severity" defaultValue={dest?.min_severity ?? "high"} className={FIELD}>
          {list.severities.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s] ?? s}</option>)}
        </select>
      </div>
      <label className="flex min-h-11 items-center gap-2 self-end text-sm">
        <input type="checkbox" name="enabled" defaultChecked={dest ? dest.enabled : true} className="size-4" /> Active
      </label>
      <div className="sm:col-span-2">
        <button type="submit" className="min-h-11 rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">{dest ? "Save changes" : "Add destination"}</button>
      </div>
    </form>
  );
}
