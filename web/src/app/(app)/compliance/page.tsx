import type { Metadata } from "next";
import Link from "next/link";
import { NoPermission } from "@/components/no-permission";
import { api, ApiError } from "@/lib/backend";
import type { AssessmentSummary, Pack, Profile } from "@/lib/compliance";
import { formatDate } from "@/lib/labels";
import { getContext } from "@/lib/me";
import { uiRights } from "@/lib/roles";
import { createAssessment, saveProfile } from "./actions";

export const metadata: Metadata = { title: { absolute: "Readiness · EsySecure Watch" } };

const NOTICES: Record<string, { text: string; error: boolean }> = {
  profile_saved: { text: "Saved. New assessments will use these frameworks.", error: false },
  pick_one: { text: "Choose at least one framework.", error: true },
  bad_region: { text: "Enter a country code such as IN, GB or US, or leave it empty.", error: true },
  failed: { text: "That did not work. Please try again.", error: true },
};

export default async function CompliancePage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { me } = await getContext();
  if (!uiRights(me).canSeeCompliance) return <NoPermission what="Readiness assessments are available to company administrators." />;
  const sp = await searchParams;
  const notice = NOTICES[(Array.isArray(sp.notice) ? sp.notice[0] : sp.notice) ?? ""];
  let pack: Pack, profile: Profile, list: AssessmentSummary[];
  try {
    pack = (await api<Pack>("/compliance/pack", { returnTo: "/compliance" })).data;
    profile = (await api<Profile>("/compliance/profile", { returnTo: "/compliance" })).data;
    list = (await api<AssessmentSummary[]>("/compliance/assessments", { returnTo: "/compliance" })).data;
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) return <NoPermission what="The readiness module is not switched on for your company. Ask your IT provider to enable it." />;
    throw e;
  }
  const names = Object.fromEntries(pack.frameworks.map((f) => [f.id, f.name]));
  return (
    <section aria-labelledby="h">
      <h1 id="h" className="text-2xl font-semibold">Readiness</h1>
      <p className="mt-1 max-w-3xl text-slate-800">{pack.disclaimer}</p>
      {notice && (
        <p role={notice.error ? "alert" : "status"} className={`mt-4 rounded border px-4 py-3 ${notice.error ? "border-red-300 bg-red-50 text-red-900" : "border-green-400 bg-green-50 text-green-950"}`}>
          {notice.text}
        </p>
      )}

      <h2 className="mt-8 text-lg font-semibold">Which rules apply to you?</h2>
      <form action={saveProfile} className="mt-2 max-w-3xl rounded border border-slate-300 bg-white p-4">
        <fieldset>
          <legend className="text-sm text-slate-800">Choose every set of rules that may apply. One answer counts for every framework a question belongs to.</legend>
          <ul className="mt-3 space-y-3">
            {pack.frameworks.map((f) => (
              <li key={f.id} className="flex items-start gap-2">
                <input id={`fw-${f.id}`} type="checkbox" name="frameworks" value={f.id} defaultChecked={profile.frameworks.includes(f.id)} className="mt-1 size-5" />
                <label htmlFor={`fw-${f.id}`}>
                  <span className="font-medium">{f.name}</span> <span className="text-slate-700">({f.region})</span>
                  {f.review_needed && <span className="block text-sm text-amber-900">Content not yet reviewed by a lawyer.</span>}
                </label>
              </li>
            ))}
          </ul>
        </fieldset>
        <div className="mt-3">
          <label htmlFor="home_region" className="block text-sm font-medium">Main country (optional)</label>
          <input id="home_region" name="home_region" defaultValue={profile.home_region} maxLength={8} placeholder="IN, GB, US..." className="mt-1 min-h-11 w-32 rounded border border-slate-500 px-3" />
        </div>
        <button type="submit" className="mt-4 min-h-11 rounded bg-slate-900 px-5 font-medium text-white hover:bg-slate-700">Save</button>
      </form>

      <h2 className="mt-8 text-lg font-semibold">Assessments</h2>
      <form action={createAssessment} className="mt-2 flex max-w-3xl flex-wrap items-end gap-3">
        {list.length > 0 && (
          <div>
            <label htmlFor="copy_from" className="block text-sm font-medium">Start from</label>
            <select id="copy_from" name="copy_from" defaultValue="" className="mt-1 min-h-11 rounded border border-slate-500 bg-white px-2">
              <option value="">A blank assessment</option>
              {list.map((a) => <option key={a.id} value={a.id}>Copy answers from #{a.id}</option>)}
            </select>
          </div>
        )}
        <button type="submit" disabled={profile.frameworks.length === 0} className="min-h-11 rounded border border-slate-700 px-4 font-medium hover:bg-slate-100 disabled:opacity-50">Start a new assessment</button>
        {profile.frameworks.length === 0 && <span className="text-sm">Choose and save your frameworks first.</span>}
      </form>
      {list.length === 0 ? (
        <p role="status" className="mt-4">No assessments yet.</p>
      ) : (
        <ul className="mt-4 max-w-3xl space-y-3">
          {list.map((a) => (
            <li key={a.id} className="rounded border border-slate-300 bg-white p-4">
              <p className="font-medium"><Link href={`/compliance/${a.id}`} className="underline">Assessment #{a.id}</Link> · {a.overall_percent}% <span className="font-normal text-slate-700">readiness (advisory)</span></p>
              <p className="mt-1 text-sm text-slate-800">{a.frameworks.map((f) => names[f] ?? f).join(", ")} · content {a.pack_version} · updated {formatDate(a.updated_at)}{a.status === "archived" ? " · archived" : ""}</p>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
