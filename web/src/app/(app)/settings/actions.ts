"use server";
import { redirect } from "next/navigation";
import { api } from "@/lib/backend";
import { getContext } from "@/lib/me";
import { rotateOutcome } from "@/lib/rotate";
import { uiRights } from "@/lib/roles";

export type RotateState = { status: "idle" } | { status: "done"; key: string } | { status: "error"; message: string };

/** Rotates the company API key. Needs a recent sign-in (the backend enforces it); the new key is
 *  returned to the page once, held in memory only, and never put in a URL, cookie or log. */
export async function rotateKey(_prev: RotateState, formData: FormData): Promise<RotateState> {
  const { me } = await getContext();
  if (!uiRights(me).canRotateKey) return { status: "error", message: "Only company administrators can rotate the API key." };
  if (formData.get("confirm") !== "yes") return { status: "error", message: "Please tick the box to confirm." };
  try {
    const { data } = await api<{ api_key: string }>("/tenant/api-key/rotate", { method: "POST", returnTo: "/settings" });
    return { status: "done", key: data.api_key };
  } catch (e) {
    const out = rotateOutcome(e);
    if (out.kind === "reauth") redirect("/auth/login?reauth=1&returnTo=%2Fsettings%3Fnotice%3Dreauth");
    return { status: "error", message: out.message };
  }
}
