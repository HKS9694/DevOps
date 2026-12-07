"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";

export function NavLink({ href, children }: { href: string; children: React.ReactNode }) {
  const path = usePathname();
  const active = path === href || path.startsWith(href + "/");
  return (
    <Link
      href={href}
      aria-current={active ? "page" : undefined}
      className={`inline-flex min-h-11 items-center rounded px-3 py-2 text-sm font-medium lg:flex lg:min-h-10 lg:w-full ${
        active ? "bg-forest-800 text-white" : "text-slate-800 hover:bg-slate-200"
      }`}
    >
      {children}
    </Link>
  );
}
