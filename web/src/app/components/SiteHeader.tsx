import Link from "next/link";
import { SignedIn } from "./SignedIn";

const PAGES = [
  { href: "/", label: "Inventory" },
  { href: "/changes", label: "Changes" },
  { href: "/exposure", label: "Exposure" },
  { href: "/eol", label: "End of life" },
  { href: "/external", label: "External services" },
  { href: "/topology", label: "Topology" },
  { href: "/status", label: "Status" },
] as const;

export type PagePath = (typeof PAGES)[number]["href"];

/** The brand, the links between the pages (current is the page it is on), and who is signed in. */
export function SiteHeader({ current, brandHeading = false }: { current: PagePath; brandHeading?: boolean }) {
  const Brand = brandHeading ? "h1" : "p";
  return (
    <header className="topbar">
      <Brand className="brand">
        <Link href="/">OSG Inventory</Link>
      </Brand>
      <nav className="site-nav" aria-label="Pages">
        <ul>
          {PAGES.map((p) => (
            <li key={p.href}>
              <Link href={p.href} aria-current={p.href === current ? "page" : undefined}>
                {p.label}
              </Link>
            </li>
          ))}
        </ul>
      </nav>
      <SignedIn />
    </header>
  );
}
