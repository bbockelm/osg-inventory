import Link from "next/link";
import { Suspense } from "react";
import { Inventory } from "./components/Inventory";

export default function Page() {
  return (
    <main className="shell">
      <header className="topbar">
        <h1 className="brand">
          <Link href="/">OSG Inventory</Link>
        </h1>
      </header>
      <Suspense fallback={<p className="lede">Loading the inventory…</p>}>
        <Inventory />
      </Suspense>
    </main>
  );
}
