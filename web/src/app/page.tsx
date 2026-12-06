import { Suspense } from "react";
import { Inventory } from "./components/Inventory";
import { SiteHeader } from "./components/SiteHeader";

export default function Page() {
  return (
    <main className="shell">
      <SiteHeader current="/" brandHeading />
      <Suspense fallback={<p className="lede">Loading the inventory…</p>}>
        <Inventory />
      </Suspense>
    </main>
  );
}
