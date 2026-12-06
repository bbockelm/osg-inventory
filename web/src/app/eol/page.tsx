import type { Metadata } from "next";
import { Suspense } from "react";
import { DocumentTitle } from "../components/DocumentTitle";
import { EndOfLife } from "../components/EndOfLife";
import { SiteHeader } from "../components/SiteHeader";

export const metadata: Metadata = {
  title: "End of life: OSG Inventory",
};

export default function EOLPage() {
  return (
    <main className="shell page">
      <DocumentTitle title="End of life: OSG Inventory" />
      <SiteHeader current="/eol" />
      <h1>End of life</h1>
      <Suspense fallback={<p className="lede">Loading end-of-life status…</p>}>
        <EndOfLife />
      </Suspense>
    </main>
  );
}
