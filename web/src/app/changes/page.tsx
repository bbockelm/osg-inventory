import type { Metadata } from "next";
import { Suspense } from "react";
import { Changes } from "../components/Changes";
import { DocumentTitle } from "../components/DocumentTitle";
import { SiteHeader } from "../components/SiteHeader";

export const metadata: Metadata = {
  title: "Changes: OSG Inventory",
};

export default function ChangesPage() {
  return (
    <main className="shell page">
      <DocumentTitle title="Changes: OSG Inventory" />
      <SiteHeader current="/changes" />
      <h1>Changes</h1>
      <Suspense fallback={<p className="lede">Loading changes…</p>}>
        <Changes />
      </Suspense>
    </main>
  );
}
