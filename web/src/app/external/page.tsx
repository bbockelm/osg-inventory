import type { Metadata } from "next";
import { Suspense } from "react";
import { DocumentTitle } from "../components/DocumentTitle";
import { External } from "../components/External";
import { SiteHeader } from "../components/SiteHeader";

export const metadata: Metadata = {
  title: "External services: OSG Inventory",
};

export default function ExternalPage() {
  return (
    <main className="shell page">
      <DocumentTitle title="External services: OSG Inventory" />
      <SiteHeader current="/external" />
      <h1>External services</h1>
      <Suspense fallback={<p className="lede">Loading external services…</p>}>
        <External />
      </Suspense>
    </main>
  );
}
