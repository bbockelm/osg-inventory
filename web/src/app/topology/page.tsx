import type { Metadata } from "next";
import { Suspense } from "react";
import { DocumentTitle } from "../components/DocumentTitle";
import { SiteHeader } from "../components/SiteHeader";
import { Topology } from "../components/Topology";

export const metadata: Metadata = {
  title: "Topology: OSG Inventory",
};

export default function TopologyPage() {
  return (
    <main className="shell page">
      <DocumentTitle title="Topology: OSG Inventory" />
      <SiteHeader current="/topology" />
      <h1>OSG Topology</h1>
      <Suspense fallback={<p className="lede">Loading Topology…</p>}>
        <Topology />
      </Suspense>
    </main>
  );
}
