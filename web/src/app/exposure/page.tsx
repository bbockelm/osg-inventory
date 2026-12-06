import type { Metadata } from "next";
import { Suspense } from "react";
import { DocumentTitle } from "../components/DocumentTitle";
import { Exposure } from "../components/Exposure";
import { SiteHeader } from "../components/SiteHeader";

export const metadata: Metadata = {
  title: "Exposure: OSG Inventory",
};

export default function ExposurePage() {
  return (
    <main className="shell page">
      <DocumentTitle title="Exposure: OSG Inventory" />
      <SiteHeader current="/exposure" />
      <h1>Exposure</h1>
      <Suspense fallback={<p className="lede">Loading live checks…</p>}>
        <Exposure />
      </Suspense>
    </main>
  );
}
