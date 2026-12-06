import type { Metadata } from "next";
import { DocumentTitle } from "../components/DocumentTitle";
import { SiteHeader } from "../components/SiteHeader";
import { Status } from "../components/Status";

export const metadata: Metadata = {
  title: "Status: OSG Inventory",
};

export default function StatusPage() {
  return (
    <main className="shell status-page">
      <DocumentTitle title="Status: OSG Inventory" />
      <SiteHeader current="/status" />
      <h1>Status</h1>
      <Status />
    </main>
  );
}
