import type { Metadata } from "next";
import Link from "next/link";
import { DocumentTitle } from "../components/DocumentTitle";
import { Status } from "../components/Status";

export const metadata: Metadata = {
  title: "Status: OSG Inventory",
};

export default function StatusPage() {
  return (
    <main className="shell status-page">
      <DocumentTitle title="Status: OSG Inventory" />
      <header className="topbar">
        <p className="brand">
          <Link href="/">OSG Inventory</Link>
        </p>
        <Link href="/">Back to the inventory</Link>
      </header>
      <h1>Status</h1>
      <Status />
    </main>
  );
}
