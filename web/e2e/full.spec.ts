import { expect, type Page } from "@playwright/test";
import { describePages, failedRequest } from "./pages";

// Against the full fixture (go run ./internal/dbtest/cmd/fixturedb): every page has data.

const heading = (page: Page, name: string | RegExp) => expect(page.getByRole("heading", { name }).first()).toBeVisible();

/** Opens an inventory row's details by the address in its toggle's label. */
async function expand(page: Page, address: RegExp) {
  const toggle = page.getByRole("button", { name: new RegExp(`^Show details for ${address.source}`) }).first();
  await toggle.click();
  await expect(page.getByRole("button", { name: new RegExp(`^Hide details for ${address.source}`) }).first()).toBeVisible();
}

describePages([
  {
    name: "home",
    path: "/",
    expect: async (page) => {
      await expect(page.getByRole("table").first()).toBeVisible();
      await expect(page.getByText("ce1.example.org").first()).toBeVisible();
      await expect(page.getByText("cache.example.org").first()).toBeVisible();
    },
  },
  {
    // The Origin filter through the form, then a GitOps endpoint's details.
    name: "home-gitops-expanded",
    path: "/",
    act: async (page) => {
      await page.locator("select[name=origin]").selectOption("gitops");
      await page.getByRole("button", { name: "Search", exact: true }).click();
      await page.waitForURL(/[?&]origin=gitops\b/);
      await expect(page.getByText("ce1.example.org")).toHaveCount(0);
      await expand(page, /https:\/\/a\.example\.org/);
    },
    expect: (page) => heading(page, "What serves it"),
  },
  {
    // A registered and observed external endpoint: its Topology registration and what it advertises.
    name: "home-external-expanded",
    path: "/?origin=external",
    act: async (page) => {
      await expect(page.getByText("a.example.org/app")).toHaveCount(0);
      await expand(page, /ce\.example\.org/);
    },
    expect: async (page) => {
      await heading(page, "Where it is registered");
      await heading(page, "What it advertises");
    },
  },
  {
    name: "version-query",
    path: "/?q=tomcat%3C10",
    expect: (page) => heading(page, /^Confirmed \(\d+\)$/),
  },
  {
    name: "changes",
    path: "/changes",
    expect: (page) => expect(page.getByText(/^\d+ changes?$/)).toBeVisible(),
  },
  {
    name: "changes-endpoint",
    path: "/changes?endpoint=tiger%2Fosg%2FIngress%2Fa%2Fa.example.org",
    act: async (page) => {
      const json = page.locator("details.val-json > summary").first();
      if (await json.count()) await json.click();
    },
  },
  {
    name: "changes-none",
    path: "/changes?kind=topology_updated",
    expect: (page) => expect(page.getByText("No changes match these filters.")).toBeVisible(),
  },
  {
    name: "exposure",
    path: "/exposure",
    expect: async (page) => {
      await heading(page, "Findings");
      await heading(page, "Certificates, soonest expiry first");
    },
  },
  { name: "exposure-finding", path: "/exposure?finding=cert_expiring" },
  {
    name: "eol",
    path: "/eol",
    expect: async (page) => {
      await heading(page, "Operating systems");
      await heading(page, "Software");
    },
  },
  {
    name: "eol-explainer",
    path: "/eol?status=eol",
    act: (page) => page.locator("details.explainer summary").click(),
  },
  {
    name: "external",
    path: "/external",
    expect: async (page) => {
      await heading(page, "Poll health");
      await heading(page, "OSPool execute points");
    },
  },
  { name: "external-filtered", path: "/external?source=pelican&stale=1" },
  {
    name: "topology",
    path: "/topology",
    expect: (page) => expect(page.getByRole("list", { name: "Topology copy" })).toBeVisible(),
  },
  {
    // Search through the form, then open a resource from the results.
    name: "topology-search-resource",
    path: "/topology",
    act: async (page) => {
      await page.getByLabel("Find a resource, host, site, facility, VO or project").fill("example");
      await page.getByRole("button", { name: "Search", exact: true }).click();
      await page.waitForURL(/[?&]q=example\b/);
      await page.getByRole("link", { name: "TOPO-CE", exact: true }).first().click();
      await page.waitForURL(/[?&]resource=TOPO-CE\b/);
    },
    expect: (page) => heading(page, /TOPO-CE/),
  },
  {
    name: "topology-missing",
    path: "/topology?resource=NOPE",
    allowConsole: [failedRequest(404)],
    expect: (page) => heading(page, "No resource NOPE"),
  },
  {
    name: "status",
    path: "/status",
    expect: (page) => heading(page, "Recent syncs"),
  },
]);
