import { expect } from "@playwright/test";
import { describePages } from "./pages";

// Against a multi-repository inventory (fixturedb -repos): three repositories, the latest sync
// could not fetch lab-config, so its endpoint is kept and marked stale.

describePages([
  {
    name: "home",
    path: "/",
    expect: async (page) => {
      const strip = page.getByRole("list", { name: "Inventory coverage" });
      await expect(strip.getByRole("link", { name: "1111111" })).toHaveAttribute("href", /github\.com\/example\/apps-config\/commit\/1111111/);
      await expect(strip.getByRole("link", { name: "2222222" })).toHaveAttribute("href", /github\.com\/example\/lab-config\/commit\/2222222/);
      await expect(strip.getByText("(stale)")).toBeVisible();
      await expect(page.getByLabel("Repository")).toBeVisible();
      await expect(page.getByText("notebooks.example.edu").first()).toBeVisible();
    },
  },
  {
    name: "home-repo-filter",
    path: "/?repo=sites-config",
    expect: async (page) => {
      await expect(page.getByText("gateway.site-a.example.edu").first()).toBeVisible();
      await expect(page.getByText("portal.example.org")).toHaveCount(0);
    },
  },
  {
    name: "home-repo-term",
    path: "/?q=repo%3Aapps-config",
    expect: async (page) => {
      await expect(page.getByText("portal.example.org").first()).toBeVisible();
      await expect(page.getByText("gateway.site-a.example.edu")).toHaveCount(0);
    },
  },
  {
    name: "home-expanded",
    path: "/",
    act: async (page) => {
      await page.getByRole("button", { name: /^Show details for https:\/\/portal\.example\.org/ }).click();
      await expect(page.getByRole("heading", { name: "Where it is defined" })).toBeVisible();
    },
    expect: async (page) => {
      await expect(page.getByRole("link", { name: "manifests/tiger/web" })).toHaveAttribute(
        "href",
        "https://github.com/example/apps-config/tree/1111111aaaaaaabbbbbbbccccccc1111111aaaaa/manifests/tiger/web",
      );
    },
  },
  {
    name: "status",
    path: "/status",
    expect: async (page) => {
      await expect(page.getByRole("heading", { name: "Recent syncs" })).toBeVisible();
      await expect(page.getByText("ssh: handshake failed: knownhosts: key mismatch").first()).toBeVisible();
      await expect(page.getByText(/manifests\/base\/daemonset from github\.com\/example\/shared-manifests\.git/).first()).toBeVisible();
    },
  },
  {
    name: "changes",
    path: "/changes",
    expect: async (page) => {
      await expect(page.getByRole("link", { name: "3333333" }).first()).toHaveAttribute("href", /github\.com\/example\/sites-config\/commit\//);
    },
  },
]);
