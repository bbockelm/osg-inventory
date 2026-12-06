import { expect } from "@playwright/test";
import { describePages } from "./pages";

// Against a database with only a GitOps sync (fixturedb -bare): Topology, observations, end of
// life and live checks are off, and each page says so.

describePages([
  { name: "home", path: "/", expect: (page) => expect(page.getByText("a.example.org").first()).toBeVisible() },
  {
    name: "home-expanded",
    path: "/",
    act: async (page) => {
      await page.getByRole("button", { name: /^Show details for https:\/\/a\.example\.org/ }).click();
      await expect(page.getByRole("heading", { name: "What serves it" })).toBeVisible();
    },
  },
  { name: "changes", path: "/changes" },
  { name: "exposure", path: "/exposure", expect: (page) => expect(page.getByRole("heading", { name: "Live checks are off" })).toBeVisible() },
  { name: "eol", path: "/eol", expect: (page) => expect(page.getByRole("heading", { name: "No end-of-life data yet" })).toBeVisible() },
  {
    name: "external",
    path: "/external",
    expect: (page) => expect(page.getByRole("heading", { name: "No external services observed yet" })).toBeVisible(),
  },
  {
    name: "topology",
    path: "/topology",
    expect: (page) => expect(page.getByRole("heading", { name: "Topology has not been fetched yet" })).toBeVisible(),
  },
  { name: "status", path: "/status", expect: (page) => expect(page.getByRole("heading", { name: "Recent syncs" })).toBeVisible() },
]);
