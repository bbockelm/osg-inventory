import { expect, type Page } from "@playwright/test";
import { describePages, failedRequest } from "./pages";

// Against no database: the API answers 503 until the worker's first sync, and every page says
// there is no data yet. Chromium logs each 503 as a console error; those are expected.

const allowConsole = [failedRequest(503)];
const noData = {
  allowConsole,
  expect: (page: Page) => expect(page.getByText(/No data yet/).first()).toBeVisible(),
};

describePages([
  { name: "home", path: "/", ...noData },
  { name: "changes", path: "/changes", ...noData },
  { name: "exposure", path: "/exposure", ...noData },
  { name: "eol", path: "/eol", ...noData },
  { name: "external", path: "/external", ...noData },
  { name: "topology", path: "/topology", ...noData },
  { name: "status", path: "/status", ...noData },
]);
