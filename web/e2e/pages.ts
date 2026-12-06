import fs from "node:fs";
import path from "node:path";
import { expect, test, type Page } from "@playwright/test";

/** One page to open: a path, optionally something to do there, and what must then be on it. */
export interface Scenario {
  name: string;
  path: string;
  /** Run after the page settled; the page settles again afterwards. */
  act?: (page: Page) => Promise<void>;
  /** Checks of the settled page's content. */
  expect?: (page: Page) => Promise<void>;
  /** Console errors that are expected here (a request the page makes on purpose that fails). */
  allowConsole?: RegExp[];
}

const MODES = [
  { name: "desktop-light", width: 1280, height: 900, colorScheme: "light" },
  { name: "desktop-dark", width: 1280, height: 900, colorScheme: "dark" },
  { name: "phone-light", width: 390, height: 844, colorScheme: "light" },
  { name: "phone-dark", width: 390, height: 844, colorScheme: "dark" },
] as const;

const SHOTS = path.resolve(process.env.E2E_SHOTS ?? "e2e-shots");

/** Chromium's console line for a response with an error status (the page handles it). */
export const failedRequest = (status: number) => new RegExp(`Failed to load resource: the server responded with a status of ${status}\\b`);

/** "Loading the inventory…", "Loading Topology…": what a page or section shows until its data arrives. */
const LOADING = /^Loading .*…$/;

async function settle(page: Page) {
  await expect(page.getByText(LOADING), "a loading state never resolved").toHaveCount(0);
  await page.waitForLoadState("networkidle");
  await page.evaluate(() => document.fonts.ready);
}

/**
 * Registers a test per scenario and mode (desktop and phone width, light and dark). Each opens
 * the page, waits until nothing is loading, runs the scenario, saves a full-page screenshot as
 * <E2E_SHOTS>/<project>/<scenario>-<mode>.png, and fails on page errors, console errors the
 * scenario does not expect, and a page wider than the viewport.
 */
export function describePages(scenarios: Scenario[]) {
  for (const mode of MODES) {
    test.describe(mode.name, () => {
      test.use({ viewport: { width: mode.width, height: mode.height }, colorScheme: mode.colorScheme });
      for (const sc of scenarios) {
        test(sc.name, async ({ page }, info) => {
          const problems: string[] = [];
          page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
          page.on("console", (m) => {
            if (m.type() === "error" && !sc.allowConsole?.some((re) => re.test(m.text()))) problems.push(`console error: ${m.text()}`);
          });
          const shot = path.join(SHOTS, info.project.name, `${sc.name}-${mode.name}.png`);
          try {
            await page.goto(sc.path);
            await settle(page);
            if (sc.act) {
              await sc.act(page);
              await settle(page);
            }
            await expect(page.locator("main")).toBeVisible();
            if (sc.expect) await sc.expect(page);
          } finally {
            fs.mkdirSync(path.dirname(shot), { recursive: true });
            await page.screenshot({ path: shot, fullPage: true }).catch(() => {});
          }
          const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
          expect.soft(problems, "page and console errors").toEqual([]);
          expect.soft(overflow, "horizontal page overflow in pixels").toBeLessThanOrEqual(0);
        });
      }
    });
  }
}
