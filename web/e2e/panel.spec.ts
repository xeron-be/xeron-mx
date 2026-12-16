import { expect, test, type Page } from "@playwright/test";
import { ADMIN_EMAIL, DOMAIN } from "./global-setup";

async function signIn(page: Page) {
    await page.goto("/");
    await page.getByLabel("Email").fill(ADMIN_EMAIL);
    await page.getByLabel("Password", { exact: true }).fill(process.env.XERONMX_E2E_PASSWORD!);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
}

async function openDomain(page: Page) {
    await page.getByRole("button", { name: "Domains", exact: true }).click();
    await expect(page.getByText(DOMAIN).first()).toBeVisible();
}

test.beforeEach(async ({ page }) => {
    page.on("dialog", (d) => d.accept());
    await signIn(page);
});

test("the dashboard shows the domain and no stuck-mail warning", async ({ page }) => {
    await expect(page.getByRole("cell", { name: DOMAIN })).toBeVisible();
    await expect(page.getByText("still queued")).toHaveCount(0);
});

test("a published status page is public and translated", async ({ page, browser }) => {
    await openDomain(page);
    await page.getByRole("button", { name: "Status page" }).click();
    await page.getByLabel("Title shown on the page").fill("Client mail <status>");
    await page.getByRole("button", { name: "Publish" }).click();
    const url = await page.locator("input[readonly]").first().inputValue();
    expect(url).toMatch(/\/status\/[A-Za-z0-9_-]{20,}$/);

    const visitor = await browser.newContext({ locale: "fr-BE", extraHTTPHeaders: { "Accept-Language": "fr-BE,fr;q=0.9" } });
    const pub = await visitor.newPage();
    const res = await pub.goto(url);
    expect(res?.status()).toBe(200);
    await expect(pub.getByRole("heading", { name: "Client mail <status>" })).toBeVisible();
    await expect(pub.locator("html")).toHaveAttribute("lang", "fr");
    expect(await pub.content()).not.toContain("mail.client.e2e.test");
    await visitor.close();
});

test("a flush URL is shown once and can be called without an account", async ({ page, request }) => {
    await openDomain(page);
    await page.getByRole("button", { name: "Deliver now" }).click();
    await page.getByRole("button", { name: "Create a URL" }).click();
    await expect(page.getByText("Shown once")).toBeVisible();
    const url = await page.locator("input[readonly]").first().inputValue();
    expect(url).toContain("/flush/xfl_");

    const res = await request.post(url);
    expect(res.status()).toBe(200);
    expect((await res.json()).primary_up).toBe(false);

    await page.reload();
    await openDomain(page);
    await page.getByRole("button", { name: "Deliver now" }).click();
    await expect(page.getByText(/Active \(xfl_/)).toBeVisible();
    await expect(page.locator("input[readonly]")).toHaveCount(0);
});

test("emergency links need the domain's opt-in and are recorded", async ({ page, browser }) => {
    await openDomain(page);
    await page.getByRole("button", { name: "Emergency access" }).click();
    await expect(page.getByText("Off", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Allow", exact: true }).click();
    await page.getByLabel("Recipient").fill("ceo");
    await page.getByRole("button", { name: "Create a link" }).click();
    const url = await page.locator("input[readonly]").first().inputValue();
    expect(url).toContain("/emergency/xem_");
    await expect(page.getByRole("cell", { name: `ceo@${DOMAIN}` })).toBeVisible();

    const visitor = await browser.newContext();
    const inbox = await visitor.newPage();
    expect((await inbox.goto(url))?.status()).toBe(200);
    await expect(inbox.getByText(`ceo@${DOMAIN}`).first()).toBeVisible();
    await visitor.close();

    await page.getByRole("button", { name: "Timeline" }).click();
    await expect(page.getByText(/held mail listed for ceo@/)).toBeVisible();

    await openDomain(page);
    await page.getByRole("button", { name: "Emergency access" }).click();
    await page.getByRole("button", { name: "Turn off and revoke all links" }).click();
    await expect(page.getByText("Revoked")).toBeVisible();
    const after = await browser.newContext();
    expect((await (await after.newPage()).goto(url))?.status()).toBe(410);
    await after.close();
});

test("the usage page lists the domain and exports CSV", async ({ page }) => {
    await page.getByRole("button", { name: "Usage", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Usage" })).toBeVisible();
    await expect(page.getByRole("cell", { name: DOMAIN })).toBeVisible();
    const csv = await page.request.get(await page.getByRole("link", { name: "Export CSV" }).getAttribute("href") ?? "");
    expect(csv.status()).toBe(200);
    expect(await csv.text()).toMatch(/^domain,day,received/);
});

test("the panel switches language", async ({ page }) => {
    await page.getByLabel("Language").selectOption("fr");
    await expect(page.getByRole("heading", { name: "Vue d'ensemble" })).toBeVisible();
    await page.getByRole("button", { name: "Consommation" }).click();
    await expect(page.getByRole("heading", { name: "Consommation" })).toBeVisible();
    await page.getByLabel("Langue").selectOption("en");
});

test("the timeline is a paged, searchable and sortable table", async ({ page }) => {
    const domains = await (await page.request.get("/api/v1/domains")).json();
    const id = domains.domains.find((d: { name: string }) => d.name === DOMAIN).id;
    for (let i = 0; i < 28; i++) {
        const res = await page.request.patch(`/api/v1/domains/${id}`, {
            data: { accept_mode: i % 2 === 0 ? "outage" : "always" },
        });
        expect(res.ok()).toBeTruthy();
    }

    await page.getByRole("button", { name: "Timeline" }).click();
    const table = page.locator("table.events-table");
    await expect(table.getByRole("columnheader", { name: /Date/ })).toBeVisible();
    await expect(table.locator("tbody > tr")).toHaveCount(25);
    await expect(page.getByText(/Page 1 of \d+/)).toBeVisible();

    await page.getByRole("button", { name: "Next" }).click();
    await expect(page.getByText(/Page 2 of \d+/)).toBeVisible();
    await page.getByRole("button", { name: "Previous" }).click();

    const newest = await table.locator("tbody > tr").first().locator("td").first().getAttribute("title");
    await table.getByRole("button", { name: /Date/ }).click();
    await expect(table.locator("tbody > tr").first().getByText("Daemon started")).toBeVisible();
    await table.getByRole("button", { name: /Date/ }).click();
    await expect(table.locator("tbody > tr").first().locator("td").first()).toHaveAttribute("title", newest ?? "");

    await page.getByPlaceholder(/Event, domain, account/).fill("Domain added");
    await page.getByRole("button", { name: "Search" }).click();
    await expect(table.locator("tbody > tr")).toHaveCount(1);
    await expect(table.getByRole("cell", { name: DOMAIN })).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Pages" })).toHaveCount(0);

    await page.getByPlaceholder(/Event, domain, account/).fill("accept_mode");
    await page.getByRole("button", { name: "Search" }).click();
    await expect(page.getByText("25 shown of 28")).toBeVisible();
    await table.locator("tbody > tr").first().getByRole("button", { name: "Details" }).click();
    await expect(page.getByText(/always → outage|outage → always/).last()).toBeVisible();
});
