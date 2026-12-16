import { request, type FullConfig } from "@playwright/test";
import { randomBytes } from "node:crypto";

export const ADMIN_EMAIL = "admin@e2e.test";
export const DOMAIN = "client.e2e.test";

export default async function globalSetup(config: FullConfig) {
    const baseURL = config.projects[0].use.baseURL!;
    const password = `e2e-${randomBytes(12).toString("hex")}`;
    const api = await request.newContext({ baseURL });
    const setup = await api.post("/api/v1/setup", { data: { email: ADMIN_EMAIL, password } });
    if (!setup.ok()) throw new Error(`setup failed: ${setup.status()} ${await setup.text()}`);
    const domain = await api.post("/api/v1/domains", {
        data: { name: DOMAIN, primary_host: "mail.client.e2e.test", primary_port: 25, primary_tls: "none" },
    });
    if (!domain.ok()) throw new Error(`domain failed: ${domain.status()} ${await domain.text()}`);
    await api.dispose();
    process.env.XERONMX_E2E_PASSWORD = password;
}
