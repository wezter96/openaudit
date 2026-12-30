import { afterAll, describe, expect, test } from "bun:test";
import { createRequire } from "node:module";
import { join } from "node:path";

import {
	browserGuardFiles,
	type GuardContext,
	installOriginGuard,
	ORIGIN_ENV,
} from "../src/browser-guard";

interface TestBrowser {
	newContext(options?: {
		readonly permissions?: ReadonlyArray<string>;
	}): Promise<
		GuardContext & {
			newPage(): Promise<{
				goto(url: string, opts?: { waitUntil?: string }): Promise<unknown>;
				textContent(selector: string): Promise<string | null>;
				waitForLoadState(state?: string): Promise<void>;
				waitForTimeout(ms: number): Promise<void>;
				url(): string;
			}>;
			close(): Promise<void>;
		}
	>;
	close(): Promise<void>;
}

interface TestPlaywright {
	readonly chromium: {
		launch(options?: { readonly channel?: string }): Promise<TestBrowser>;
	};
}

// playwright-core is an optional dependency of @openaudit/auditors.
const loadChromium = async (): Promise<TestBrowser | undefined> => {
	try {
		const require = createRequire(
			join(import.meta.dir, "../../auditors/package.json"),
		);
		// SAFETY: playwright-core exports `{ chromium: { launch } }` when installed.
		const pw = (await import(
			require.resolve("playwright-core")
		)) as TestPlaywright;
		const browser = await pw.chromium
			.launch()
			.catch(() => pw.chromium.launch({ channel: "chrome" }));
		return browser;
	} catch {
		return undefined;
	}
};

const html = (body: string) =>
	new Response(body, { headers: { "content-type": "text/html" } });

describe("browser origin guard", async () => {
	const elsewhereHits: string[] = [];
	let flips = 0;
	let finalHits = 0;
	const elsewhere = Bun.serve({
		port: 0,
		fetch: (req) => {
			elsewhereHits.push(new URL(req.url).pathname);
			return new Response("elsewhere", {
				headers: { "content-type": "text/html" },
			});
		},
	});
	const leak = (path: string) =>
		Response.redirect(`${elsewhere.url}leak${path}`, 302);
	const routes = new Map<string, () => Response>([
		["/hop.png", () => leak("/hop.png")],
		["/nav", () => leak("/nav")],
		["/same", () => Response.redirect("/page", 302)],
		// Stateful: first request redirects on-origin, later ones off-origin.
		[
			"/flip",
			() => {
				flips++;
				return flips === 1
					? Response.redirect("/flip-final", 302)
					: leak("/flip");
			},
		],
		[
			"/flip-final",
			() => {
				finalHits++;
				return finalHits === 1 ? html("<h1>final</h1>") : leak("/final");
			},
		],
		[
			"/ws-page",
			() =>
				html(
					`<html><body><script>new WebSocket("${elsewhere.url.toString().replace("http", "ws")}sock")</script></body></html>`,
				),
		],
	]);
	const page = () =>
		html(
			`<html><body><h1>page</h1><img src="/hop.png"><img src="${elsewhere.url}direct.png"><script src="${elsewhere.url}x.js"></script></body></html>`,
		);
	const target = Bun.serve({
		port: 0,
		fetch: (req) => (routes.get(new URL(req.url).pathname) ?? page)(),
	});
	const browser = await loadChromium();
	afterAll(async () => {
		await browser?.close();
		target.stop(true);
		elsewhere.stop(true);
	});
	const origin = target.url.origin;

	test.skipIf(!browser)(
		"blocks other origins, including via redirects and subresources",
		async () => {
			if (!browser) return;
			const context = await browser.newContext({
				permissions: ["local-network-access"],
			});
			await installOriginGuard(context, origin);
			const page = await context.newPage();

			await page.goto(`${origin}/page`);
			expect(await page.textContent("h1")).toBe("page");
			await page.waitForLoadState("networkidle");

			// Same-origin redirects still work; the verified final body is served.
			await page.goto(`${origin}/same`);
			expect(await page.textContent("h1")).toBe("page");

			// A server that changes its answer between requests gets no second,
			// unrouted request from the browser.
			await page.goto(`${origin}/flip`);
			expect(await page.textContent("h1")).toBe("final");

			// WebSockets to other origins are refused.
			await page.goto(`${origin}/ws-page`);
			await page.waitForTimeout(300);

			// Redirect to another origin and direct navigation both fail.
			await expect(page.goto(`${origin}/nav`)).rejects.toThrow();
			await expect(page.goto(`${elsewhere.url}`)).rejects.toThrow();
			await context.close();

			expect(elsewhereHits).toEqual([]);
		},
		// Chromium starts slowly on shared CI runners.
		30_000,
	);

	test.skipIf(!browser)(
		"the generated init-page installs the same guard",
		async () => {
			if (!browser) return;
			process.env[ORIGIN_ENV] = origin;
			// SAFETY: test double or fixture satisfies the fields exercised by this test.
			const mod = (await import(browserGuardFiles().initPage)) as {
				default: (arg: { page: unknown }) => Promise<void>;
			};
			const context = await browser.newContext({
				permissions: ["local-network-access"],
			});
			const page = await context.newPage();
			await mod.default({ page });
			await expect(page.goto(`${elsewhere.url}`)).rejects.toThrow();
			await context.close();
			expect(elsewhereHits).toEqual([]);
		},
	);
});
