import { byCss, flow, type PromiseApp } from "spana-test";

async function openCatalog(app: PromiseApp) {
	await app.openLink("http://127.0.0.1:27414/auditors");
	// The catalog arrives as HTML before React attaches the search handler.
	await app.waitForFunction(
		() =>
			Object.keys(document.querySelector("input[type=search]") ?? {}).some(
				(key) => key.startsWith("__reactProps"),
			),
		undefined,
		{ timeout: 45000 },
	);
}

export default [
	flow(
		"Search auditors and recover from an empty result",
		async ({ app, expect }) => {
			await openCatalog(app);
			await expect(byCss("section[id]:not(#playbooks) li h3")).toBeVisible();
			await app.tap(byCss("input[type=search]"));
			await app.type("zzzz");
			await expect(byCss("p[aria-live=polite]")).toContainText("0 of ");
			await expect(byCss("section[id]:not(#playbooks) li h3")).toHaveCount(0);
			for (let i = 0; i < 4; i++) await app.pressKey("Backspace");
			await app.type("Semgrep");
			await expect(byCss("section[id]:not(#playbooks) li h3")).toBeVisible();
			await expect(byCss("section[id]:not(#playbooks) li")).toContainText(
				"Semgrep",
			);
		},
	),
	flow("Filter the catalog by engine", async ({ app, expect }) => {
		await openCatalog(app);
		await app.tap(byCss("input[type=search]"));
		await app.type("Semgrep SAST");
		await app.tap(byCss("input[value=external]"));
		await expect(byCss("input[value=external]:checked")).toBeVisible();
		await expect(byCss("section[id]:not(#playbooks) li h3")).toBeVisible();
		await app.tap(byCss("input[value=builtin]"));
		await expect(byCss("input[value=builtin]:checked")).toBeVisible();
		await expect(byCss("section[id]:not(#playbooks) li h3")).toHaveCount(0);
		await expect(byCss("p[aria-live=polite]")).toContainText("0 of ");
	}),
];
