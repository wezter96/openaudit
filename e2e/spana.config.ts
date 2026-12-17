import { defineConfig } from "spana-test";

export default defineConfig({
	flowDir: "./flows",
	platforms: ["web"],
	apps: {
		web: {
			url: "about:blank",
		},
	},
	defaults: {
		workers: 1,
		waitTimeout: 10000,
	},
	execution: {
		web: {
			engine: "cdp",
			headless: true,
			freshContextPerFlow: true,
		},
	},
	webServer: [
		{
			command: "PORT=27415 CORS_ORIGIN=http://127.0.0.1:27414 bun src/index.ts",
			url: "http://127.0.0.1:27415/",
			cwd: "../apps/server",
			timeout: 90000,
			reuseExistingServer: false,
		},
		{
			command:
				"VITE_SERVER_URL=http://127.0.0.1:27415 bun run dev --host 127.0.0.1 --port 27414 --strictPort",
			url: "http://127.0.0.1:27414/",
			cwd: "../apps/web",
			timeout: 90000,
			reuseExistingServer: false,
		},
	],
});
