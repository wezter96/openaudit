# Browser journeys

From the repository root run `bun install --frozen-lockfile`. Then run the following in this directory.

```sh
bun install --frozen-lockfile
./node_modules/.bin/playwright-core install chromium-headless-shell
bun run test:e2e
```

Use `bun run ui` for individual tests and recordings. The runner starts local services and refuses to reuse an occupied port.
