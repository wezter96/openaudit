import { describe, expect, test } from "bun:test";

import { formatDuration } from "../src";

describe("formatDuration", () => {
	test("rounds milliseconds, seconds and whole minutes", () => {
		expect(formatDuration(0)).toBe("0ms");
		expect(formatDuration(999)).toBe("999ms");
		expect(formatDuration(1000)).toBe("1.0s");
		expect(formatDuration(1500)).toBe("1.5s");
		expect(formatDuration(59_949)).toBe("59.9s");
		expect(formatDuration(60_000)).toBe("1m0s");
		expect(formatDuration(90_000)).toBe("1m30s");
		expect(formatDuration(119_499)).toBe("1m59s");
	});

	test("carries a rounded 60 seconds into the next minute", () => {
		expect(formatDuration(59_950)).toBe("1m0s");
		expect(formatDuration(119_500)).toBe("2m0s");
	});
});
