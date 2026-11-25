import { describe, expect, it } from "vitest";
import { formatBytes, formatRelative, formatUtcDate, isoDateFromToday } from "./format";

describe("format", () => {
  it("formats bytes", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(16 * 1024 ** 3)).toBe("16 GB");
    expect(formatBytes(-1)).toBe("—");
  });

  it("formats relative times", () => {
    const now = new Date("2026-11-25T12:00:00Z");
    expect(formatRelative("2026-11-25T11:59:50Z", now)).toBe("just now");
    expect(formatRelative("2026-11-25T11:30:00Z", now)).toBe("30 min ago");
    expect(formatRelative("2026-11-25T09:00:00Z", now)).toBe("3 h ago");
    expect(formatRelative("garbage", now)).toBe("—");
  });

  it("shows the stored UTC calendar day regardless of local time zone", () => {
    expect(formatUtcDate("2026-12-25T23:59:59.999Z")).toContain("25");
    expect(formatUtcDate(null)).toBe("—");
  });

  it("builds local ISO dates", () => {
    expect(isoDateFromToday(30, new Date(2026, 10, 25))).toBe("2026-12-25");
    expect(isoDateFromToday(0, new Date(2026, 0, 5))).toBe("2026-01-05");
  });
});
