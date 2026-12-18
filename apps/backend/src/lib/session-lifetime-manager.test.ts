import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { mockGetSessionLifetime } = vi.hoisted(() => ({
  mockGetSessionLifetime: vi.fn<() => Promise<number | null>>(),
}));

vi.mock("./config.service", () => ({
  configService: {
    getSessionLifetime: mockGetSessionLifetime,
  },
}));

import { SessionLifetimeManagerImpl } from "./session-lifetime-manager";

describe("SessionLifetimeManagerImpl idle touch and LRU overflow eviction", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-18T00:00:00Z"));
    mockGetSessionLifetime.mockReset();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("refreshes timestamp on touchSession so SESSION_LIFETIME acts as an idle timeout", async () => {
    mockGetSessionLifetime.mockResolvedValue(10_000);
    const manager = new SessionLifetimeManagerImpl<{ id: string }>(
      "StreamableHTTP",
    );

    manager.addSession("active", { id: "active" });
    manager.addSession("abandoned", { id: "abandoned" });

    // Advance 7s and touch only the active session
    vi.advanceTimersByTime(7_000);
    manager.touchSession("active");

    // Advance another 5s (active idle=5s <= 10s; abandoned idle=12s > 10s)
    vi.advanceTimersByTime(5_000);

    const cleaned: string[] = [];
    await manager.cleanupExpiredSessions(async (sessionId) => {
      cleaned.push(sessionId);
      manager.removeSession(sessionId);
    });

    expect(cleaned).toEqual(["abandoned"]);
    expect(manager.getSession("active")).toEqual({ id: "active" });
    expect(manager.getSession("abandoned")).toBeUndefined();
  });

  it("evicts least-recently-used overflow sessions while preserving touched and excluded sessions", async () => {
    const manager = new SessionLifetimeManagerImpl<{ id: string }>(
      "StreamableHTTP",
    );

    manager.addSession("s1", { id: "s1" });
    vi.advanceTimersByTime(1000);
    manager.addSession("s2", { id: "s2" });
    vi.advanceTimersByTime(1000);
    manager.addSession("s3", { id: "s3" });
    vi.advanceTimersByTime(1000);
    // Touch s1 so s2 becomes the oldest idle session
    manager.touchSession("s1");
    vi.advanceTimersByTime(1000);
    manager.addSession("s4", { id: "s4" });

    const evicted: Array<{ id: string; transportId: string }> = [];
    const victimIds = await manager.evictOverflowSessions(
      2,
      async (id, session) => {
        evicted.push({ id, transportId: session.id });
      },
      "s4",
    );

    expect(victimIds).toEqual(["s2", "s3"]);
    expect(evicted).toEqual([
      { id: "s2", transportId: "s2" },
      { id: "s3", transportId: "s3" },
    ]);
    expect(manager.getSessionCount()).toBe(2);
    expect(manager.getSession("s1")).toEqual({ id: "s1" });
    expect(manager.getSession("s4")).toEqual({ id: "s4" });
    expect(manager.getSession("s2")).toBeUndefined();
    expect(manager.getSession("s3")).toBeUndefined();
  });

  it("detaches overflow victims synchronously so concurrent evictions never double-clean", async () => {
    const manager = new SessionLifetimeManagerImpl<{ id: string }>(
      "StreamableHTTP",
    );

    manager.addSession("s1", { id: "s1" });
    vi.advanceTimersByTime(100);
    manager.addSession("s2", { id: "s2" });
    vi.advanceTimersByTime(100);
    manager.addSession("s3", { id: "s3" });

    let releaseCleanup!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseCleanup = resolve;
    });

    const cleanupSpy = vi.fn(async () => {
      await gate;
    });

    const first = manager.evictOverflowSessions(2, cleanupSpy, "s3");
    const second = manager.evictOverflowSessions(2, cleanupSpy, "s3");

    releaseCleanup();
    const [victims1, victims2] = await Promise.all([first, second]);

    expect(victims1).toEqual(["s1"]);
    expect(victims2).toEqual([]);
    expect(cleanupSpy).toHaveBeenCalledTimes(1);
    expect(manager.getSessionCount()).toBe(2);
  });
});
