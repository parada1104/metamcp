import logger from "@/utils/logger";

import { configService } from "./config.service";

export interface SessionLifetimeManager<T> {
  addSession(sessionId: string, session: T): void;
  removeSession(sessionId: string): void;
  getSession(sessionId: string): T | undefined;
  touchSession(sessionId: string): void;
  getAllSessions(): Map<string, T>;
  getSessionAge(sessionId: string): number | undefined;
  isSessionExpired(sessionId: string): Promise<boolean>;
  cleanupExpiredSessions(
    cleanupCallback: (sessionId: string, session: T) => Promise<void>,
  ): Promise<void>;
  evictOverflowSessions(
    maxSessions: number,
    cleanupCallback: (sessionId: string, session: T) => Promise<void>,
    excludeSessionId?: string,
  ): Promise<string[]>;
  startCleanupTimer(
    cleanupCallback: (sessionId: string, session: T) => Promise<void>,
    intervalMs?: number,
  ): void;
  stopCleanupTimer(): void;
}

export class SessionLifetimeManagerImpl<
  T,
> implements SessionLifetimeManager<T> {
  private sessions: Map<string, T> = new Map();
  private sessionTimestamps: Map<string, number> = new Map();
  private cleanupTimer: NodeJS.Timeout | null = null;
  private readonly name: string;

  constructor(name: string) {
    this.name = name;
  }

  addSession(sessionId: string, session: T): void {
    this.sessions.set(sessionId, session);
    this.sessionTimestamps.set(sessionId, Date.now());
  }

  removeSession(sessionId: string): void {
    this.sessions.delete(sessionId);
    this.sessionTimestamps.delete(sessionId);
  }

  getSession(sessionId: string): T | undefined {
    return this.sessions.get(sessionId);
  }

  /**
   * Refresh a session's last-activity timestamp so SESSION_LIFETIME acts as an
   * idle timeout (consistent with McpServerPool) and LRU eviction preserves
   * actively used sessions.
   */
  touchSession(sessionId: string): void {
    if (this.sessions.has(sessionId)) {
      this.sessionTimestamps.set(sessionId, Date.now());
    }
  }

  getAllSessions(): Map<string, T> {
    return new Map(this.sessions);
  }

  getSessionAge(sessionId: string): number | undefined {
    const timestamp = this.sessionTimestamps.get(sessionId);
    return timestamp ? Date.now() - timestamp : undefined;
  }

  async isSessionExpired(sessionId: string): Promise<boolean> {
    const age = this.getSessionAge(sessionId);
    if (age === undefined) return false;

    const sessionLifetime = await configService.getSessionLifetime();
    // If session lifetime is null, sessions are infinite and never expire
    if (sessionLifetime === null) return false;

    return age > sessionLifetime;
  }

  async cleanupExpiredSessions(
    cleanupCallback: (sessionId: string, session: T) => Promise<void>,
  ): Promise<void> {
    try {
      const sessionLifetime = await configService.getSessionLifetime();

      // If session lifetime is null, sessions are infinite - skip cleanup
      if (sessionLifetime === null) {
        return;
      }

      const now = Date.now();
      const expiredSessions: Array<{ sessionId: string; session: T }> = [];

      // Find expired sessions
      for (const [sessionId, timestamp] of this.sessionTimestamps.entries()) {
        if (now - timestamp > sessionLifetime) {
          const session = this.sessions.get(sessionId);
          if (session) {
            expiredSessions.push({ sessionId, session });
          }
        }
      }

      // Clean up expired sessions
      if (expiredSessions.length > 0) {
        logger.info(
          `Cleaning up ${expiredSessions.length} expired ${this.name} sessions: ${expiredSessions.map((s) => s.sessionId).join(", ")}`,
        );

        await Promise.allSettled(
          expiredSessions.map(({ sessionId, session }) =>
            cleanupCallback(sessionId, session),
          ),
        );
      }
    } catch (error) {
      logger.error(
        `Error during automatic ${this.name} session cleanup:`,
        error,
      );
    }
  }

  /**
   * Evict the least-recently-used sessions when the active count exceeds
   * `maxSessions`. Victims are detached synchronously before invoking
   * `cleanupCallback` so concurrent requests cannot double-evict the same
   * session while teardown is awaiting.
   */
  async evictOverflowSessions(
    maxSessions: number,
    cleanupCallback: (sessionId: string, session: T) => Promise<void>,
    excludeSessionId?: string,
  ): Promise<string[]> {
    if (maxSessions <= 0 || this.sessions.size <= maxSessions) {
      return [];
    }

    const overflowCount = this.sessions.size - maxSessions;
    const candidates: Array<{ sessionId: string; timestamp: number }> = [];

    for (const sessionId of this.sessions.keys()) {
      if (sessionId === excludeSessionId) continue;
      candidates.push({
        sessionId,
        timestamp: this.sessionTimestamps.get(sessionId) ?? 0,
      });
    }

    candidates.sort((a, b) => a.timestamp - b.timestamp);

    const victims: Array<{ sessionId: string; session: T }> = [];
    for (const candidate of candidates) {
      if (victims.length >= overflowCount) break;
      const session = this.sessions.get(candidate.sessionId);
      if (!session) continue;
      this.sessions.delete(candidate.sessionId);
      this.sessionTimestamps.delete(candidate.sessionId);
      victims.push({ sessionId: candidate.sessionId, session });
    }

    if (victims.length === 0) {
      return [];
    }

    const victimIds = victims.map((v) => v.sessionId);
    logger.info(
      `Evicting ${victims.length} least-recently-used ${this.name} session(s) ` +
        `to enforce cap ${maxSessions}: ${victimIds.join(", ")}`,
    );

    await Promise.allSettled(
      victims.map(({ sessionId, session }) =>
        cleanupCallback(sessionId, session),
      ),
    );

    return victimIds;
  }

  startCleanupTimer(
    cleanupCallback: (sessionId: string, session: T) => Promise<void>,
    intervalMs: number = 5 * 60 * 1000, // Default: 5 minutes
  ): void {
    this.cleanupTimer = setInterval(async () => {
      await this.cleanupExpiredSessions(cleanupCallback);
    }, intervalMs);
  }

  stopCleanupTimer(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
  }

  // Utility methods for getting session counts and IDs
  getSessionCount(): number {
    return this.sessions.size;
  }

  getSessionIds(): string[] {
    return Array.from(this.sessions.keys());
  }

  getSessionTimestamps(): Map<string, number> {
    return new Map(this.sessionTimestamps);
  }
}
