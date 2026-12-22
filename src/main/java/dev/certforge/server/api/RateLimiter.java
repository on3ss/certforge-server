package dev.certforge.server.api;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import dev.certforge.server.signing.ErrorCode;
import dev.certforge.server.signing.SigningException;

public class RateLimiter {

    private record Window(Instant start, Duration length, int count) {
        boolean over(Instant now) {
            return !now.isBefore(start.plus(length));
        }
    }

    private final Map<String, Window> windows = new ConcurrentHashMap<>();
    private final Clock clock;

    public RateLimiter(Clock clock) {
        this.clock = clock;
    }

    public boolean tryAcquire(String key, int limit, Duration length) {
        Instant now = clock.instant();
        if (windows.size() > 10_000) {
            windows.values().removeIf(w -> w.over(now));
        }
        boolean[] allowed = {false};
        windows.compute(key, (k, w) -> {
            if (w == null || w.over(now)) {
                allowed[0] = limit > 0;
                return new Window(now, length, 1);
            }
            if (w.count() < limit) {
                allowed[0] = true;
                return new Window(w.start(), w.length(), w.count() + 1);
            }
            return w;
        });
        return allowed[0];
    }

    public void check(String key, int limit, Duration length) {
        if (!tryAcquire(key, limit, length)) {
            throw new SigningException(ErrorCode.RATE_LIMITED);
        }
    }
}