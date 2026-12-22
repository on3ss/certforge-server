package dev.certforge.server.api;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import org.junit.jupiter.api.Test;

class RateLimiterTest {

    static class TestClock extends Clock {
        Instant now = Instant.now();

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    }

    final TestClock clock = new TestClock();
    final RateLimiter limiter = new RateLimiter(clock);
    final Duration minute = Duration.ofMinutes(1);

    @Test
    void blocksAfterTheLimitAndResetsWithTheWindow() {
        for (int i = 0; i < 3; i++) {
            assertTrue(limiter.tryAcquire("a", 3, minute));
        }
        assertFalse(limiter.tryAcquire("a", 3, minute));

        clock.now = clock.now.plus(minute);
        assertTrue(limiter.tryAcquire("a", 3, minute));
    }

    @Test
    void keysAreIndependent() {
        assertTrue(limiter.tryAcquire("a", 1, minute));
        assertFalse(limiter.tryAcquire("a", 1, minute));
        assertTrue(limiter.tryAcquire("b", 1, minute));
    }
}