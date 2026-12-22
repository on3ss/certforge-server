package dev.certforge.server.api;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import dev.certforge.server.signing.ErrorCode;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
class RateLimitFilter extends OncePerRequestFilter {

    private final RateLimiter limiter;
    private final int perMinute;

    RateLimitFilter(RateLimiter limiter, @Value("${certforge.rate-limit.ip-per-minute:300}") int perMinute) {
        this.limiter = limiter;
        this.perMinute = perMinute;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith("/api/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        if (!limiter.tryAcquire("ip:" + request.getRemoteAddr(), perMinute, Duration.ofMinutes(1))) {
            response.setStatus(429);
            response.setHeader("Retry-After", "60");
            response.setContentType("application/json");
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            response.getWriter().write("{\"error\":\"" + ErrorCode.RATE_LIMITED.name()
                    + "\",\"message\":\"Too Many Requests\"}");
            return;
        }
        chain.doFilter(request, response);
    }
}