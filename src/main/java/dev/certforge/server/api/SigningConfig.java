package dev.certforge.server.api;

import java.time.Clock;

import dev.certforge.server.auth.ClientProperties;
import dev.certforge.server.auth.ClientRegistry;
import dev.certforge.server.cert.ChainValidator;
import dev.certforge.server.cert.TrustProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import dev.certforge.server.session.SessionStore;
import dev.certforge.server.signing.PadesSigner;

@Configuration
@EnableConfigurationProperties({ ClientProperties.class, TrustProperties.class })
class SigningConfig {

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    SessionStore sessionStore(Clock clock) {
        return new SessionStore(new PadesSigner(), clock);
    }

    @Bean
    RateLimiter rateLimiter(Clock clock) {
        return new RateLimiter(clock);
    }

    @Bean
    ClientRegistry clientRegistry(ClientProperties properties) {
        return new ClientRegistry(properties);
    }

    @Bean
    ChainValidator chainValidator(TrustProperties properties, Clock clock) {
        return ChainValidator.fromFiles(properties, clock);
    }
}