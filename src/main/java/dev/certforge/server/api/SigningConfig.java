package dev.certforge.server.api;

import java.time.Clock;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import dev.certforge.server.session.SessionStore;
import dev.certforge.server.signing.PadesSigner;

@Configuration
class SigningConfig {

    @Bean
    SessionStore sessionStore() {
        return new SessionStore(new PadesSigner(), Clock.systemUTC());
    }
}