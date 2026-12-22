package dev.certforge.server.api;

import java.time.Clock;

import dev.certforge.server.auth.ClientProperties;
import dev.certforge.server.auth.ClientRegistry;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import dev.certforge.server.session.SessionStore;
import dev.certforge.server.signing.PadesSigner;

@Configuration
@EnableConfigurationProperties(ClientProperties.class)
class SigningConfig {

    @Bean
    SessionStore sessionStore() {
        return new SessionStore(new PadesSigner(), Clock.systemUTC());
    }

    @Bean
    ClientRegistry clientRegistry(ClientProperties properties) {
        return new ClientRegistry(properties);
    }
}