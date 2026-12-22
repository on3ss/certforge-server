package dev.certforge.server.api;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import dev.certforge.server.auth.ClientProperties;

@Configuration
class CorsConfig implements WebMvcConfigurer {

    private final ClientProperties properties;

    CorsConfig(ClientProperties properties) {
        this.properties = properties;
    }

    @Override
    public void addCorsMappings(CorsRegistry registry) {
        String[] origins = properties.clients().stream()
                .flatMap(client -> client.allowedOrigins().stream())
                .distinct().toArray(String[]::new);
        if (origins.length == 0) {
            return;
        }
        registry.addMapping("/api/v1/sessions/**")
                .allowedOrigins(origins)
                .allowedMethods("GET", "POST")
                .allowedHeaders("Authorization", "Content-Type")
                .maxAge(600);
    }
}