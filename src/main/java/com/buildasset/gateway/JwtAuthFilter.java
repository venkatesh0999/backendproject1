package com.buildasset.gateway;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/** Validates the JWT on every request except login/register; enforces ADMIN for write operations on equipment & dispatch.
 *  Also forwards the caller's id and role to the services as X-User-Id / X-User-Role (client-sent values are overwritten). */
@Component
public class JwtAuthFilter implements GlobalFilter, Ordered {
    private final SecretKey key;
    public JwtAuthFilter(@Value("${jwt.secret}") String secret) {
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    }
    @Override
    public Mono<Void> filter(ServerWebExchange ex, GatewayFilterChain chain) {
        var req = ex.getRequest();
        String path = req.getURI().getPath();
        if (req.getMethod() == HttpMethod.OPTIONS || path.startsWith("/api/auth/")) return chain.filter(ex);
        String h = req.getHeaders().getFirst("Authorization");
        if (h == null || !h.startsWith("Bearer ")) return deny(ex, HttpStatus.UNAUTHORIZED);
        try {
            Claims c = Jwts.parser().verifyWith(key).build().parseSignedClaims(h.substring(7)).getPayload();
            boolean write = req.getMethod() != HttpMethod.GET;
            boolean adminOnly = write && (path.startsWith("/api/equipment") || path.startsWith("/api/dispatches"));
            if (adminOnly && !"ADMIN".equals(c.get("role", String.class))) return deny(ex, HttpStatus.FORBIDDEN);

            String uid = String.valueOf(c.get("id"));
            String role = String.valueOf(c.get("role"));
            ServerWebExchange mutated = ex.mutate().request(r -> r.headers(hd -> {
                hd.remove("X-User-Id");
                hd.remove("X-User-Role");
                hd.set("X-User-Id", uid);
                hd.set("X-User-Role", role);
            })).build();
            return chain.filter(mutated);
        } catch (Exception e) {
            return deny(ex, HttpStatus.UNAUTHORIZED);
        }
    }
    private Mono<Void> deny(ServerWebExchange ex, HttpStatus s) { ex.getResponse().setStatusCode(s); return ex.getResponse().setComplete(); }
    @Override public int getOrder() { return -1; }
}