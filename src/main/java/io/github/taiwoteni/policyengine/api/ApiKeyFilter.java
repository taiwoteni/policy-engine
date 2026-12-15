package io.github.taiwoteni.policyengine.api;

import io.github.taiwoteni.policyengine.tenancy.TenantService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Two kinds of caller. {@code /admin/**} needs the operator's admin key and can only create tenants.
 * {@code /api/**} needs a tenant's API key, and everything it does is confined to that tenant. Health checks
 * and the API docs stay open.
 */
@Component
final class ApiKeyFilter extends OncePerRequestFilter {

    static final String API_KEY = "X-Api-Key";
    static final String ADMIN_KEY = "X-Admin-Key";
    static final String ACTOR = "X-Actor";

    private static final Pattern ACTOR_FORMAT = Pattern.compile("[\\p{Alnum}._:@/+-]{1,200}");

    private final byte[] adminKey;
    private final TenantService tenants;

    ApiKeyFilter(@Value("${policy.admin-key}") String adminKey, TenantService tenants) {
        if (adminKey == null || adminKey.isBlank()) {
            throw new IllegalStateException("policy.admin-key must be set");
        }
        this.adminKey = adminKey.getBytes(StandardCharsets.UTF_8);
        this.tenants = tenants;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String uri = request.getRequestURI();
        return !uri.startsWith("/api/") && !uri.startsWith("/admin/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (request.getRequestURI().startsWith("/admin/")) {
            String given = request.getHeader(ADMIN_KEY);
            // Constant-time comparison, so response timing doesn't reveal how much of a guess was right.
            if (given == null || !MessageDigest.isEqual(adminKey, given.getBytes(StandardCharsets.UTF_8))) {
                reject(response, 401, "Unauthorized", "Missing or invalid " + ADMIN_KEY + " header.");
                return;
            }
            chain.doFilter(request, response);
            return;
        }

        String key = request.getHeader(API_KEY);
        // Keys are looked up by their SHA-256, never compared as plain text.
        Optional<UUID> tenant = key == null ? Optional.empty() : tenants.findByApiKey(key);
        if (tenant.isEmpty()) {
            reject(response, 401, "Unauthorized", "Missing or invalid " + API_KEY + " header.");
            return;
        }
        String actor = request.getHeader(ACTOR);
        if (actor == null) {
            actor = "api-key";
        } else if (!ACTOR_FORMAT.matcher(actor).matches()) {
            reject(response, 400, "Bad request", ACTOR + " must be 1-200 letters, digits or ._:@/+-");
            return;
        }
        request.setAttribute(Caller.ATTRIBUTE, new Caller(tenant.get(), actor));
        chain.doFilter(request, response);
    }

    private static void reject(HttpServletResponse response, int status, String title, String detail)
            throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.getWriter()
                .write("{\"type\":\"about:blank\",\"title\":\"" + title + "\",\"status\":" + status + ",\"detail\":\""
                        + detail + "\"}");
    }
}
