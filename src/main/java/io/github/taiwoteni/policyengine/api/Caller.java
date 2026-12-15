package io.github.taiwoteni.policyengine.api;

import java.util.UUID;

/**
 * Who is calling: the tenant their API key belongs to, and the actor they name in {@code X-Actor} (recorded
 * in the audit log as claimed by the caller; the key, not this header, is what is authenticated).
 */
public record Caller(UUID tenant, String actor) {

    /** The request attribute the API key filter stores this under. */
    public static final String ATTRIBUTE = "policyengine.caller";
}
