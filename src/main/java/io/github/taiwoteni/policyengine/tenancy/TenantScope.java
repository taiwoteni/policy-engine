package io.github.taiwoteni.policyengine.tenancy;

import java.util.UUID;
import java.util.function.Supplier;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Runs work inside one tenant. The transaction switches to the {@code policy_app} role and sets
 * {@code app.tenant_id}, both for this transaction only, so Postgres row-level security confines every query
 * to the tenant, including one that forgets its {@code tenant_id} filter. Both settings end with the
 * transaction, so a pooled connection never carries a tenant into the next request.
 */
@Component
public class TenantScope {

    private final JdbcClient jdbc;
    private final TransactionTemplate write;
    private final TransactionTemplate read;

    TenantScope(JdbcClient jdbc, PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.write = new TransactionTemplate(transactions);
        this.read = new TransactionTemplate(transactions);
        // One snapshot for the whole read, so a long walk (the audit verifier) sees a consistent log.
        this.read.setReadOnly(true);
        this.read.setIsolationLevel(TransactionDefinition.ISOLATION_REPEATABLE_READ);
    }

    /** Runs {@code work} in a transaction scoped to the tenant, joining one that is already open. */
    public <T> T inTenant(UUID tenant, Supplier<T> work) {
        return write.execute(status -> {
            enter(tenant);
            return work.get();
        });
    }

    /** Like {@link #inTenant} but read-only and on one snapshot. */
    public <T> T readInTenant(UUID tenant, Supplier<T> work) {
        return read.execute(status -> {
            enter(tenant);
            return work.get();
        });
    }

    /** Scopes the current transaction to the tenant. */
    public void enter(UUID tenant) {
        if (!TransactionSynchronizationManager.isActualTransactionActive()) {
            throw new IllegalStateException("A tenant scope needs a transaction");
        }
        jdbc.sql("select set_config('role', 'policy_app', true), set_config('app.tenant_id', :tenant, true)")
                .param("tenant", tenant.toString())
                .query()
                .singleRow();
    }

    /** The tenant's current policy version. Must run inside the tenant's scope. */
    public long policyVersion(UUID tenant) {
        return jdbc.sql("select policy_version from tenants where id = :tenant")
                .param("tenant", tenant)
                .query(Long.class)
                .single();
    }

    /**
     * Reads the policy version and holds it until the transaction ends: a change that would bump it waits, and
     * this waits for a change already in flight. Everything read afterwards in the transaction belongs to the
     * version returned, even at READ COMMITTED. Without the lock, a change committing between this read and the
     * next would be evaluated under the old version's name, and cached there.
     */
    public long lockPolicyVersion(UUID tenant) {
        return jdbc.sql("select policy_version from tenants where id = :tenant for share")
                .param("tenant", tenant)
                .query(Long.class)
                .single();
    }

    /**
     * Moves the tenant to a new policy version, in the same transaction as the change that needs it. Cached
     * decisions are keyed by version, so they stop being used the moment this commits.
     */
    public long bumpPolicyVersion(UUID tenant) {
        return jdbc.sql("update tenants set policy_version = policy_version + 1 where id = :tenant"
                        + " returning policy_version")
                .param("tenant", tenant)
                .query(Long.class)
                .single();
    }
}
