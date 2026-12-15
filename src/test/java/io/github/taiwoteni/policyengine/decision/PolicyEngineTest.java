package io.github.taiwoteni.policyengine.decision;

import static io.github.taiwoteni.policyengine.policy.PolicyParserTest.json;
import static org.assertj.core.api.Assertions.assertThat;

import io.github.taiwoteni.policyengine.policy.Effect;
import io.github.taiwoteni.policyengine.policy.Glob;
import io.github.taiwoteni.policyengine.policy.PolicyParser;
import io.github.taiwoteni.policyengine.policy.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class PolicyEngineTest {

    static final String APPROVE_UNDER_LIMIT = """
            {'effect': 'allow', 'actions': ['invoice:approve'], 'resources': ['invoice/*'], 'roles': ['approver'],
             'when': {'all': [{'lt': ['resource.amount', 'principal.approvalLimit']},
                              {'eq': ['resource.region', 'principal.region']}]}}
            """;

    private static PolicySet policies(String... idsAndDocuments) {
        List<Statement> statements = new ArrayList<>();
        for (int i = 0; i < idsAndDocuments.length; i += 2) {
            statements.add(PolicyParser.parse(idsAndDocuments[i], json(idsAndDocuments[i + 1])));
        }
        return PolicySet.of(1, statements);
    }

    private static DecisionInput approver(long amount, String region) {
        return new DecisionInput(
                "ada",
                Set.of("approver"),
                json("{'approvalLimit': 5000, 'region': 'lagos'}"),
                "invoice:approve",
                "invoice",
                "INV-1",
                json("{'amount': " + amount + ", 'region': '" + region + "'}"),
                json("{}"));
    }

    @Test
    void allowsWhenAmountIsUnderTheLimitInTheSameRegion() {
        Decision d = PolicyEngine.decide(policies("approve-under-limit", APPROVE_UNDER_LIMIT), approver(4999, "lagos"));

        assertThat(d.effect()).isEqualTo(Effect.ALLOW);
        assertThat(d.reason()).isEqualTo(Decision.Reason.ALLOWED);
        assertThat(d.statement()).isEqualTo("approve-under-limit");
    }

    @Test
    void deniesByDefaultWhenTheConditionFails() {
        PolicySet set = policies("approve-under-limit", APPROVE_UNDER_LIMIT);

        assertThat(PolicyEngine.decide(set, approver(5000, "lagos")).reason())
                .isEqualTo(Decision.Reason.NO_MATCHING_ALLOW);
        assertThat(PolicyEngine.decide(set, approver(10, "abuja")).effect()).isEqualTo(Effect.DENY);
    }

    @Test
    void aMatchingDenyBeatsAnyNumberOfAllows() {
        PolicySet set = policies(
                "approve-under-limit",
                APPROVE_UNDER_LIMIT,
                "anyone-in-lagos",
                "{'effect': 'allow', 'actions': ['invoice:*'], 'resources': ['*']}",
                "freeze-flagged",
                "{'effect': 'deny', 'actions': ['*'], 'resources': ['invoice/*'],"
                        + " 'when': {'eq': ['resource.region', 'lagos']}}");

        Decision d = PolicyEngine.decide(set, approver(100, "lagos"));

        assertThat(d.effect()).isEqualTo(Effect.DENY);
        assertThat(d.reason()).isEqualTo(Decision.Reason.DENIED);
        assertThat(d.statement()).isEqualTo("freeze-flagged");
        assertThat(d.allows()).containsExactly("anyone-in-lagos", "approve-under-limit");
        assertThat(d.denies()).containsExactly("freeze-flagged");
    }

    @Test
    void aMissingAttributeNeverSatisfiesANot() {
        // "Allow unless the account is suspended" must not allow when the flag is missing altogether.
        PolicySet set = policies(
                "unless-suspended",
                "{'effect': 'allow', 'actions': ['invoice:approve'], 'resources': ['*'],"
                        + " 'when': {'not': {'eq': ['principal.suspended', true]}}}");

        Decision d = PolicyEngine.decide(set, approver(1, "lagos"));

        assertThat(d.effect()).isEqualTo(Effect.DENY);
        assertThat(d.errors()).singleElement().satisfies(p -> {
            assertThat(p.statement()).isEqualTo("unless-suspended");
            assertThat(p.message()).isEqualTo("principal.suspended is not set");
        });
    }

    @Test
    void aDenyThatCannotBeEvaluatedDeniesToBeSafe() {
        PolicySet set = policies(
                "allow-all",
                "{'effect': 'allow', 'actions': ['*'], 'resources': ['*']}",
                "block-risky",
                "{'effect': 'deny', 'actions': ['*'], 'resources': ['*'],"
                        + " 'when': {'gt': ['context.riskScore', 80]}}");

        Decision d = PolicyEngine.decide(set, approver(1, "lagos"));

        assertThat(d.effect()).isEqualTo(Effect.DENY);
        assertThat(d.reason()).isEqualTo(Decision.Reason.DENY_ERRORED);
        assertThat(d.statement()).isEqualTo("block-risky");
    }

    @Test
    void typeMismatchesAreErrorsNotFalse() {
        PolicySet set = policies(
                "bad-compare",
                "{'effect': 'allow', 'actions': ['*'], 'resources': ['*'],"
                        + " 'when': {'lt': ['resource.region', 10]}}");

        Decision d = PolicyEngine.decide(set, approver(1, "lagos"));

        assertThat(d.errors())
                .singleElement()
                .extracting(Decision.Problem::message)
                .isEqualTo("lt needs two numbers, got resource.region and 10");
    }

    @Test
    void builtInsAndListsWork() {
        PolicySet set = policies(
                "owner-edits",
                "{'effect': 'allow', 'actions': ['doc:edit'], 'resources': ['doc/*'],"
                        + " 'when': {'all': [{'eq': ['resource.owner', 'principal.id']},"
                        + " {'in': ['resource.type', ['doc', 'sheet']]}, {'eq': [100, 100.0]}]}}");
        DecisionInput input = new DecisionInput(
                "ada", Set.of(), json("{}"), "doc:edit", "doc", "D1", json("{'owner': 'ada'}"), json("{}"));

        assertThat(PolicyEngine.decide(set, input).allowed()).isTrue();
    }

    @Test
    void hasLetsAPolicyBranchSafelyOnAMissingAttribute() {
        // "Allow unless suspended", written so a missing flag counts as not suspended.
        PolicySet set = policies(
                "unless-suspended",
                "{'effect': 'allow', 'actions': ['invoice:approve'], 'resources': ['*'],"
                        + " 'when': {'any': [{'not': {'has': 'principal.suspended'}},"
                        + " {'eq': ['principal.suspended', false]}]}}");

        assertThat(PolicyEngine.decide(set, approver(1, "lagos")).allowed()).isTrue();

        DecisionInput suspended = new DecisionInput(
                "ada",
                Set.of(),
                json("{'suspended': true}"),
                "invoice:approve",
                "invoice",
                "INV-1",
                json("{}"),
                json("{}"));
        assertThat(PolicyEngine.decide(set, suspended).reason()).isEqualTo(Decision.Reason.NO_MATCHING_ALLOW);
    }

    @Test
    void nestedAttributesAndContextAreReadable() {
        PolicySet set = policies(
                "office-hours",
                "{'effect': 'allow', 'actions': ['*'], 'resources': ['*'],"
                        + " 'when': {'all': [{'gte': ['context.hour', 9]}, {'lt': ['context.hour', 17]},"
                        + " {'ne': ['principal.address.country', 'XX']}]}}");
        DecisionInput input = new DecisionInput(
                "ada",
                Set.of(),
                json("{'address': {'country': 'NG'}}"),
                "doc:read",
                "doc",
                "D1",
                json("{}"),
                json("{'hour': 10}"));

        assertThat(PolicyEngine.decide(set, input).allowed()).isTrue();
    }

    @Test
    void rolesAreRequiredOnlyWhenListed() {
        PolicySet set = policies("approve-under-limit", APPROVE_UNDER_LIMIT);
        DecisionInput noRole = new DecisionInput(
                "tobi",
                Set.of("viewer"),
                json("{'approvalLimit': 5000, 'region': 'lagos'}"),
                "invoice:approve",
                "invoice",
                "INV-1",
                json("{'amount': 1, 'region': 'lagos'}"),
                json("{}"));

        assertThat(PolicyEngine.decide(set, noRole).reason()).isEqualTo(Decision.Reason.NO_MATCHING_ALLOW);
    }

    @ParameterizedTest
    @CsvSource({
        "*, anything, true",
        "invoice:*, invoice:approve, true",
        "invoice:*, invoices:approve, false",
        "invoice/*, invoice/INV-1, true",
        "invoice/INV-1, invoice/INV-12, false",
        "*:read, doc:read, true",
        "a*b*c, aXXbYYc, true",
        "a*b*c, aXXbYY, false"
    })
    void globs(String pattern, String text, boolean matches) {
        assertThat(Glob.matches(pattern, text)).isEqualTo(matches);
    }

    @Test
    void globsStayLinearOnHostilePatterns() {
        String pattern = "*a".repeat(50) + "b";
        String text = "a".repeat(5_000);
        long started = System.nanoTime();

        assertThat(Glob.matches(pattern, text)).isFalse();
        assertThat((System.nanoTime() - started) / 1_000_000).isLessThan(1_000);
    }
}
