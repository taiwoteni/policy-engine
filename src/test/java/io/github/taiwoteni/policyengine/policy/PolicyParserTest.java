package io.github.taiwoteni.policyengine.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

public class PolicyParserTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    public static JsonNode json(String text) {
        return JSON.readTree(text.replace('\'', '"'));
    }

    @Test
    void parsesTheApprovalExample() {
        Statement s = PolicyParser.parse("approve-under-limit", json("""
                {'effect': 'allow', 'actions': ['invoice:approve'], 'resources': ['invoice/*'],
                 'roles': ['approver'],
                 'when': {'all': [{'lt': ['resource.amount', 'principal.approvalLimit']},
                                  {'eq': ['resource.region', 'principal.region']}]}}
                """));

        assertThat(s.effect()).isEqualTo(Effect.ALLOW);
        assertThat(s.actions()).containsExactly("invoice:approve");
        assertThat(s.roles()).containsExactly("approver");
        assertThat(s.when()).isInstanceOf(Condition.All.class);
        Condition.Compare first =
                (Condition.Compare) ((Condition.All) s.when()).items().getFirst();
        assertThat(first.op()).isEqualTo(Condition.Op.LT);
        assertThat(first.left())
                .isEqualTo(new Operand.Ref(Operand.Scope.RESOURCE, java.util.List.of("amount"), "resource.amount"));
    }

    @Test
    void reportsEveryProblemAtOnceWithItsPath() {
        PolicyException e = catchThrowableOfType(PolicyException.class, () -> PolicyParser.parse("p1", json("""
                        {'effect': 'maybe', 'actions': [], 'resources': ['ok/*', 7], 'colour': 'red',
                         'when': {'lt': ['resource.amount']}}
                        """)));

        assertThat(e.problems())
                .containsExactlyInAnyOrder(
                        "/colour: unknown field",
                        "/effect: must be \"allow\" or \"deny\"",
                        "/actions: must be a non-empty array of strings",
                        "/resources/1: 7 is not a valid value",
                        "/when/lt: must be an array of exactly two operands");
    }

    @ParameterizedTest
    @CsvSource(
            delimiter = '|',
            value = {
                "{'nope': [1, 2]}                       | /when/nope: unknown operator",
                "{'eq': ['resource.amount', null]}      | /when/eq/1: operand is missing or null",
                "{'has': 'plain text'}                  | /when/has: must be a reference",
                "{'eq': ['resource.', 1]}               | is not a valid reference",
                "{'in': ['context.ip', [{'a': 1}]]}     | list literals may hold only",
                "{'all': []}                            | /when/all: must be a non-empty array",
                "{'eq': [1, 2], 'ne': [1, 2]}           | exactly one operator"
            })
    void rejectsMalformedConditions(String when, String expected) {
        assertThatThrownBy(() -> PolicyParser.parse(
                        "p",
                        json("{'effect': 'deny', 'actions': ['*']," + " 'resources': ['*'], 'when': " + when + "}")))
                .isInstanceOf(PolicyException.class)
                .hasMessageContaining(expected);
    }

    @Test
    void limitsHowLargeAConditionCanGrow() {
        StringBuilder deep = new StringBuilder();
        for (int i = 0; i < 20; i++) {
            deep.append("{'not': ");
        }
        deep.append("{'has': 'context.x'}").append("}".repeat(20));

        assertThatThrownBy(() -> PolicyParser.parse(
                        "deep", json("{'effect': 'deny', 'actions': ['*'], 'resources': ['*'], 'when': " + deep + "}")))
                .hasMessageContaining("nest deeper than 16 levels");

        String wide = "{'any': [" + "{'eq': [1, 1]},".repeat(250) + "{'eq': [1, 1]}]}";
        assertThatThrownBy(() -> PolicyParser.parse(
                        "wide", json("{'effect': 'deny', 'actions': ['*'], 'resources': ['*'], 'when': " + wide + "}")))
                .hasMessageContaining("more than 200 parts");
    }

    @Test
    void anIdInTheDocumentMustMatchAndValuesCanBeEscaped() {
        assertThatThrownBy(() -> PolicyParser.parse(
                        "a", json("{'id': 'b', 'effect': 'allow', 'actions': ['x'], 'resources': ['y/*']}")))
                .hasMessageContaining("/id: does not match");

        Statement s = PolicyParser.parse("a", json("""
                {'effect': 'allow', 'actions': ['x'], 'resources': ['y/*'],
                 'when': {'eq': ['context.label', {'value': 'principal.region'}]}}
                """));
        Condition.Compare eq = (Condition.Compare) s.when();
        assertThat(eq.right()).isInstanceOf(Operand.Literal.class);
    }
}
