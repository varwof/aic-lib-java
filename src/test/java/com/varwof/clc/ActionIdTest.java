package com.varwof.clc;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * §4.2/§4.3 material projection and §6.4 Match.  The cases mirror
 * {@code register/semantics/match_test.go}.
 */
class ActionIdTest {

    private static ActionTypeDefinition paymentType() {
        return new ActionTypeDefinition("payment.release.1", List.of("amount", "currency"));
    }

    private static Map<String, Object> paymentAction(String amount, String currency) {
        Map<String, Object> action = new LinkedHashMap<>();
        action.put("amount", amount);
        action.put("currency", currency);
        return action;
    }

    private static ActionId compute(ActionTypeDefinition def, String amount, String currency) {
        return ActionId.compute(def, ActionId.SUITE_JCS_SHA256, paymentAction(amount, currency));
    }

    @Test
    void onlyDeclaredMaterialFieldsEnterTheIdentity() {
        ActionTypeDefinition def = paymentType();
        ActionId plain = compute(def, "100.00", "USD");
        plain.validate();

        Map<String, Object> noisy = paymentAction("100.00", "USD");
        noisy.put("memo", "lunch");
        noisy.put("requested_at", "2026-09-13T12:00:00Z");
        noisy.put("trace_id", "abc");
        ActionId withNoise = ActionId.compute(def, ActionId.SUITE_JCS_SHA256, noisy);

        assertArrayEquals(plain.digest.value(), withNoise.digest.value());
        assertEquals(plain, withNoise);

        Map<String, Object> projection = ActionId.materialProjection(def, noisy);
        assertEquals(List.of("amount", "currency"), List.copyOf(projection.keySet()));
        assertFalse(projection.containsKey("memo"));
    }

    @Test
    void missingDeclaredFieldIsNonMatchable() {
        Map<String, Object> action = new LinkedHashMap<>();
        action.put("amount", "100.00");
        ActionId.ActionNotMatchableException e = assertThrows(
                ActionId.ActionNotMatchableException.class,
                () -> ActionId.compute(paymentType(), ActionId.SUITE_JCS_SHA256, action));
        assertTrue(e.getMessage().startsWith("action_not_matchable:"));
    }

    @Test
    void definitionAndSuiteAreValidated() {
        Map<String, Object> action = paymentAction("100.00", "USD");
        assertThrows(ActionId.ActionShapeException.class,
                () -> ActionId.compute(new ActionTypeDefinition("", List.of("a")),
                        ActionId.SUITE_JCS_SHA256, action));
        assertThrows(ActionId.ActionShapeException.class,
                () -> ActionId.compute(new ActionTypeDefinition("t", List.of()),
                        ActionId.SUITE_JCS_SHA256, action));
        assertThrows(ActionId.ActionShapeException.class,
                () -> ActionId.compute(new ActionTypeDefinition("t", List.of("a", "a")),
                        ActionId.SUITE_JCS_SHA256, action));
        assertThrows(ActionId.ActionShapeException.class,
                () -> ActionId.compute(new ActionTypeDefinition("t", List.of("")),
                        ActionId.SUITE_JCS_SHA256, action));
        assertThrows(ActionId.ActionSuiteException.class,
                () -> ActionId.compute(paymentType(), "jcs-md5", action));
    }

    @Test
    void identifierStringRoundTripsAndRejectsMalformedForms() {
        ActionId id = compute(paymentType(), "100.00", "USD");
        String s = id.toString();
        assertTrue(s.startsWith("clc-action:1:payment.release.1:jcs-sha256:"));
        ActionId back = ActionId.parse(s);
        assertEquals(id.type, back.type);
        assertEquals(id.suite, back.suite);
        assertEquals(id.digest, back.digest);

        for (String bad : List.of(
                "",
                "clc-action:2:payment.release.1:jcs-sha256:AAAA",
                "clc-action:1:payment.release.1:jcs-md5:AAAA",
                "clc-action:1::jcs-sha256:AAAA",
                "clc-action:1:payment.release.1:jcs-sha256:not base64!",
                "clc-action:1:payment.release.1:jcs-sha256:AAAA=",
                "caid:1:payment.release.1:jcs-sha256:AAAA",
                "payment.release.1")) {
            assertThrows(ClcJson.CLCError.class, () -> ActionId.parse(bad), bad);
        }

        // The digest length is suite-pinned: four base64url characters are
        // three bytes, not a SHA-256 digest under jcs-sha256.
        assertThrows(ActionId.ActionShapeException.class,
                () -> ActionId.parse("clc-action:1:payment.release.1:jcs-sha256:AAAA"));
    }

    @Test
    void matchVerdictsNeverGuess() {
        ActionTypeDefinition def = paymentType();
        ActionId base = compute(def, "100.00", "USD");
        ActionId same = compute(def, "100.00", "USD");
        ActionId other = compute(def, "100.01", "USD");
        ActionId otherType = ActionId.compute(
                new ActionTypeDefinition("payment.refund.1", List.of("amount", "currency")),
                ActionId.SUITE_JCS_SHA256, paymentAction("100.00", "USD"));

        assertEquals(MatchVerdict.MATCH, ActionId.match(base, same));
        assertEquals(MatchVerdict.NOT_EQUIVALENT, ActionId.match(base, other));
        assertEquals(MatchVerdict.INDETERMINATE, ActionId.match(base, otherType));
        assertEquals(MatchVerdict.INDETERMINATE,
                ActionId.match(new ActionId("", "", null), base));
        assertEquals(MatchVerdict.INDETERMINATE,
                ActionId.match(base, new ActionId("", "", null)));
    }

    @Test
    void mapAndMatchRequiresAPinnedFaithfulProjection() {
        ActionTypeDefinition def = paymentType();
        ActionId expected = compute(def, "100.00", "USD");
        ActionId foreign = ActionId.compute(
                new ActionTypeDefinition("psp.transfer.v3", List.of("value", "ccy")),
                ActionId.SUITE_JCS_SHA256,
                Map.of("value", "100.00", "ccy", "USD"));

        ActionMappingProfile pinned = new ActionMappingProfile("varwof/payment-release@3",
                new ActionId.Digest(ActionId.DIGEST_ALG_SHA256, new byte[]{1, 2, 3}));
        assertTrue(pinned.pinned());
        ActionProjector faithful = (profile, in) -> expected;

        assertEquals(MatchVerdict.MATCH,
                ActionId.mapAndMatch(pinned, faithful, foreign, expected));

        ActionMappingProfile unpinned = new ActionMappingProfile("varwof/payment-release@3", null);
        assertFalse(unpinned.pinned());
        assertEquals(MatchVerdict.INDETERMINATE,
                ActionId.mapAndMatch(unpinned, faithful, foreign, expected));
        assertEquals(MatchVerdict.INDETERMINATE,
                ActionId.mapAndMatch(pinned, null, foreign, expected));

        ActionProjector lossy = (profile, in) -> {
            throw new ActionId.ActionProjectionLossyException("action_projection_lossy");
        };
        assertEquals(MatchVerdict.INDETERMINATE,
                ActionId.mapAndMatch(pinned, lossy, foreign, expected));

        ActionProjector wrongType = (profile, in) -> foreign;
        assertEquals(MatchVerdict.INDETERMINATE,
                ActionId.mapAndMatch(pinned, wrongType, foreign, expected));

        ActionId different = compute(def, "999.00", "USD");
        ActionProjector projectDifferent = (profile, in) -> different;
        assertEquals(MatchVerdict.NOT_EQUIVALENT,
                ActionId.mapAndMatch(pinned, projectDifferent, foreign, expected));
    }

    @Test
    void materialFieldDigestIsDeterministic() {
        ActionTypeDefinition def = paymentType();
        Map<String, Object> action = paymentAction("100.00", "USD");
        action.put("memo", "ignored");
        List<String> first = ActionId.materialFieldDigest(def, action);
        List<String> second = ActionId.materialFieldDigest(def, action);
        assertEquals(first, second);
        assertEquals(2, first.size());
        assertTrue(first.get(0).startsWith("amount:"));
        assertFalse(first.stream().anyMatch(d -> d.contains("memo")));
    }

    @Test
    void digestCarriesTheCanonicalBytes() {
        ActionId id = compute(paymentType(), "100.00", "USD");
        assertNotNull(id.digest);
        assertEquals(ActionId.DIGEST_ALG_SHA256, id.digest.alg);
        assertEquals(32, id.digest.value().length);
        assertEquals(64, id.digest.hex().length());
    }

    @Test
    void goldenVectorMatchesTheGoReference() {
        // Produced by register/semantics.ComputeActionID and
        // MaterialFieldDigest for the same action, pinned here so the Java
        // port cannot drift from the Go reference on the wire bytes.
        ActionId id = compute(paymentType(), "100.00", "USD");
        String expected = "clc-action:1:payment.release.1:jcs-sha256:"
                + "Z3l3B4SmuQqrLFCtLEj1jrTR3IAX5lxYUM2whptwYM4";
        assertEquals(expected, id.toString());
        assertEquals("6779770784a6b90aab2c50ad2c48f58eb4d1dc8017e65c5850cdb0869b7060ce",
                id.digest.hex());
        assertEquals(expected, ActionId.parse(expected).toString());

        assertEquals(List.of(
                "amount:451795fec7bc40ebfb086d5fa0d1c7f16d7fb5918a7d9edf7f21fa21b92cdc3e",
                "currency:82bb059ec10744f31e0406b8ef7a7a0f3c30c9b18435120fa859b2c0b9627888"),
                ActionId.materialFieldDigest(paymentType(), paymentAction("100.00", "USD")));
    }

    @Test
    void unicodeFieldDigestOrdersByUtf8LikeGo() {
        // Go sorts material field names with sort.Strings (UTF-8 byte order),
        // so U+E000 (EE 80 80) precedes U+1F600 (F0 9F 98 80).  A UTF-16
        // code-unit comparator would reverse them.
        ActionTypeDefinition def = new ActionTypeDefinition("privacy.fixture.1",
                List.of("\uE000", "\uD83D\uDE00"));
        Map<String, Object> action = new LinkedHashMap<>();
        action.put("\uE000", "a");
        action.put("\uD83D\uDE00", "b");

        ActionId id = ActionId.compute(def, ActionId.SUITE_JCS_SHA256, action);
        assertEquals("clc-action:1:privacy.fixture.1:jcs-sha256:"
                + "3o-a9qlQMWTF1THxegX9hA4SobUrlXogemU2WwXcqAc", id.toString());
        assertEquals(List.of(
                "\uE000:ac8d8342bbb2362d13f0a559a3621bb407011368895164b628a54f7fc33fc43c",
                "\uD83D\uDE00:c100f95c1913f9c72fc1f4ef0847e1e723ffe0bde0b36e5f36c13f81fe8c26ed"),
                ActionId.materialFieldDigest(def, action));
    }
}
