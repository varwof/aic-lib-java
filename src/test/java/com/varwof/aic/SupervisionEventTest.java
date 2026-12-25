package com.varwof.aic;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SupervisionEventTest {

    private static SupervisionEvent valid() {
        return new SupervisionEvent(
                SupervisionEvent.SupervisionEventType.CONSENT,
                "user-signer",
                "op-1",
                "a".repeat(64),
                null,
                "alice",
                "approved by human",
                null,
                SupervisionEvent.DECISION_APPROVED,
                "2026-10-21T10:00:00Z");
    }

    @Test
    void validEventRoundTripsOnTheWireNames() {
        SupervisionEvent event = valid();
        assertDoesNotThrow(event::validate);

        String json = event.toJson();
        assertTrue(json.contains("\"type\":\"consent\""));
        assertTrue(json.contains("\"operation_id\":\"op-1\""));
        assertTrue(json.contains("\"da_hash\":\""));
        assertFalse(json.contains("agent_id"), "absent optional fields are omitted");

        SupervisionEvent parsed = SupervisionEvent.fromJson(json);
        assertEquals(SupervisionEvent.SupervisionEventType.CONSENT, parsed.type());
        assertEquals("op-1", parsed.operationId());
        assertDoesNotThrow(parsed::validate);
    }

    @Test
    void unknownTypeIsRejectedOnParse() {
        String json = """
                {"type":"bogus","source":"user-signer","actor":"alice",
                 "decision":"approved","ts":"2026-10-21T10:00:00Z"}
                """;
        assertThrows(AicException.class, () -> SupervisionEvent.fromJson(json));
    }

    @Test
    void requiredFieldsAndBoundsAreEnforced() {
        assertThrows(AicException.class, () -> new SupervisionEvent(
                null, "s", null, null, null, "a", null, null,
                SupervisionEvent.DECISION_APPROVED, "2026-10-21T10:00:00Z").validate());
        assertThrows(AicException.class, () -> new SupervisionEvent(
                SupervisionEvent.SupervisionEventType.CONSENT, "", null, null, null,
                "a", null, null, SupervisionEvent.DECISION_APPROVED,
                "2026-10-21T10:00:00Z").validate());
        assertThrows(AicException.class, () -> new SupervisionEvent(
                SupervisionEvent.SupervisionEventType.CONSENT, "s", null, null, null,
                "", null, null, SupervisionEvent.DECISION_APPROVED,
                "2026-10-21T10:00:00Z").validate());
        assertThrows(AicException.class, () -> new SupervisionEvent(
                SupervisionEvent.SupervisionEventType.CONSENT, "s", null, null, null,
                "a", "x".repeat(513), null, SupervisionEvent.DECISION_APPROVED,
                "2026-10-21T10:00:00Z").validate());
        assertThrows(AicException.class, () -> new SupervisionEvent(
                SupervisionEvent.SupervisionEventType.CONSENT, "s", null, null, null,
                "a", null, null, "maybe", "2026-10-21T10:00:00Z").validate());
        assertThrows(AicException.class, () -> new SupervisionEvent(
                SupervisionEvent.SupervisionEventType.CONSENT, "s", null,
                "A".repeat(64), null, "a", null, null,
                SupervisionEvent.DECISION_APPROVED, "2026-10-21T10:00:00Z").validate());
        assertThrows(AicException.class, () -> new SupervisionEvent(
                SupervisionEvent.SupervisionEventType.CONSENT, "s", null, null, null,
                "a", null, null, SupervisionEvent.DECISION_APPROVED, "").validate());
    }
}
