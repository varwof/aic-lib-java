package com.varwof.aic;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonValue;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.Locale;

/**
 * The unified pre/mid/post-operation supervision record shared by the agent
 * and verifier (Go {@code types.SupervisionEvent}).
 *
 * <p>Events are reconciled across stages by {@code operation_id} and
 * {@code da_hash}. Serialization uses the wire names from the reference
 * implementation; optional empty fields are omitted.</p>
 */
@JsonInclude(JsonInclude.Include.NON_EMPTY)
public record SupervisionEvent(
        @JsonProperty("type") SupervisionEventType type,
        @JsonProperty("source") String source,
        @JsonProperty("operation_id") String operationId,
        @JsonProperty("da_hash") String daHash,
        @JsonProperty("agent_id") String agentId,
        @JsonProperty("actor") String actor,
        @JsonProperty("reason") String reason,
        @JsonProperty("evidence_ref") String evidenceRef,
        @JsonProperty("decision") String decision,
        @JsonProperty("ts") String ts) {

    /** Consent/denial/step-up/approval/break-glass/override. */
    public enum SupervisionEventType {
        CONSENT("consent"),
        DENIED("denied"),
        STEP_UP("step_up"),
        APPROVAL("approval"),
        BREAK_GLASS("break_glass"),
        OVERRIDE("override");

        private final String wire;

        SupervisionEventType(String wire) {
            this.wire = wire;
        }

        @JsonValue
        public String wire() {
            return wire;
        }

        @JsonCreator
        public static SupervisionEventType fromWire(String value) {
            if (value != null) {
                for (SupervisionEventType type : values()) {
                    if (type.wire.equals(value)) {
                        return type;
                    }
                }
            }
            throw new AicException("supervision_event: invalid type \"" + value + "\"");
        }

        public boolean valid() {
            return true;
        }
    }

    public static final String DECISION_APPROVED = "approved";
    public static final String DECISION_DENIED = "denied";
    public static final String DECISION_PENDING = "pending";

    private static final ObjectMapper JSON = new ObjectMapper();

    public static SupervisionEvent fromJson(String json) {
        try {
            return JSON.readValue(json, SupervisionEvent.class);
        } catch (Exception e) {
            throw new AicException("supervision_event: parse: " + e.getMessage(), e);
        }
    }

    public String toJson() {
        try {
            return JSON.writeValueAsString(this);
        } catch (Exception e) {
            throw new AicException("supervision_event: encode: " + e.getMessage(), e);
        }
    }

    /** Fail-closed validation; mirrors Go {@code ValidateSupervisionEvent}. */
    public void validate() {
        if (type == null) {
            throw new AicException("supervision_event: invalid type \"\" "
                    + "(must be consent/denied/step_up/approval/break_glass/override)");
        }
        if (source == null || source.isEmpty()) {
            throw new AicException("supervision_event: source is required");
        }
        if (utf8Length(source) > 64) {
            throw new AicException("supervision_event: source length "
                    + utf8Length(source) + " exceeds 64");
        }
        if (actor == null || actor.isEmpty()) {
            throw new AicException("supervision_event: actor is required");
        }
        if (utf8Length(actor) > 128) {
            throw new AicException("supervision_event: actor length "
                    + utf8Length(actor) + " exceeds 128");
        }
        if (reason != null && utf8Length(reason) > 512) {
            throw new AicException("supervision_event: reason length "
                    + utf8Length(reason) + " exceeds 512");
        }
        if (!DECISION_APPROVED.equals(decision)
                && !DECISION_DENIED.equals(decision)
                && !DECISION_PENDING.equals(decision)) {
            throw new AicException("supervision_event: invalid decision \"" + decision
                    + "\" (must be approved/denied/pending)");
        }
        if (daHash != null && !daHash.isEmpty() && !validLowerHex64(daHash)) {
            throw new AicException(
                    "supervision_event: da_hash must be 64 lowercase hexadecimal characters");
        }
        if (operationId != null && utf8Length(operationId) > 128) {
            throw new AicException("supervision_event: operation_id length "
                    + utf8Length(operationId) + " exceeds 128");
        }
        if (agentId != null && utf8Length(agentId) > 256) {
            throw new AicException("supervision_event: agent_id length "
                    + utf8Length(agentId) + " exceeds 256");
        }
        if (evidenceRef != null && utf8Length(evidenceRef) > 256) {
            throw new AicException("supervision_event: evidence_ref length "
                    + utf8Length(evidenceRef) + " exceeds 256");
        }
        if (ts == null || ts.isEmpty()) {
            throw new AicException("supervision_event: ts is required (must be non-zero)");
        }
        try {
            if (OffsetDateTime.parse(ts).toInstant().equals(java.time.Instant.MIN)) {
                throw new AicException(
                        "supervision_event: ts is required (must be non-zero)");
            }
        } catch (DateTimeParseException e) {
            throw new AicException("supervision_event: ts must be RFC 3339", e);
        }
    }

    private static int utf8Length(String value) {
        return value.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
    }

    private static boolean validLowerHex64(String value) {
        if (value.length() != 64) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) {
                return false;
            }
        }
        return true;
    }

    /** Lowercase wire form of a decision, for convenience. */
    public String decisionWire() {
        return decision == null ? null : decision.toLowerCase(Locale.ROOT);
    }
}
