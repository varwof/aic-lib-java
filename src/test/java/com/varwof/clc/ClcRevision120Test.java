package com.varwof.clc;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** Pins the CLC-1.20 branch behaviour: the class-position wildcard refusal
 * and the §9 precedence between the grant pre-check, the §6.2 text boundary
 * and the operation-identifier check. */
class ClcRevision120Test {

    @Test
    void classPositionWildcardIsUnsupported() {
        RuntimeException e = assertThrows(RuntimeException.class,
                () -> Clc.validateCapabilityId("std/database-v1:*"));
        assertEquals("unsupported_wildcard", Clc.canonicalReason(e.getMessage()));
        assertDoesNotThrow(() -> Clc.validateCapabilityId("std/database-v1:query:*"));
    }

    @Test
    void absentGrantPrecheckPrecedesRawBoundary() {
        Map<String, Object> r = Clc.authorizeJsonText(
                new ArrayList<>(), "bad:op", "{\"limit\":100,\"limit\":150}");
        assertEquals("deny", r.get("verdict"));
        assertEquals("capability_not_authorized", r.get("reason"));
    }

    @Test
    void rawBoundaryPrecedesOperationIdValidation() {
        Map<String, Object> g = new LinkedHashMap<>();
        g.put("id", "std/database-v1:query:SELECT");
        List<Map<String, Object>> grants = new ArrayList<>();
        grants.add(g);
        Map<String, Object> r = Clc.authorizeJsonText(
                grants, "bad:op", "{\"limit\":100,\"limit\":150}");
        assertEquals("deny", r.get("verdict"));
        assertEquals("invalid_params_duplicate_key",
                Clc.canonicalReason(String.valueOf(r.get("reason"))));
    }
}
