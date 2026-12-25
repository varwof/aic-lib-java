package com.varwof.aic;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SpiffeTest {

    @Test
    void agentIdMappingEnforcesFinalPathSegment() {
        String uri = "spiffe://example.org/agent/worker-1";
        assertDoesNotThrow(() -> Spiffe.validateAgentIdMapping(uri, "worker-1"));
        assertDoesNotThrow(() -> Spiffe.validateAgentIdMapping(uri, uri));
        assertDoesNotThrow(() -> Spiffe.validateAgentIdMapping("", ""));
        assertThrows(AicException.class, () -> Spiffe.validateAgentIdMapping(uri, "worker-2"));
        assertThrows(AicException.class, () -> Spiffe.validateAgentIdMapping(uri, ""));
        assertThrows(AicException.class,
                () -> Spiffe.validateAgentIdMapping("spiffe://example.org/agent/", "agent"));
        assertThrows(AicException.class,
                () -> Spiffe.validateAgentIdMapping("https://example.org/agent/worker-1", "worker-1"));
    }
}
