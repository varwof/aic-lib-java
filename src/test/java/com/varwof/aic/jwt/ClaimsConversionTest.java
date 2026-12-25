package com.varwof.aic.jwt;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ClaimsConversionTest {

    @Test
    void capabilityConversionPreservesParams() {
        Claims.Capability jwt = new Claims.Capability(
                "std/database-v1", "query:SELECT",
                JwtJson.parse("{\"tenant\":\"org-a\",\"limit\":10}"));

        com.varwof.aic.Capability pki = Claims.capToPki(jwt);
        assertEquals("std/database-v1", pki.schemeId());
        assertEquals("query:SELECT", pki.capabilityId());
        assertArrayEquals(
                "{\"tenant\":\"org-a\",\"limit\":10}".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                pki.parameters());

        Claims.Capability back = Claims.pkiToCap(pki);
        assertEquals("std/database-v1", back.scheme);
        assertEquals("query:SELECT", back.id);
        assertTrue(JwtJson.jsonEqual(jwt.params, back.params));
    }

    @Test
    void rawJsonEqualityIgnoresMemberOrderAndWhitespace() {
        assertTrue(JwtJson.jsonRawEqual(
                "{ \"a\": 1, \"b\": [2, 3] }",
                "{\"b\":[2,3],\"a\":1}"));
    }
}
