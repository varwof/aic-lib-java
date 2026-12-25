package com.varwof.clc;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * Direct coverage of the public CLC-1.19 §6.7 normalization entry point,
 * mirroring Go {@code semantics.NormalizeForDomains} and its meet tests.
 */
class ClcDomainNormalizationTest {

    private static Map<String, Object> quantityDomain() {
        Map<String, Object> spec = new LinkedHashMap<>();
        spec.put("domain", "quantity");
        spec.put("unit", "CNY");
        Map<String, Object> dm = new LinkedHashMap<>();
        dm.put("amount", spec);
        return dm;
    }

    private static Map<String, Object> quantity(double value, String unit, double scale) {
        Map<String, Object> q = new LinkedHashMap<>();
        q.put("value", value);
        q.put("unit", unit);
        q.put("scale", scale);
        return q;
    }

    @Test
    void rewritesQuantityIntoItsNormalizedNumber() {
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("amount", quantity(5000.0, "CNY", 2.0));

        Clc.DomainNormalization out = Clc.normalizeForDomains(params, quantityDomain());

        assertEquals("", out.reason());
        assertEquals(50.0, ((Number) out.params().get("amount")).doubleValue(), 0.0);
    }

    @Test
    void leavesUndeclaredAndShapeDomainsUntouched() {
        Map<String, Object> dm = new LinkedHashMap<>();
        dm.put("max_rows", Map.of("domain", "exact"));
        dm.put("keep", Map.of("domain", "decimal-string"));
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("max_rows", 5);
        params.put("keep", "1.5");
        params.put("other", "unchanged");

        Clc.DomainNormalization out = Clc.normalizeForDomains(params, dm);

        assertEquals("", out.reason());
        assertSame(params.get("max_rows"), out.params().get("max_rows"));
        assertEquals("1.5", out.params().get("keep"));
        assertEquals("unchanged", out.params().get("other"));
    }

    @Test
    void failsClosedOnUnitMismatchAndUnknownDomain() {
        Map<String, Object> mismatch = new LinkedHashMap<>();
        mismatch.put("amount", quantity(5000.0, "USD", 2.0));

        Clc.DomainNormalization mismatchOut = Clc.normalizeForDomains(mismatch, quantityDomain());

        assertEquals("unit_mismatch", mismatchOut.reason());
        assertNull(mismatchOut.params());

        Map<String, Object> unknownDm = new LinkedHashMap<>();
        unknownDm.put("amount", Map.of("domain", "not-a-domain"));
        Map<String, Object> unknown = new LinkedHashMap<>();
        unknown.put("amount", 1);

        assertEquals("unsupported_domain",
                Clc.normalizeForDomains(unknown, unknownDm).reason());
    }

    @Test
    void emptyDeclarationReturnsInputUnchanged() {
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("amount", 1);

        Clc.DomainNormalization out = Clc.normalizeForDomains(params, Map.of());

        assertEquals("", out.reason());
        assertSame(params, out.params());

        Map<String, Object> empty = new LinkedHashMap<>();
        assertSame(empty, Clc.normalizeForDomains(empty, quantityDomain()).params());
    }
}
