package com.varwof.clc.runner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * Runs the CLC-D reason-code collapse policy corpus and its distinguishability
 * cross-check — the port of {@code register/cmd/reason-collapse-vectors-run}.
 *
 * <p>§13.5 registers exactly three codes: {@code child_exceeds_parent} may
 * collapse to {@code capability_not_authorized}, while
 * {@code params_not_narrower} and {@code delegation_mode_not_narrower} must
 * stay distinguishable.  CL 13.10.6 then requires the non-collapsible codes to
 * still be surfaced by the corpus of their own production layer, so the claim
 * is observable rather than prose-only.
 */
public class ReasonCollapseVectorsTest {

    private static final List<String> REGISTERED = List.of(
            "child_exceeds_parent", "params_not_narrower", "delegation_mode_not_narrower");

    @Test
    public void reasonCollapsePolicyAndDistinguishabilityHold() {
        String policyPath = Runner.corpusPath("CLC_D_REASON_COLLAPSE_VECTORS",
                "/capability/data/_vectors/clc-d/reason-collapse-vectors.json");
        String containmentPath = Runner.corpusPath("CLC_D_VECTORS",
                "/capability/data/_vectors/clc-d/containment-vectors.json");
        String crosswalkPath = Runner.corpusPath("CLC_D_CROSSWALK_VECTORS",
                "/capability/data/_vectors/clc-d/containment-crosswalk-vectors.json");
        String modePath = Runner.corpusPath("CLC_D_MODE_VECTORS",
                "/capability/data/_vectors/clc-d/profile-owned/aic-jwt-da-mode-lattice-vectors.json");

        assumeTrue(new File(policyPath).isFile()
                        && new File(containmentPath).isFile()
                        && new File(crosswalkPath).isFile()
                        && new File(modePath).isFile(),
                "reason-collapse corpus set not available");

        Map<String, Map<String, Object>> byCode = new LinkedHashMap<>();
        for (Object entry : Runner.loadJsonArray(policyPath)) {
            Map<String, Object> vector = asMap(entry);
            byCode.put(asStr(vector.get("code")), vector);
        }

        assertEquals(3, byCode.size(), "exactly three codes are registered");
        for (String code : REGISTERED) {
            assertTrue(byCode.containsKey(code), "missing policy entry for " + code);
        }

        Map<String, Object> child = byCode.get("child_exceeds_parent");
        assertTrue(Boolean.TRUE.equals(child.get("collapsible")),
                "child_exceeds_parent is collapsible");
        assertEquals("capability_not_authorized", asStr(child.get("collapsible_to")),
                "child_exceeds_parent collapses to capability_not_authorized");

        for (String code : List.of("params_not_narrower", "delegation_mode_not_narrower")) {
            Map<String, Object> vector = byCode.get(code);
            assertFalse(Boolean.TRUE.equals(vector.get("collapsible")),
                    code + " must not be collapsible");
            assertNull(vector.get("collapsible_to"), code + " must not name a reduction");
        }

        Set<String> containmentCodes = reasons(containmentPath);
        Set<String> crosswalkCodes = reasons(crosswalkPath);
        Set<String> modeCodes = preChecks(modePath);

        assertTrue(containmentCodes.contains("params_not_narrower")
                        || crosswalkCodes.contains("params_not_narrower"),
                "params_not_narrower is not surfaced by containment or cross-walk");
        assertTrue(modeCodes.contains("delegation_mode_not_narrower"),
                "delegation_mode_not_narrower is not surfaced by the mode-lattice corpus");
    }

    private static Set<String> reasons(String path) {
        Set<String> codes = new HashSet<>();
        for (Object entry : Runner.loadJsonArray(path)) {
            Object reason = asMap(asMap(entry).get("expect")).get("reason");
            if (reason instanceof String s && !s.isEmpty()) codes.add(canonicalReason(s));
        }
        return codes;
    }

    private static Set<String> preChecks(String path) {
        Set<String> codes = new HashSet<>();
        for (Object entry : Runner.loadJsonArray(path)) {
            Object check = asMap(asMap(entry).get("expect")).get("pre_check");
            if (check instanceof String s && !s.isEmpty()) codes.add(s);
        }
        return codes;
    }

    private static String canonicalReason(String reason) {
        int i = reason.indexOf(':');
        return i < 0 ? reason : reason.substring(0, i);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return o instanceof Map ? (Map<String, Object>) o
                : new LinkedHashMap<String, Object>();
    }

    private static String asStr(Object o) {
        return o instanceof String ? (String) o : "";
    }
}
