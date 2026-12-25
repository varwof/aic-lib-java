package com.varwof.clc.runner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.varwof.clc.Clc;

/**
 * Runs the cross-walk corpora against the Java engine on the same grants the
 * Go adapter produces.
 *
 * <ul>
 *   <li>{@code crosswalk-vectors.json} — 8 {@code crosswalk} vectors through a
 *       carrier profile then {@code authorizeSet}, and 5 {@code crossing}
 *       vectors whose asserted projection fields are checked.</li>
 *   <li>{@code containment-crosswalk-vectors.json} — 47 {@code contain-crosswalk}
 *       vectors mapped to single grants and decided by {@code contains}.</li>
 * </ul>
 *
 * <p>The profile mapping is in {@link CrosswalkProfiles}. It is the carrier
 * binding layer (§13.12), not CLC core, so this test carries its own copy: the
 * point is that the Java engine, fed the mapped grants, reproduces every verdict
 * the corpus pins.
 *
 * <p>The {@code crossing} vectors also name a {@code requestedCapabilityDigest}
 * and {@code clcRecordDigest} in the Go projection; the corpus does not assert
 * those values (they depend on the §10 record, a Go-side feature), so this test
 * checks the fields the vectors do assert.
 */
public class ClcCrosswalkVectorsTest {

    private static final List<String> UNSUPPLIED = List.of(
            "native_result", "caid", "action_digest",
            "status.checked_at", "status.source_head_digest", "principal_binding");

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return o instanceof Map ? (Map<String, Object>) o : new LinkedHashMap<>();
    }

    @SuppressWarnings("unchecked")
    private static List<Object> asList(Object o) {
        return o instanceof List ? (List<Object>) o : new ArrayList<>();
    }

    private static String asStr(Object o) {
        return o instanceof String ? (String) o : "";
    }

    private static boolean asBool(Object o) {
        return o instanceof Boolean && (Boolean) o;
    }

    private static String canon(Object reason) {
        return Runner.canonicalReason(asStr(reason));
    }

    @Test
    @SuppressWarnings("unchecked")
    public void crosswalkCorpusPasses() {
        String path = Runner.corpusPath("CLC_CROSSWALK_VECTORS",
                "/capability/data/_vectors/clc-v1/crosswalk-vectors.json");
        assumeTrue(new File(path).isFile(), "crosswalk corpus not available at " + path);

        List<String> failures = new ArrayList<>();
        List<Object> vectors = Runner.loadJsonArray(path);
        for (Object o : vectors) {
            Map<String, Object> v = asMap(o);
            String id = asStr(v.get("id"));
            Map<String, Object> expect = asMap(v.get("expect"));
            String wantVerdict = asStr(expect.get("verdict"));
            String wantReason = canon(expect.get("reason"));

            Map<String, Object> result;
            if ("crossing".equals(asStr(v.get("kind")))) {
                result = crossingResult(v, failures, id);
                if (result == null) continue;
            } else {
                List<Map<String, Object>> grants;
                try {
                    grants = CrosswalkProfiles.map(asStr(v.get("profile")), asMap(v.get("source")));
                } catch (RuntimeException e) {
                    failures.add(id + " map error: " + e.getMessage());
                    continue;
                }
                result = Clc.authorizeSet(grants, asMap(v.get("operation")));
            }

            if (!wantVerdict.equals(asStr(result.get("verdict")))
                    || (!wantReason.isEmpty() && !wantReason.equals(canon(result.get("reason"))))) {
                failures.add(id + " want=" + wantVerdict + "/" + wantReason
                        + " got=" + asStr(result.get("verdict")) + "/" + canon(result.get("reason")));
                continue;
            }
            if (expect.get("unresolved") instanceof List) {
                List<Object> want = (List<Object>) expect.get("unresolved");
                List<Object> have = asList(result.get("unresolved"));
                if (!want.equals(have)) {
                    failures.add(id + " unresolved want=" + want + " got=" + have);
                }
            }
        }
        assertEquals(List.of(), failures, failures.size() + " crosswalk vectors failed");
        assertTrue(vectors.size() > 0, "crosswalk corpus loaded empty");
    }

    /** Checks the {@code crossing} projection's asserted fields, or records a failure. */
    private Map<String, Object> crossingResult(Map<String, Object> v, List<String> failures, String id) {
        List<Map<String, Object>> grants = new ArrayList<>();
        for (Object g : asList(v.get("grants"))) grants.add(asMap(g));
        Map<String, Object> result = Clc.authorizeSet(grants, asMap(v.get("operation")));

        Map<String, Object> crossing = asMap(asMap(v.get("expect")).get("crossing"));
        if (crossing.isEmpty()) return result;

        boolean authz = asBool(crossing.get("authorization_decision"));
        boolean preserved = asBool(crossing.get("authority_semantics_preserved"));
        // The projection's fixed members: a CLC verdict is a scope decision, so
        // authorization_decision stays false and the members owned by other
        // layers are listed as unsupplied, never invented.
        if (authz != false || preserved != true) {
            failures.add(id + " crossing flags authz=" + authz + " preserved=" + preserved);
        }
        if (crossing.get("unsupplied_count") instanceof Number) {
            int want = ((Number) crossing.get("unsupplied_count")).intValue();
            if (want != UNSUPPLIED.size()) {
                failures.add(id + " unsupplied_count want=" + want + " got=" + UNSUPPLIED.size());
            }
        }
        for (Object m : asList(crossing.get("unsupplied_must_include"))) {
            if (!UNSUPPLIED.contains(asStr(m))) {
                failures.add(id + " unsupplied missing " + m);
            }
        }
        return result;
    }

    @Test
    @SuppressWarnings("unchecked")
    public void containCrosswalkCorpusPasses() {
        String path = Runner.corpusPath("CLC_D_CROSSWALK_VECTORS",
                "/capability/data/_vectors/clc-d/containment-crosswalk-vectors.json");
        assumeTrue(new File(path).isFile(), "contain-crosswalk corpus not available at " + path);

        List<String> failures = new ArrayList<>();
        List<Object> vectors = Runner.loadJsonArray(path);
        for (Object o : vectors) {
            Map<String, Object> v = asMap(o);
            String id = asStr(v.get("id"));
            String profile = asStr(v.get("profile"));
            Map<String, Object> expect = asMap(v.get("expect"));
            boolean wantContains = asBool(expect.get("contains"));
            String wantReason = canon(expect.get("reason"));
            String wantMapError = asStr(expect.get("map_error"));

            Map<String, Object> parentSource = asMap(v.get("parent_source"));
            Map<String, Object> childSource = asMap(v.get("child_source"));
            Map<String, Object> parent;
            Map<String, Object> child;
            try {
                parent = CrosswalkProfiles.mapSingleGrant(profile, parentSource);
                child = CrosswalkProfiles.mapSingleGrant(profile, childSource);
                CrosswalkProfiles.checkProfilePair(profile, parentSource, childSource);
            } catch (RuntimeException e) {
                String code = e instanceof CrosswalkProfiles.ProfileException
                        ? ((CrosswalkProfiles.ProfileException) e).code : "mapping_failed";
                if (!code.equals(wantMapError)) {
                    failures.add(id + " map error: " + e.getMessage());
                }
                continue;
            }
            if (!wantMapError.isEmpty()) {
                failures.add(id + " expected profile error " + wantMapError + " but the pair mapped");
                continue;
            }

            Map<String, Object> r = Clc.contains(parent, child);
            boolean gotContains = asBool(r.get("contains"));
            boolean ok = gotContains == wantContains
                    && (wantContains || wantReason.isEmpty() || wantReason.equals(canon(r.get("reason"))));
            if (!ok) {
                failures.add(id + " contains want=" + wantContains + "/" + wantReason
                        + " got=" + gotContains + "/" + canon(r.get("reason")));
            }
        }
        assertTrue(failures.isEmpty(), failures.size() + " contain-crosswalk vectors failed: "
                + String.join("; ", failures.subList(0, Math.min(failures.size(), 8))));
        assertTrue(vectors.size() > 0, "contain-crosswalk corpus loaded empty");
    }
}
