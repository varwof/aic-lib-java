package com.varwof.clc.runner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.varwof.clc.Clc;

/**
 * Runs the two CLC-1.15 supplementary corpora that have no entry in the default
 * corpus set, so a plain {@code mvn test} covers them:
 *
 * <ul>
 *   <li>{@code constraint-union-collation-vectors.json} — §7.1 UTF-8 byte-order
 *       collation.  U+E000 (UTF-8 {@code EE 80 80}) against U+1F600 (UTF-8
 *       {@code F0 9F 98 80}); a UTF-16 code-unit comparator reverses them.
 *   <li>{@code param-bounds-equality-vectors.json} — §6.5 type-sensitive
 *       equality under {@code param_bounds}.
 * </ul>
 *
 * Both currently run only when {@code CLC_CONSTRAINT_UNION_VECTORS} /
 * {@code CLC_PARAM_BOUNDS_VECTORS} are exported to the standalone runners.
 * Skipped when the capability corpus is absent.
 */
public class ClcSupplementaryCorpusTest {

    @Test
    @SuppressWarnings("unchecked")
    public void collationCorpusPasses() {
        String path = Runner.corpusPath("CLC_CONSTRAINT_UNION_VECTORS",
                "/capability/data/_vectors/clc-v1/constraint-union-collation-vectors.json");
        assumeTrue(new File(path).isFile(), "collation corpus not available at " + path);

        List<Object> vectors = Runner.loadJsonArray(path);
        List<String> failures = new ArrayList<>();
        for (Object o : vectors) {
            Map<String, Object> v = (Map<String, Object>) o;
            Map<String, Object> expect = (Map<String, Object>) v.get("expect");
            List<Object> want = (List<Object>) expect.get("union");
            List<Map<String, Object>> chain = new ArrayList<>();
            for (Object c : (List<Object>) v.get("chain")) {
                chain.add((Map<String, Object>) c);
            }
            List<Object> got = Clc.constraintUnion(chain);
            if (!want.equals(got)) {
                failures.add(v.get("id") + " want=" + want + " got=" + got);
            }
        }
        assertEquals(List.of(), failures, vectors.size() + " collation vectors failed");
    }

    @Test
    @SuppressWarnings("unchecked")
    public void equalityCorpusPasses() {
        String path = Runner.corpusPath("CLC_PARAM_BOUNDS_VECTORS",
                "/capability/data/_vectors/clc-v1/param-bounds-equality-vectors.json");
        assumeTrue(new File(path).isFile(), "equality corpus not available at " + path);

        List<Object> vectors = Runner.loadJsonArray(path);
        List<String> failures = new ArrayList<>();
        for (Object o : vectors) {
            Map<String, Object> v = (Map<String, Object>) o;
            Map<String, Object> grant = (Map<String, Object>) v.get("grant");
            Map<String, Object> op = new LinkedHashMap<>((Map<String, Object>) v.get("request"));
            Map<String, Object> expect = (Map<String, Object>) v.get("expect");
            Map<String, Object> r = Clc.entails(grant, op);
            String got = Boolean.TRUE.equals(r.get("entails")) ? "allow" : "deny";
            Object gr = r.get("reason");
            String gotReason = Runner.canonicalReason(gr instanceof String ? (String) gr : "");
            Object er = expect.get("reason");
            String wantReason = er instanceof String ? (String) er : "";
            if (!got.equals(expect.get("verdict")) || !gotReason.equals(wantReason)) {
                failures.add(v.get("id") + " want=" + expect.get("verdict") + "/" + wantReason
                        + " got=" + got + "/" + gotReason);
            }
        }
        assertEquals(List.of(), failures, vectors.size() + " equality vectors failed");
    }
}
