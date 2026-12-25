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
import com.varwof.clc.ClcJson;

/**
 * Pins §13.11: the fused chain check is exactly its three public steps, in
 * order —
 *
 * <pre>
 *   gate:  for each adjacent pair, Contains(chain[i], chain[i+1])
 *   then:  effective = Intersect(chain...)
 *   then:  Authorize(effective, op)
 * </pre>
 *
 * The expected decision is recomputed from those public functions alone; the
 * corpus on its own would not catch a fused path that skipped the gate on the
 * vectors whose chain happens to be valid.
 */
public class ClcChainDecompositionTest {

    private static Map<String, Object> deny(String reason) {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("verdict", "deny");
        d.put("reason", reason == null ? "" : reason);
        return d;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return o instanceof Map ? (Map<String, Object>) o : new LinkedHashMap<>();
    }

    private static String canon(Map<String, Object> d) {
        Object r = d.get("reason");
        return Runner.canonicalReason(r instanceof String ? (String) r : "");
    }

    private static Map<String, Object> decompose(List<Map<String, Object>> chain, Map<String, Object> op) {
        if (chain.isEmpty()) return deny("absent_source");
        for (int i = 0; i < chain.size() - 1; i++) {
            Map<String, Object> r = Clc.contains(chain.get(i), chain.get(i + 1));
            if (!Boolean.TRUE.equals(r.get("contains"))) {
                return deny((String) r.get("reason"));
            }
        }
        Map<String, Object> effective;
        try {
            effective = Clc.intersect(chain);
        } catch (ClcJson.CLCError e) {
            return deny(e.getMessage());
        }
        return Clc.authorize(effective, op);
    }

    @Test
    @SuppressWarnings("unchecked")
    public void fusedEqualsDecomposition() {
        String path = Runner.corpusPath("CLC_AUTHORIZE_CHAIN_VECTORS",
                "/capability/data/_vectors/clc-d/authorize-chain-vectors.json");
        assumeTrue(new File(path).isFile(), "chain corpus not available at " + path);

        List<Object> vectors = Runner.loadJsonArray(path);
        for (Object o : vectors) {
            Map<String, Object> v = (Map<String, Object>) o;
            String id = String.valueOf(v.get("id"));
            List<Map<String, Object>> chain = new ArrayList<>();
            for (Object c : (List<Object>) v.get("chain")) chain.add(asMap(c));
            Map<String, Object> op = asMap(v.get("request"));

            Map<String, Object> fused = Clc.authorizeWithChain(chain, op);
            Map<String, Object> want = decompose(chain, op);
            assertEquals(want.get("verdict"), fused.get("verdict"), id + " verdict");
            assertEquals(canon(want), canon(fused), id + " reason");
        }
    }
}
