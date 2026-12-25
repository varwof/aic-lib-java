package com.varwof.clc.runner;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * Runs the §13.4.5 delegation-mode lattice corpus for the AIC-JWT-DA binding
 * profile ({@code aic-jwt-da-mode-lattice-vectors.json}).
 *
 * <p>Delegation mode is a carrier concept: CLC {@code Grant} values carry no
 * mode and {@code contains} takes no mode argument, so a mode-carrying carrier's
 * binding profile runs the lattice check itself and reports
 * {@code delegation_mode_not_narrower} from the profile.  The language corpus
 * does not carry these vectors; the test exercises the profile-owned pre-check
 * only.
 */
public class ModeLatticeVectorsTest {

    @Test
    public void modeLatticeCorpusPasses() {
        String path = Runner.corpusPath("CLC_D_MODE_VECTORS",
                "/capability/data/_vectors/clc-d/profile-owned/aic-jwt-da-mode-lattice-vectors.json");
        assumeTrue(new File(path).isFile(), "mode-lattice corpus not available at " + path);

        List<Object> vectors = Runner.loadJsonArray(path);
        List<String> failures = new ArrayList<>();
        for (Object o : vectors) {
            Map<String, Object> v = asMap(o);
            String id = asStr(v.get("id"));
            String want = asStr(asMap(v.get("expect")).get("pre_check"));
            String got;
            try {
                got = CrosswalkProfiles.modePreCheck(asStr(v.get("profile")),
                        nullableStr(v.get("parent_mode")), nullableStr(v.get("child_mode")));
            } catch (RuntimeException e) {
                got = "error: " + e.getMessage();
            }
            if (!got.equals(want)) failures.add(id + " want=" + want + " got=" + got);
        }
        assertTrue(failures.isEmpty(),
                failures.size() + " mode-lattice vectors failed: " + String.join("; ", failures));
        assertTrue(!vectors.isEmpty(), "mode-lattice corpus loaded empty");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return o instanceof Map ? (Map<String, Object>) o : new java.util.LinkedHashMap<>();
    }

    private static String asStr(Object o) {
        return o instanceof String ? (String) o : "";
    }

    private static String nullableStr(Object o) {
        return o instanceof String ? (String) o : null;
    }
}
