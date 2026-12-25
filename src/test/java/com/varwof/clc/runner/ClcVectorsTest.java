package com.varwof.clc.runner;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * Runs the normative CLC-v1 conformance corpus against this port, asserting the
 * verdict and the canonical reason code of every vector.
 *
 * <p>The corpus is the single source of truth and lives in the capability repo,
 * so it is skipped when absent (a standalone clone of this library cannot see
 * it). Set {@code CLC_VECTORS} to pin an explicit path.
 */
public class ClcVectorsTest {

    @Test
    @SuppressWarnings("unchecked")
    public void officialCorpusPasses() {
        String path = Runner.corpusPath("CLC_VECTORS", "/capability/data/_vectors/clc-v1/vectors.json");
        assumeTrue(new File(path).isFile(), "conformance corpus not available at " + path);

        List<Object> vectors = Runner.loadJsonArray(path);
        List<String> failures = new ArrayList<>();
        for (Object o : vectors) {
            Map<String, Object> r = VectorsRun.runVector((Map<String, Object>) o);
            if (!Boolean.TRUE.equals(r.get("pass"))) {
                String note = String.valueOf(r.get("note"));
                failures.add(r.get("id") + " want=" + r.get("expect") + "/" + r.get("exp_reason")
                        + " got=" + r.get("got") + "/" + r.get("reason")
                        + (note.isEmpty() ? "" : " note=" + note));
            }
        }
        assertTrue(failures.isEmpty(),
                vectors.size() + " vectors, " + failures.size() + " failed: " + failures);
    }
}
