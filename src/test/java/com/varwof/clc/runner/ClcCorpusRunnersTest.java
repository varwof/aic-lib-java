package com.varwof.clc.runner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;

import org.junit.jupiter.api.Test;

/**
 * Runs the per-kind corpus runners under {@code mvn test}, so the resolve,
 * param-bounds, param-bounds-meet, constraint-union, containment and
 * authorize-chain corpora are covered by an ordinary test run rather than only
 * by a manually invoked standalone {@code main}.  Each runner returns its
 * failure count; zero failures is the pass condition.
 */
public class ClcCorpusRunnersTest {

    private static void requireCorpus(String rel) {
        String path = Runner.corpusPath("CLC_TEST_CORPUS_PROBE", rel);
        assumeTrue(new File(path).isFile(), "corpus not available at " + path);
    }

    @Test
    public void paramBoundsCorpusPasses() {
        requireCorpus("/capability/data/_vectors/clc-v1/param-bounds-vectors.json");
        assertEquals(0, ParamBoundsRun.run(), "param-bounds corpus");
    }

    @Test
    public void paramBoundsMeetCorpusPasses() {
        requireCorpus("/capability/data/_vectors/clc-v1/param-bounds-meet-vectors.json");
        assertEquals(0, ParamBoundsMeetRun.run(), "param-bounds-meet corpus");
    }

    @Test
    public void resolveCorpusPasses() {
        requireCorpus("/capability/data/_vectors/clc-v1/resolve-vectors.json");
        assertEquals(0, ResolveRun.run(), "resolve corpus");
    }

    @Test
    public void constraintUnionCorpusPasses() {
        requireCorpus("/capability/data/_vectors/clc-v1/constraint-union-vectors.json");
        assertEquals(0, ConstraintUnionRun.run(), "constraint-union corpus");
    }

    @Test
    public void containsCorpusPasses() {
        requireCorpus("/capability/data/_vectors/clc-d/containment-vectors.json");
        assertEquals(0, ContainsRun.run(), "containment corpus");
    }

    @Test
    public void authorizeChainCorpusPasses() {
        requireCorpus("/capability/data/_vectors/clc-d/authorize-chain-vectors.json");
        assertEquals(0, AuthorizeChainRun.run(), "authorize-chain corpus");
    }
}
