package com.varwof.clc.runner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;

import org.junit.jupiter.api.Test;

/**
 * Runs the CLC-1.19 quantity/string-domain corpus under {@code mvn test}.  The
 * corpus and sample declaration live in the sibling {@code capability} clone;
 * zero failures keeps the Java port aligned with the Go/Python/TypeScript
 * references (which produce the same 20/20).
 */
public class QuantityRunTest {

    @Test
    public void quantityAndStringDomainCorpusPasses() throws Exception {
        String decl = Runner.corpusPath("CLC_SCHEME_DECLARATION",
                "/capability/data/std/payments-v1/clc-declaration.json");
        assumeTrue(new File(decl).isFile(), "declaration not available at " + decl);
        assertEquals(0, QuantityRun.run(), "quantity-domain corpus");
    }
}
