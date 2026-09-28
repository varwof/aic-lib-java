package com.varwof.clc;

import org.junit.jupiter.api.Test;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The host numeric type is an encoding detail, so every Java {@link Number} is
 * the same JSON number the engine's own parser wraps in {@link ClcJson.JNum};
 * while §6.5 layer 8 keeps JSON types distinct.
 */
class ClcValueSubsetTest {

    private static boolean entails(Object opVal, Object grantVal) {
        return Clc.valueSubset(opVal, grantVal).ok;
    }

    @Test
    void numericGrantIsAnUpperBoundWhateverTheHostType() {
        // JNum and native numbers share one comparison.
        assertTrue(entails(new ClcJson.JNum(50, true), new ClcJson.JNum(100, true)));
        assertTrue(entails(Integer.valueOf(50), Integer.valueOf(100)));
        assertTrue(entails(Long.valueOf(50), Integer.valueOf(100)));
        assertTrue(entails(new ClcJson.JNum(50, true), Integer.valueOf(100)));
        assertTrue(entails(Integer.valueOf(50), new ClcJson.JNum(100, true)));
        assertTrue(entails(Double.valueOf(50.5), Integer.valueOf(100)));
        assertTrue(entails(Integer.valueOf(100), Integer.valueOf(100)));
        // Over the bound denies in every representation.
        assertFalse(entails(Integer.valueOf(150), Integer.valueOf(100)));
        assertFalse(entails(Long.valueOf(150), new ClcJson.JNum(100, true)));
        assertFalse(entails(new ClcJson.JNum(150, true), Double.valueOf(100)));
    }

    @Test
    void jsonTypesStayDistinct() {
        // A string never satisfies a number, in either direction.
        assertFalse(entails("50", Integer.valueOf(50)));
        assertFalse(entails("50", new ClcJson.JNum(50, true)));
        assertFalse(entails(Integer.valueOf(50), "50"));
        assertFalse(entails(Double.valueOf(50), "50"));
        // A bool is not a number (§6.2).
        assertFalse(entails(Boolean.TRUE, Integer.valueOf(50)));
        assertFalse(entails(Boolean.TRUE, new ClcJson.JNum(50, true)));
        assertFalse(entails("true", Boolean.TRUE));
        // Same-type non-numbers still compare exactly.
        assertTrue(entails("50", "50"));
        assertFalse(entails("50", "51"));
        assertTrue(entails(Boolean.TRUE, Boolean.TRUE));
        assertFalse(entails(Boolean.TRUE, Boolean.FALSE));
    }
}
