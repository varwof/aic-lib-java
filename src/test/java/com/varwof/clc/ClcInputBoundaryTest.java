package com.varwof.clc;

import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

/**
 * The §6.2 input-boundary rules that arrived with rev CLC-1.16: the I-JSON
 * integer bound (step 3), host numeric-carrier normalization (step 9) and the
 * refusal of a leading UTF-8 BOM (step 8), plus the {@code max_rows} operand
 * inheriting the bound (§8.1).  Every case here is mirrored by the Go, Python,
 * TypeScript and C# engines and pinned by the shared corpus.
 */
class ClcInputBoundaryTest {

    /** A params object holding one value under key {@code n}. */
    private static Map<String, Object> params(Object n) {
        Map<String, Object> m = new HashMap<>();
        m.put("n", n);
        return m;
    }

    private static String rawReason(String raw) {
        return Clc.canonicalReason(assertThrows(RuntimeException.class,
                () -> Clc.validateRawParams(raw)).getMessage());
    }

    private static String decodedReason(Object value) {
        return Clc.canonicalReason(assertThrows(RuntimeException.class,
                () -> Clc.validateParams(params(value))).getMessage());
    }

    // ---- §6.2 step 3: I-JSON integer bound, raw entry ------------------------

    @Test
    void rawIntegerAtTheBoundIsAccepted() {
        assertDoesNotThrow(() -> Clc.validateRawParams("{\"n\":9007199254740991}"));
    }

    @Test
    void rawIntegerAboveTheBoundIsRefused() {
        // 2^53 is the first refused value; 2^53+1 is the one binary64 silently
        // rounds up, so a value the signer never wrote would decide the verdict.
        assertEquals("invalid_params_number", rawReason("{\"n\":9007199254740992}"));
        assertEquals("invalid_params_number", rawReason("{\"n\":9007199254740993}"));
        assertEquals("invalid_params_number", rawReason("{\"n\":-9007199254740993}"));
    }

    @Test
    void boundIsJudgedOnTheTokenSoSpellingsDoNotLaunderIt() {
        // The same integer written three ways must reach the same verdict: the
        // exponent form is what a JSON serializer emits for a large double, and
        // the trailing ".0" must not pass as a fraction.
        assertEquals("invalid_params_number", rawReason("{\"n\":9.007199254740993e15}"));
        assertEquals("invalid_params_number", rawReason("{\"n\":9007199254740993.0}"));
        assertEquals("invalid_params_number",
                rawReason("{\"n\":123456789012345678901234567890}"));
    }

    @Test
    void nonIntegerNearTheTopIsUnaffected() {
        // Step 1 already fixed a fraction's rounding deterministically, so the
        // bound — which guards integer preservation — does not reach it.
        assertDoesNotThrow(() -> Clc.validateRawParams("{\"n\":4503599627370495.5}"));
    }

    // ---- §6.2 step 6: the same bound on the decoded entry --------------------

    @Test
    void decodedIntegerAtTheBoundIsAccepted() {
        assertDoesNotThrow(() -> Clc.validateParams(params(9007199254740991L)));
    }

    @Test
    void decodedIntegerAboveTheBoundIsRefused() {
        assertEquals("invalid_params_number", decodedReason(9007199254740993L));
        assertEquals("invalid_params_number", decodedReason(new BigInteger("9007199254740993")));
        assertEquals("invalid_params_number",
                decodedReason(new BigDecimal("9007199254740993.0")));
        // A decoded carrier has lost the token text: 1e300 arrives as an
        // integer-valued double and is refused, matching the other engines.
        assertEquals("invalid_params_number", decodedReason(1e300));
    }

    // ---- §6.2 step 9: host numeric carriers ----------------------------------

    @Test
    void hostCarriersAreAcceptedAsJsonNumbers() {
        assertDoesNotThrow(() -> Clc.validateParams(params(9007199254740991L)));
        assertDoesNotThrow(() -> Clc.validateParams(params(99.5)));
        assertDoesNotThrow(() -> Clc.validateParams(params(new BigDecimal("99.5"))));
        assertDoesNotThrow(() -> Clc.validateParams(params(7)));
    }

    @Test
    void aBooleanIsNeverANumericCarrier() {
        // §6.2 makes booleans exact and never numeric, so normalization must
        // leave them alone rather than folding them into a number.
        assertDoesNotThrow(() -> Clc.validateParams(params(Boolean.TRUE)));
        assertDoesNotThrow(() -> Clc.validateParams(params(Boolean.FALSE)));
    }

    // ---- §6.2 step 8: leading BOM -------------------------------------------

    @Test
    void leadingBomIsRefused() {
        assertEquals("invalid_params_number", rawReason("﻿{\"n\":1}"));
    }

    @Test
    void leadingBomOutranksTheSizeCap() {
        // A BOM-prefixed text that is also over 512 octets reports the BOM: the
        // refusal happens before parsing, so invalid_params_size never applies.
        StringBuilder sb = new StringBuilder("﻿{\"s\":\"");
        while (sb.length() < 600) sb.append('a');
        sb.append("\"}");
        assertEquals("invalid_params_number", rawReason(sb.toString()));
    }

    // ---- §8.1: the max_rows operand inherits the bound -----------------------

    @Test
    void maxRowsOperandIsBoundChecked() {
        assertDoesNotThrow(() -> Clc.validateConstraint(
                Clc.RESERVED_SCHEME + ":max_rows:9007199254740991"));
        assertEquals("invalid_constraint", Clc.canonicalReason(assertThrows(RuntimeException.class,
                () -> Clc.validateConstraint(
                        Clc.RESERVED_SCHEME + ":max_rows:9007199254740992")).getMessage()));
    }
}