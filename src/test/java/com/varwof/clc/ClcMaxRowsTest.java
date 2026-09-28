package com.varwof.clc;

import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * The op-side row count is a number value, so a decoded JSON number and a
 * programmatically-built native Java number are the same value.  The
 * constraint evaluator must accept both, matching the Go/TS engines.
 */
class ClcMaxRowsTest {

    private static String check(Object rows) {
        Map<String, Object> params = new HashMap<>();
        if (rows != null) {
            params.put("max_rows", rows);
        }
        Map<String, Object> op = new HashMap<>();
        op.put("id", "partner/skill-v1:data.export");
        op.put("params", params);
        return Clc.checkConstraint("varwof/constraint-v1:max_rows:100", op);
    }

    @Test
    void jnumAndNativeNumbersUnderBoundPass() {
        assertNull(check(new ClcJson.JNum(50, true)));
        assertNull(check(Integer.valueOf(50)));
        assertNull(check(Integer.valueOf(100)));
        assertNull(check(Long.valueOf(100L)));
        assertNull(check(Double.valueOf(50.0)));
        assertNull(check(BigInteger.valueOf(50)));
    }

    @Test
    void overBoundNonIntegralNegativeAndNonNumericFailClosed() {
        assertEquals("max_rows:violated", check(Integer.valueOf(101)));
        assertEquals("max_rows:violated", check(Long.valueOf(1000L)));
        assertEquals("max_rows:violated", check(Double.valueOf(50.5)));
        assertEquals("max_rows:violated", check(Integer.valueOf(-1)));
        assertEquals("max_rows:violated", check(Boolean.TRUE));
        assertEquals("max_rows:violated", check("50"));
        assertEquals("max_rows:violated", check(null));
    }
}
