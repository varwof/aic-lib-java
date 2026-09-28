package com.varwof.clc.runner;

import com.varwof.clc.ClcJson;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * RFC 8785 (JCS) cross-implementation check for the CLC-1.6 canonicalization.
 * Pins the same review reproducer as jcs_check.py / jcs_check.ts.
 */
public final class JcsCheck {

    private JcsCheck() {}

    private static final List<String> FAILS = new ArrayList<>();

    private static void check(String label, String got, String want) {
        if (!got.equals(want)) FAILS.add(label + ": got " + got + ", want " + want);
    }

    public static void main(String[] args) {
        final String EXPECT_BYTES = "{\"value\":\"&\"}";
        final String EXPECT_SHA256 = "9a2fe282f2733070b5a91a182e97d8efdf6e94135e4790a73a380257200a2903";
        final String EXPECT_B64URL = "mi_igvJzMHC1qRoYLpfY799ulBNeR5CnOjgCVyAKKQM";
        final String EXPECT_ID = "clc-action:1:probe.action.1:jcs-sha256:" + EXPECT_B64URL;
        final String EXPECT_KEY_ORDER = "{\"a\":\"ascii\",\"\ud83d\udca9\":\"astral\",\"\ue000\":\"bmp\"}";
        final String SURROGATE_EXPECT = "\"\ud83d\ude02\"";

        Map<String, Object> value = new LinkedHashMap<>();
        value.put("value", "&");
        String bytesOut = ClcJson.canonicalJson(value);
        check("JCS bytes", bytesOut, EXPECT_BYTES);
        check("sha256", ClcJson.sha256Hex(bytesOut), EXPECT_SHA256);
        check("b64url", ClcJson.b64url(ClcJson.sha256(bytesOut.getBytes(StandardCharsets.UTF_8))), EXPECT_B64URL);
        check("action id", ClcJson.computeActionId("probe.action.1", List.of("value"), "jcs-sha256", value), EXPECT_ID);

        Map<String, Object> keyOrder = new LinkedHashMap<>();
        keyOrder.put("\ue000", "bmp");
        keyOrder.put("\ud83d\udca9", "astral");
        keyOrder.put("a", "ascii");
        check("utf-16 key order", ClcJson.canonicalJson(keyOrder), EXPECT_KEY_ORDER);

        check("surrogate pair accepted", ClcJson.canonicalJson("\ud83d\ude02"), SURROGATE_EXPECT);
        for (String bad : new String[]{"\ud800", "\udc00"}) {
            try {
                ClcJson.canonicalJson(bad);
                check("lone high surrogate refused", "not refused", "refused");
            } catch (ClcJson.CanonicalJSONError expected) {
                // refused as required
            }
        }

        if (!FAILS.isEmpty()) {
            for (String f : FAILS) System.out.println(f);
            System.exit(1);
        }
        System.out.println("jcs_check: 9 checks passed (RFC 8785 bytes/digest/action-id/key-order/invalid-unicode)");
    }
}