package com.varwof.clc.runner;

import com.varwof.clc.Clc;
import com.varwof.clc.ClcJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** CLC-D containment vectors runner (rev CLC-1.9). */
public final class ContainsRun {

    private ContainsRun() {}

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) { return (Map<String, Object>) o; }

    private static boolean asBool(Object o) { return o instanceof Boolean && (Boolean) o; }

    private static String asStr(Object o) { return o instanceof String ? (String) o : ""; }

    public static int run(String... args) {
        String path = Runner.corpusPath("CLC_D_VECTORS",
                "/capability/data/_vectors/clc-d/containment-vectors.json");
        List<Object> vectors = Runner.loadJsonArray(path);
        boolean showAll = java.util.Arrays.asList(args).contains("--all");
        int passCount = 0, failCount = 0;
        for (Object vo : vectors) {
            Map<String, Object> v = asMap(vo);
            Map<String, Object> expect = v.get("expect") instanceof Map ? asMap(v.get("expect")) : new LinkedHashMap<>();
            Map<String, Object> r = Clc.contains(asMap(v.get("parent")), asMap(v.get("child")));
            boolean gotContains = asBool(r.get("contains"));
            String gotReason = Runner.canonicalReason(asStr(r.get("reason")));
            String wantReason = asStr(expect.get("reason"));
            boolean ok = gotContains == asBool(expect.get("contains"))
                    && (gotContains || wantReason.isEmpty() || gotReason.equals(wantReason));
            if (ok) {
                passCount++;
                if (showAll) {
                    System.out.println(Runner.pad(asStr(v.get("id")), 14) + " contains="
                            + Runner.pad(String.valueOf(gotContains), 5) + " reason="
                            + Runner.pad(gotReason, 24) + " derivation=" + asStr(v.get("derivation")));
                }
            } else {
                failCount++;
                System.out.println(Runner.pad(asStr(v.get("id")), 14) + " FAIL  want.contains="
                        + Runner.pad(String.valueOf(asBool(expect.get("contains"))), 5) + " want.reason=" + wantReason
                        + " got.contains=" + Runner.pad(String.valueOf(gotContains), 5) + " got.reason=" + gotReason
                        + " derivation=" + asStr(v.get("derivation")));
            }
        }
        System.out.println("Total: " + vectors.size() + " | Pass: " + passCount + " | Fail: " + failCount);
        return failCount;
    }

    public static void main(String[] args) {
        System.exit(run(args));
    }
}
