package com.varwof.clc.runner;

import com.varwof.clc.Clc;
import com.varwof.clc.ClcJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** §6.5 param-bounds vectors runner (rev CLC-1.10). */
public final class ParamBoundsRun {

    private ParamBoundsRun() {}

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) { return (Map<String, Object>) o; }

    private static boolean asBool(Object o) { return o instanceof Boolean && (Boolean) o; }

    private static String asStr(Object o) { return o instanceof String ? (String) o : ""; }

    public static int run() {
        String path = Runner.corpusPath("CLC_PARAM_BOUNDS_VECTORS",
                "/capability/data/_vectors/clc-v1/param-bounds-vectors.json");
        List<Object> vectors = Runner.loadJsonArray(path);
        int pass = 0, fail = 0;
        for (Object vo : vectors) {
            Map<String, Object> v = asMap(vo);
            Map<String, Object> grant = v.get("grant") instanceof Map ? asMap(v.get("grant")) : new LinkedHashMap<>();
            Map<String, Object> op = v.get("request") instanceof Map ? new LinkedHashMap<>(asMap(v.get("request"))) : new LinkedHashMap<>();
            if (asStr(v.get("kind")).equals("param-defaults")) {
                op = Clc.materializeDefaults(grant, op, v.get("scheme_defaults"));
            }
            Map<String, Object> expect = v.get("expect") instanceof Map ? asMap(v.get("expect")) : new LinkedHashMap<>();
            Map<String, Object> r = Clc.entails(grant, op);
            String got = asBool(r.get("entails")) ? "allow" : "deny";
            String gotReason = Runner.canonicalReason(asStr(r.get("reason")));
            String wantReason = asStr(expect.get("reason"));
            if (got.equals(asStr(expect.get("verdict"))) && gotReason.equals(wantReason)) {
                pass++;
            } else {
                fail++;
                System.out.println(asStr(v.get("id")) + " FAIL want=" + asStr(expect.get("verdict")) + "/" + wantReason
                        + " got=" + got + "/" + gotReason + " " + asStr(v.get("derivation")));
            }
        }
        System.out.println("Total: " + vectors.size() + " | Pass: " + pass + " | Fail: " + fail);
        return fail;
    }

    public static void main(String[] args) {
        System.exit(run());
    }
}
