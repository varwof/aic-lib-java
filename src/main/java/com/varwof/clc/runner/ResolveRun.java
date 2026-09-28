package com.varwof.clc.runner;

import com.varwof.clc.Clc;
import com.varwof.clc.ClcJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** §8.5 resolve (consumer-clock) vectors runner (rev CLC-1.11). */
public final class ResolveRun {

    private ResolveRun() {}

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) { return (Map<String, Object>) o; }

    private static String asStr(Object o) { return o instanceof String ? (String) o : ""; }

    public static void main(String[] args) {
        String path = Runner.corpusPath("CLC_RESOLVE_VECTORS",
                "/capability/data/_vectors/clc-v1/resolve-vectors.json");
        List<Object> vectors = Runner.loadJsonArray(path);
        int pass = 0, fail = 0;
        for (Object vo : vectors) {
            Map<String, Object> v = asMap(vo);
            Map<String, Object> expect = v.get("expect") instanceof Map ? asMap(v.get("expect")) : new LinkedHashMap<>();
            List<Map<String, Object>> resolutions = new ArrayList<>();
            if (v.get("resolutions") instanceof List) {
                for (Object r : (List<?>) v.get("resolutions")) resolutions.add(asMap(r));
            }
            Map<String, Object> got = Clc.resolve(asMap(v.get("decision")), resolutions,
                    v.get("now") instanceof String ? (String) v.get("now") : null);
            String gotReason = Runner.canonicalReason(asStr(got.get("reason")));
            String wantReason = Runner.canonicalReason(asStr(expect.get("reason")));
            boolean ok = asStr(got.get("verdict")).equals(asStr(expect.get("verdict"))) && gotReason.equals(wantReason);
            if (ok && expect.containsKey("unresolved")) {
                List<String> gotU = new ArrayList<>();
                if (got.get("unresolved") instanceof List) for (Object x : (List<?>) got.get("unresolved")) gotU.add(asStr(x));
                List<String> wantU = new ArrayList<>();
                if (expect.get("unresolved") instanceof List) for (Object x : (List<?>) expect.get("unresolved")) wantU.add(asStr(x));
                gotU.sort(null);
                wantU.sort(null);
                ok = gotU.equals(wantU);
            }
            if (ok) pass++;
            else {
                fail++;
                System.out.println(asStr(v.get("id")) + " FAIL want=" + asStr(expect.get("verdict")) + "/" + wantReason
                        + " got=" + asStr(got.get("verdict")) + "/" + gotReason
                        + " unresolved=" + (got.get("unresolved") == null ? "[]" : ClcJson.sortKeysDump(got.get("unresolved"))));
            }
        }
        System.out.println("Total: " + vectors.size() + " | Pass: " + pass + " | Fail: " + fail);
        System.exit(fail > 0 ? 1 : 0);
    }
}