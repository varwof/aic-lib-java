package com.varwof.clc.runner;

import com.varwof.clc.Clc;
import com.varwof.clc.ClcJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** §6.6 param-bounds meet vectors runner (rev CLC-1.14). */
public final class ParamBoundsMeetRun {

    private ParamBoundsMeetRun() {}

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) { return (Map<String, Object>) o; }

    private static String asStr(Object o) { return o instanceof String ? (String) o : ""; }

    private static Object canon(Object v) {
        if (v instanceof List) {
            List<Object> out = new ArrayList<>();
            for (Object x : (List<?>) v) out.add(canon(x));
            return out;
        }
        if (v instanceof Map) {
            Map<String, Object> out = new TreeMap<>();
            for (Map.Entry<String, Object> e : ((Map<String, Object>) v).entrySet()) out.put(e.getKey(), canon(e.getValue()));
            return out;
        }
        return v;
    }

    private static boolean jsonEqual(Object a, Object b) {
        return ClcJson.sortKeysDump(canon(a)).equals(ClcJson.sortKeysDump(canon(b)));
    }

    public static int run() {
        String path = Runner.corpusPath("CLC_PARAM_BOUNDS_MEET_VECTORS",
                "/capability/data/_vectors/clc-v1/param-bounds-meet-vectors.json");
        List<Object> vectors = Runner.loadJsonArray(path);
        int pass = 0, fail = 0;
        for (Object vo : vectors) {
            Map<String, Object> v = asMap(vo);
            Map<String, Object> expect = v.get("expect") instanceof Map ? asMap(v.get("expect")) : new LinkedHashMap<>();
            List<Map<String, Object>> sources = new ArrayList<>();
            for (Object s : (List<?>) v.get("sources")) sources.add(asMap(s));
            Map<String, Object> got = null;
            String err = null;
            try {
                got = Clc.intersect(sources);
            } catch (ClcJson.CLCError e) {
                err = e.getMessage();
            }
            boolean ok;
            if (!asStr(expect.get("reason")).isEmpty()) {
                ok = err != null && Runner.canonicalReason(err).equals(asStr(expect.get("reason")));
            } else {
                Object wantPb = expect.get("param_bounds");
                Object wantP = expect.get("params");
                Map<String, Object> gotPb = got != null && got.get("param_bounds") instanceof Map
                        ? (Map<String, Object>) got.get("param_bounds") : new LinkedHashMap<>();
                boolean pb = wantPb == null || jsonEqual(gotPb, wantPb);
                Map<String, Object> gotP = got != null && got.get("params") instanceof Map
                        ? (Map<String, Object>) got.get("params") : new LinkedHashMap<>();
                boolean p = wantP == null || jsonEqual(gotP, wantP);
                ok = err == null && got != null && pb && p;
            }
            if (ok) pass++;
            else {
                fail++;
                System.out.println(asStr(v.get("id")) + " FAIL want=" + ClcJson.sortKeysDump(expect)
                        + " got=" + (got == null ? "null" : ClcJson.sortKeysDump(got)) + " err=" + err);
            }
        }
        System.out.println("Total: " + vectors.size() + " | Pass: " + pass + " | Fail: " + fail);
        return fail;
    }

    public static void main(String[] args) {
        System.exit(run());
    }
}
