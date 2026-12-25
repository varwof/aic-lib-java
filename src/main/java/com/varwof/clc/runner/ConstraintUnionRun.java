package com.varwof.clc.runner;

import com.varwof.clc.Clc;
import com.varwof.clc.ClcJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** §7.1 constraint-union vectors runner (rev CLC-1.12). */
public final class ConstraintUnionRun {

    private ConstraintUnionRun() {}

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) { return (Map<String, Object>) o; }

    private static String asStr(Object o) { return o instanceof String ? (String) o : ""; }

    public static int run() {
        String path = Runner.corpusPath("CLC_CONSTRAINT_UNION_VECTORS",
                "/capability/data/_vectors/clc-v1/constraint-union-vectors.json");
        List<Object> vectors = Runner.loadJsonArray(path);
        int pass = 0, fail = 0;
        for (Object vo : vectors) {
            Map<String, Object> v = asMap(vo);
            Map<String, Object> expect = v.get("expect") instanceof Map ? asMap(v.get("expect")) : new LinkedHashMap<>();
            List<Map<String, Object>> chain = new ArrayList<>();
            for (Object c : (List<?>) v.get("chain")) chain.add(asMap(c));
            List<Object> got = null;
            String err = null;
            try {
                got = Clc.constraintUnion(chain);
            } catch (ClcJson.CLCError e) {
                err = e.getMessage();
            }
            boolean ok;
            if (!asStr(expect.get("reason")).isEmpty()) {
                ok = err != null && Runner.canonicalReason(err).equals(asStr(expect.get("reason")));
            } else {
                List<String> want = new ArrayList<>();
                if (expect.get("union") instanceof List) for (Object x : (List<?>) expect.get("union")) want.add(asStr(x));
                List<String> have = new ArrayList<>();
                if (got != null) for (Object x : got) have.add(asStr(x));
                ok = err == null && got != null && want.equals(have);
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
