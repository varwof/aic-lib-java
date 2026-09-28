package com.varwof.clc.runner;

import com.varwof.clc.Clc;
import com.varwof.clc.ClcJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** §13.11 authorize-with-chain vectors runner (rev CLC-1.13, CLC-D). */
public final class AuthorizeChainRun {

    private AuthorizeChainRun() {}

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) { return (Map<String, Object>) o; }

    private static String asStr(Object o) { return o instanceof String ? (String) o : ""; }

    public static void main(String[] args) {
        String path = Runner.corpusPath("CLC_AUTHORIZE_CHAIN_VECTORS",
                "/capability/data/_vectors/clc-d/authorize-chain-vectors.json");
        List<Object> vectors = Runner.loadJsonArray(path);
        int pass = 0, fail = 0;
        for (Object vo : vectors) {
            Map<String, Object> v = asMap(vo);
            Map<String, Object> expect = v.get("expect") instanceof Map ? asMap(v.get("expect")) : new LinkedHashMap<>();
            List<Map<String, Object>> chain = new ArrayList<>();
            for (Object c : (List<?>) v.get("chain")) chain.add(asMap(c));
            Map<String, Object> got = Clc.authorizeWithChain(chain, asMap(v.get("request")));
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
                        + "/" + (got.get("unresolved") == null ? "[]" : ClcJson.sortKeysDump(got.get("unresolved"))));
            }
        }
        System.out.println("Total: " + vectors.size() + " | Pass: " + pass + " | Fail: " + fail);
        System.exit(fail > 0 ? 1 : 0);
    }
}