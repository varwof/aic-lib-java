package com.varwof.clc.runner;

import com.varwof.clc.Clc;
import com.varwof.clc.ClcJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * CLC-v1 vectors runner (Java) — reads vectors.json, mirrors the Python/TS
 * table for cross-language parity diffs, asserts verdict + canonical reason
 * (CLC-v1 §9.4) and result iterates.
 */
public final class VectorsRun {

    private VectorsRun() {}

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return (Map<String, Object>) o;
    }

    private static boolean asBool(Object o) {
        return o instanceof Boolean && (Boolean) o;
    }

    private static String asStr(Object o) {
        return o instanceof String ? (String) o : "";
    }

    private static String checkResult(Map<String, Object> expect, Map<String, Object> got) {
        if (expect.containsKey("result_params")) {
            Object want = expect.get("result_params");
            Object have = got.get("params");
            if (have == null) have = new LinkedHashMap<String, Object>();
            if (!ClcJson.sortKeysDump(want).equals(ClcJson.sortKeysDump(have))) {
                return "result_params want=" + ClcJson.sortKeysDump(want) + " got=" + ClcJson.sortKeysDump(have);
            }
        }
        if (expect.containsKey("result_constraints")) {
            List<String> want = new ArrayList<>();
            Object w = expect.get("result_constraints");
            if (w instanceof List) for (Object o : (List<Object>) w) want.add(asStr(o));
            List<String> have = new ArrayList<>();
            Object h = got.get("constraints");
            if (h instanceof List) for (Object o : (List<Object>) h) have.add(asStr(o));
            // Strict sequence: the corpus carries the §7.1 UTF-8 byte order and
            // the engine must emit it as-is (rev CLC-1.15, no pre-sort).
            if (!want.equals(have)) {
                return "result_constraints want=" + want + " got=" + have;
            }
        }
        return "";
    }

    static Map<String, Object> runVector(Map<String, Object> v) {
        Map<String, Object> r = new LinkedHashMap<>();
        String id = asStr(v.get("id"));
        String kind = asStr(v.get("kind"));
        Map<String, Object> expect = v.get("expect") instanceof Map ? asMap(v.get("expect")) : new LinkedHashMap<>();
        r.put("id", id);
        r.put("kind", kind);
        r.put("expect", asStr(expect.get("verdict")));
        r.put("note", "");
        String expReason = Runner.canonicalReason(asStr(expect.get("reason")));
        r.put("exp_reason", expReason);
        r.put("reason", "");

        if (kind.equals("entail") || kind.equals("decide")) {
            String revision = asStr(v.get("clc_revision"));
            if (!revision.isEmpty() && !Clc.revisionCompatible(revision)) {
                r.put("got", "deny");
                r.put("reason", Runner.canonicalReason("unsupported_language_revision"));
                r.put("pass", r.get("got").equals(r.get("expect")) && r.get("reason").equals(r.get("exp_reason")));
                return r;
            }
            String rawParams = asStr(v.get("raw_params"));
            if (!rawParams.isEmpty()) {
                try {
                    Clc.validateRawParams(rawParams);
                } catch (ClcJson.CLCError e) {
                    r.put("got", "deny");
                    r.put("reason", Runner.canonicalReason(e.getMessage()));
                    r.put("pass", r.get("got").equals(r.get("expect")) && r.get("reason").equals(r.get("exp_reason")));
                    return r;
                }
            }
        }

        if (kind.equals("syntax")) {
            Map<String, Object> request = v.get("request") instanceof Map ? asMap(v.get("request")) : new LinkedHashMap<>();
            try {
                Clc.validateCapabilityId(asStr(request.get("id")));
                r.put("got", "valid");
            } catch (ClcJson.CLCError e) {
                r.put("got", "invalid");
                r.put("reason", Runner.canonicalReason(e.getMessage()));
            }
            r.put("pass", r.get("got").equals(r.get("expect")) && r.get("reason").equals(r.get("exp_reason")));
        } else if (kind.equals("entail")) {
            Map<String, Object> result = Clc.entails(asMap(v.get("grant")), asMap(v.get("request")));
            r.put("got", asBool(result.get("entails")) ? "allow" : "deny");
            r.put("reason", Runner.canonicalReason(asStr(result.get("reason"))));
            r.put("pass", r.get("got").equals(r.get("expect")) && r.get("reason").equals(r.get("exp_reason")));
        } else if (kind.equals("intersect")) {
            List<Map<String, Object>> grants = new ArrayList<>();
            if (v.get("grant") != null) grants.add(asMap(v.get("grant")));
            if (v.get("others") instanceof List) {
                for (Object o : (List<Object>) v.get("others")) grants.add(asMap(o));
            }
            Map<String, Object> merged = null;
            try {
                merged = Clc.intersect(grants);
                r.put("got", "allow");
            } catch (ClcJson.CLCError e) {
                r.put("got", "deny");
                r.put("reason", Runner.canonicalReason(e.getMessage()));
            }
            String note = "";
            if (merged != null) note = checkResult(expect, merged);
            r.put("note", note);
            r.put("pass", note.isEmpty() && r.get("got").equals(r.get("expect")) && r.get("reason").equals(r.get("exp_reason")));
        } else if (kind.equals("decide")) {
            Object grant = v.get("grant");
            Map<String, Object> op = v.get("request") instanceof Map ? asMap(v.get("request")) : null;
            Map<String, Object> result;
            if (asBool(v.get("multi"))) {
                List<Map<String, Object>> grants = new ArrayList<>();
                grants.add(grant == null ? null : asMap(grant));
                if (v.get("others") instanceof List) {
                    for (Object o : (List<Object>) v.get("others")) grants.add(asMap(o));
                }
                result = Clc.authorizeSet(grants, op);
            } else {
                List<Object> others = v.get("others") instanceof List ? (List<Object>) v.get("others") : new ArrayList<>();
                if (!others.isEmpty()) {
                    List<Map<String, Object>> srcI = new ArrayList<>();
                    Map<String, Object> g0 = grant == null ? new LinkedHashMap<>() : asMap(grant);
                    srcI.add(g0);
                    for (Object o : others) srcI.add(asMap(o));
                    try {
                        grant = Clc.intersect(srcI);
                    } catch (ClcJson.CLCError e) {
                        r.put("got", "deny");
                        r.put("reason", Runner.canonicalReason(e.getMessage()));
                        r.put("pass", r.get("got").equals(r.get("expect")) && r.get("reason").equals(r.get("exp_reason")));
                        return r;
                    }
                }
                result = Clc.authorize(grant == null ? null : asMap(grant), op);
            }
            r.put("got", asStr(result.get("verdict")));
            r.put("reason", Runner.canonicalReason(asStr(result.get("reason"))));
            r.put("pass", r.get("got").equals(r.get("expect")) && r.get("reason").equals(r.get("exp_reason")));
            if (expect.containsKey("unresolved")) {
                List<String> want = new ArrayList<>();
                Object w = expect.get("unresolved");
                if (w instanceof List) for (Object o : (List<Object>) w) want.add(asStr(o));
                List<String> have = new ArrayList<>();
                Object h = result.get("unresolved");
                if (h instanceof List) for (Object o : (List<Object>) h) have.add(asStr(o));
                // Strict sequence: §8.4 orders unresolved by the §7.1 UTF-8 byte
                // collation and the engine emits it already sorted (no pre-sort).
                if (!want.equals(have)) {
                    r.put("note", "unresolved want=" + want + " got=" + have);
                    r.put("pass", false);
                }
            }
        } else {
            r.put("got", "error");
            r.put("pass", false);
        }
        return r;
    }

    public static void main(String[] args) {
        String path = Runner.corpusPath("CLC_VECTORS",
                "/capability/data/_vectors/clc-v1/vectors.json");
        List<Object> vectors = Runner.loadJsonArray(path);

        List<Map<String, Object>> results = new ArrayList<>();
        int passCount = 0, failCount = 0, reasonFailCount = 0;
        for (Object o : vectors) {
            Map<String, Object> r = runVector(asMap(o));
            results.add(r);
            if (asBool(r.get("pass"))) {
                passCount++;
            } else {
                if (!r.get("reason").equals(r.get("exp_reason"))) reasonFailCount++;
                failCount++;
            }
        }

        System.out.println(Runner.pad("ID", 20) + " " + Runner.pad("KIND", 8) + " " + Runner.pad("GOT", 12) + " "
                + Runner.pad("EXP-VERDICT", 19) + " " + Runner.pad("EXP-REASON", 22) + " " + Runner.pad("GOT-REASON", 22)
                + " " + Runner.pad("NOTE", 30) + " RESULT");
        System.out.println("-".repeat(150));
        for (Map<String, Object> r : results) {
            String status = asBool(r.get("pass")) ? "PASS" : "FAIL";
            System.out.println(Runner.pad(asStr(r.get("id")), 20) + " " + Runner.pad(asStr(r.get("kind")), 8) + " "
                    + Runner.pad(asStr(r.get("got")), 12) + " " + Runner.pad(asStr(r.get("expect")), 19) + " "
                    + Runner.pad(asStr(r.get("exp_reason")), 22) + " " + Runner.pad(asStr(r.get("reason")), 22) + " "
                    + Runner.pad(asStr(r.get("note")), 30) + " " + status);
        }
        System.out.println("-".repeat(150));
        System.out.println("Total: " + results.size() + " | Pass: " + passCount + " | Fail: " + failCount
                + " | Reason-fail: " + reasonFailCount);
        System.exit(failCount > 0 ? 1 : 0);
    }
}