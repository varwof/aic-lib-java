package com.varwof.clc.runner;

import com.varwof.clc.Clc;
import com.varwof.clc.ClcJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** P11 property test (Java) — "composition narrows only" (CLC-v1 §7). */
public final class PropertyRun {

    private PropertyRun() {}

    private static final Set<String> NORMATIVE_CODES = Set.of(
            "unsupported_language_revision", "invalid_capability_id", "missing_capability_id",
            "unsupported_wildcard", "invalid_params_duplicate_key", "invalid_params_number",
            "invalid_params_size", "different_namespace", "literal_mismatch",
            "wildcard_requires_trailing_segment", "empty_bound_denies_class",
            "invalid_params_null", "params_missing", "undeclared_param", "not_in_enum",
            "params_exceed_grant", "no_overlap", "absent_source",
            "capability_not_authorized", "unknown_constraint");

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

    private static boolean coveredBySource(Map<String, Object> merged, Map<String, Object> src) {
        if (!asBool(Clc.entails(Map.of("id", src.get("id")), Map.of("id", merged.get("id"))).get("entails"))) {
            return false;
        }
        Object sp = src.get("params");
        if (sp == null) return true;
        for (Map.Entry<String, Object> e : ((Map<String, Object>) sp).entrySet()) {
            Object mp = merged.get("params");
            if (!(mp instanceof Map) || !((Map<String, Object>) mp).containsKey(e.getKey())) return false;
            Clc.ValueOutcome o = Clc.paramsSubset(
                    Map.of(e.getKey(), ((Map<String, Object>) mp).get(e.getKey())),
                    Map.of(e.getKey(), e.getValue()));
            if (!o.ok) return false;
        }
        if (src.get("constraints") instanceof List) {
            for (Object con : (List<Object>) src.get("constraints")) {
                if (!(merged.get("constraints") instanceof List)
                        || !((List<Object>) merged.get("constraints")).contains(con)) return false;
            }
        }
        return true;
    }

    public static void main(String[] args) {
        String path = Runner.corpusPath("CLC_PROPERTY_CASES",
                "/capability/data/_vectors/clc-v1/property-cases.json");
        java.nio.file.Path p = java.nio.file.Paths.get(path);
        if (!java.nio.file.Files.exists(p)) {
            System.out.println("property cases not found at " + path + " (set CLC_PROPERTY_CASES)");
            System.exit(0);
        }
        Map<String, Object> doc = Runner.loadJsonObject(path);
        List<Object> cases = (List<Object>) doc.get("cases");

        int orderChecked = 0, closureChecked = 0;
        List<String> failures = new ArrayList<>();

        for (Object co : cases) {
            Map<String, Object> caseM = asMap(co);
            List<Object> sources = caseM.get("sources") instanceof List ? (List<Object>) caseM.get("sources") : new ArrayList<>();
            if (sources.isEmpty()) continue;
            String caseId = asStr(caseM.get("id"));

            List<Map<String, Object>> srcList = new ArrayList<>();
            for (Object s : sources) srcList.add(new LinkedHashMap<>(asMap(s)));

            Map<String, Object> merged;
            try {
                merged = Clc.intersect(srcList);
            } catch (ClcJson.CLCError e) {
                String code = Runner.canonicalReason(e.getMessage());
                if (!NORMATIVE_CODES.contains(code)) {
                    failures.add(caseId + ": denial " + code + " is not a normative reason code");
                }
                continue;
            }

            for (int i = 0; i < srcList.size(); i++) {
                if (!coveredBySource(merged, srcList.get(i))) {
                    failures.add(caseId + " (" + asStr(caseM.get("note")) + "): result is NOT covered by source " + i
                            + " " + ClcJson.sortKeysDump(srcList.get(i)));
                }
            }

            if (merged.get("id") != null && merged.get("params") instanceof Map
                    && ((Map<?, ?>) merged.get("params")).size() > 0) {
                Map<String, Object> probe = new LinkedHashMap<>((Map<String, Object>) merged.get("params"));
                probe.put("clc_undeclared_probe", "x");
                Map<String, Object> op = new LinkedHashMap<>();
                op.put("id", merged.get("id"));
                op.put("params", probe);
                Map<String, Object> decision = Clc.authorize(merged, op);
                if (!Runner.canonicalReason(asStr(decision.get("reason"))).equals("undeclared_param")) {
                    failures.add(caseId + ": operation with an undeclared key resolved to "
                            + asStr(decision.get("reason")) + ", want undeclared_param");
                }
                closureChecked++;
            }

            if (srcList.size() > 1) {
                List<Map<String, Object>> reversed = new ArrayList<>();
                for (int i = srcList.size() - 1; i >= 0; i--) reversed.add(new LinkedHashMap<>(srcList.get(i)));
                try {
                    Map<String, Object> other = Clc.intersect(reversed);
                    List<String> keys = List.of("id", "params", "constraints");
                    Map<String, Object> a = new LinkedHashMap<>(), b = new LinkedHashMap<>();
                    for (String k : keys) {
                        a.put(k, merged.get(k));
                        b.put(k, other.get(k));
                    }
                    if (!ClcJson.sortKeysDump(a).equals(ClcJson.sortKeysDump(b))) {
                        failures.add(caseId + ": result depends on source order: "
                                + ClcJson.sortKeysDump(a) + " vs " + ClcJson.sortKeysDump(b));
                    }
                } catch (ClcJson.CLCError e) {
                    failures.add(caseId + ": reversed order denies (" + e.getMessage()
                            + ") while the original allows");
                }
                orderChecked++;
            }
        }

        for (int i = 0; i < failures.size() && i < 20; i++) {
            System.out.println("FAIL " + failures.get(i));
        }
        System.out.println("property: " + cases.size() + " cases, " + orderChecked + " order-symmetry checks, "
                + closureChecked + " closure probes, " + failures.size() + " failures");
        System.exit(failures.isEmpty() ? 0 : 1);
    }
}