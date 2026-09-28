package com.varwof.clc.runner;

import com.varwof.clc.Clc;
import com.varwof.clc.ClcJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** CLC-D containment property check (rev CLC-1.9): contains ⊇ child's ops. */
public final class ContainProperty {

    private ContainProperty() {}

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) { return (Map<String, Object>) o; }

    private static boolean asBool(Object o) { return o instanceof Boolean && (Boolean) o; }

    private static String asStr(Object o) { return o instanceof String ? (String) o : ""; }

    public static void main(String[] args) {
        String path = Runner.corpusPath("CLC_D_PROPERTY_CASES",
                "/capability/data/_vectors/clc-d/containment-property-cases.json");
        Map<String, Object> doc = Runner.loadJsonObject(path);
        List<Object> ops = doc.get("ops") instanceof List ? (List<Object>) doc.get("ops") : new ArrayList<>();
        List<Object> cases = doc.get("cases") instanceof List ? (List<Object>) doc.get("cases") : new ArrayList<>();

        int containedPairs = 0, opChecks = 0, violations = 0, raised = 0;
        for (Object co : cases) {
            Map<String, Object> c = asMap(co);
            Map<String, Object> r;
            try {
                r = Clc.contains(asMap(c.get("parent")), asMap(c.get("child")));
            } catch (ClcJson.CLCError e) {
                raised++;
                System.out.println("RAISED " + asStr(c.get("id")) + ": " + e.getMessage());
                continue;
            }
            if (asBool(r.get("contains"))) containedPairs++;
            for (Object oo : ops) {
                Map<String, Object> o = asMap(oo);
                opChecks++;
                if (!asBool(Clc.entails(asMap(c.get("child")), o).get("entails"))) continue;
                if (asBool(r.get("contains")) && !asBool(Clc.entails(asMap(c.get("parent")), o).get("entails"))) {
                    violations++;
                    if (violations <= 5) {
                        System.out.println("VIOLATION " + asStr(c.get("id")) + " parent="
                                + ClcJson.sortKeysDump(c.get("parent")) + " child="
                                + ClcJson.sortKeysDump(c.get("child")) + " op=" + ClcJson.sortKeysDump(o));
                    }
                }
            }
        }
        System.out.println("property: " + cases.size() + " cases, " + containedPairs + " contained pairs, "
                + opChecks + " op-checks, " + raised + " raises, " + violations + " violations");
        System.exit(violations > 0 || raised > 0 ? 1 : 0);
    }
}