package com.varwof.clc.runner;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.File;
import java.util.*;

/**
 * Runs the CLC-1.19 quantity/string-domain corpus against the sample scheme
 * declaration, mirroring aic-capability-demo/quantity-vectors-run.py.  Returns
 * the failure count so {@code mvn test} covers it (see {@code QuantityRunTest}).
 */
public final class QuantityRun {

    static class Expect {
        public String verdict;
        public String reason;
        public Boolean contains;
    }

    static class Vector {
        public String id;
        public String kind;
        public String capability;
        public List<Map<String, Object>> grants;
        public Map<String, Object> operation;
        public Map<String, Object> parent;
        public Map<String, Object> child;
        public Expect expect = new Expect();
    }

    static class StringVector {
        public String id;
        public String param;
        public String domain;
        public Object grant;
        public Object op;
        public Expect expect = new Expect();
    }

    private QuantityRun() {}

    public static void main(String[] args) throws Exception {
        int failures = run();
        System.exit(failures == 0 ? 0 : 1);
    }

    /** @return the number of failing vectors (0 = all pass). */
    public static int run() throws Exception {
        String declPath = Runner.corpusPath("CLC_SCHEME_DECLARATION",
                "/capability/data/std/payments-v1/clc-declaration.json");
        String vecPath = Runner.corpusPath("CLC_QUANTITY_VECTORS",
                "/capability/data/_vectors/clc-v1/quantity-vectors.json");
        String strVec = Runner.corpusPath("CLC_STRING_DOMAIN_VECTORS",
                "/capability/data/_vectors/clc-v1/string-domain-vectors.json");

        ObjectMapper om = new ObjectMapper();
        Map<String, Object> decl = om.readValue(new File(declPath), Map.class);
        String err = SchemeDecl.validate(decl);
        if (err != null) {
            System.out.println("declaration: " + err);
            return 1;
        }

        Vector[] vectors = om.readValue(new File(vecPath), Vector[].class);
        System.out.println("CLC-1.19 quantity domain");
        System.out.println("declaration: " + decl.get("declaration_id"));
        System.out.println("-".repeat(96));

        int failures = 0;
        for (Vector v : vectors) {
            if ("authorize".equals(v.kind)) {
                Map<String, Object> got = SchemeDecl.authorize(decl, v.capability, v.grants, v.operation);
                boolean ok = verdictOk(v.expect.verdict, v.expect.reason, got);
                if (!ok) failures++;
                System.out.printf("%-7s %-10s want %-32s got %-32s %s%n", v.id, v.kind,
                        want(v.expect.verdict, v.expect.reason), shown(got), ok ? "PASS" : "FAIL");
            } else if ("contains".equals(v.kind)) {
                Map<String, Object> got = SchemeDecl.contains(decl, v.capability, v.parent, v.child);
                boolean ok = containsOk(v.expect, got);
                if (!ok) failures++;
                boolean gotC = Boolean.TRUE.equals(got.get("contains"));
                String gr = (String) got.get("reason");
                System.out.printf("%-7s %-10s want %-32s got %-32s %s%n", v.id, v.kind,
                        "contains=" + Boolean.TRUE.equals(v.expect.contains) + reasonSuffix(v.expect.reason),
                        "contains=" + gotC + reasonSuffix(gr), ok ? "PASS" : "FAIL");
            }
        }

        // u-001: a declared-but-unknown domain fails closed.
        Map<String, Object> decl2 = copy(om, decl);
        transferParams(decl2).put("amount", spec("money"));
        Map<String, Object> gotU = SchemeDecl.authorize(decl2, "transfer",
                List.of(Map.of("id", "std/payments-v1:transfer", "params", Map.of("amount", "/srv/a"))),
                Map.of("id", "std/payments-v1:transfer", "params", Map.of("amount", "/srv/a/b")));
        boolean okU = "deny".equals(gotU.get("verdict")) && "unsupported_domain".equals(gotU.get("reason"));
        if (!okU) failures++;
        System.out.printf("%-7s %-10s want %-32s got %-32s %s%n", "u-001", "domain",
                "deny/unsupported_domain", gotU.get("verdict") + "/" + gotU.get("reason"), okU ? "PASS" : "FAIL");

        // String-shaped domains (shared corpus).
        StringVector[] sv = om.readValue(new File(strVec), StringVector[].class);
        for (StringVector v : sv) {
            Map<String, Object> d = copy(om, decl);
            Map<String, Object> params = transferParams(d);
            params.clear();
            params.put(v.param, spec(v.domain));
            Map<String, Object> got = SchemeDecl.authorize(d, "transfer",
                    List.of(Map.of("id", "std/payments-v1:transfer", "params", Map.of(v.param, v.grant))),
                    Map.of("id", "std/payments-v1:transfer", "params", Map.of(v.param, v.op)));
            boolean ok = verdictOk(v.expect.verdict, v.expect.reason, got);
            if (!ok) failures++;
            System.out.printf("%-7s %-10s want %-32s got %-32s %s%n", v.id, v.domain,
                    want(v.expect.verdict, v.expect.reason), shown(got), ok ? "PASS" : "FAIL");
        }

        int total = vectors.length + 1 + sv.length;
        System.out.println("-".repeat(96));
        System.out.println("Total: " + total + " | Pass: " + (total - failures) + " | Fail: " + failures);
        return failures;
    }

    private static boolean verdictOk(String wantVerdict, String wantReason, Map<String, Object> got) {
        if (!Objects.equals(wantVerdict, got.get("verdict"))) return false;
        if (wantReason == null || wantReason.isEmpty()) return true;
        String gr = (String) got.get("reason");
        return gr != null && gr.startsWith(wantReason);
    }

    private static boolean containsOk(Expect expect, Map<String, Object> got) {
        if (!Objects.equals(expect.contains, got.get("contains"))) return false;
        if (Boolean.TRUE.equals(expect.contains)) return true;
        if (expect.reason == null || expect.reason.isEmpty()) return true;
        String gr = (String) got.get("reason");
        return gr != null && gr.startsWith(expect.reason);
    }

    private static String shown(Map<String, Object> got) {
        return got.get("verdict") + reasonSuffix((String) got.get("reason"));
    }

    private static String want(String verdict, String reason) {
        return verdict + reasonSuffix(reason);
    }

    private static String reasonSuffix(String reason) {
        return reason == null || reason.isEmpty() ? "" : "/" + reason;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> copy(ObjectMapper om, Map<String, Object> decl) throws Exception {
        return om.readValue(om.writeValueAsString(decl), Map.class);
    }

    private static Map<String, Object> spec(String domain) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("domain", domain);
        return m;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> transferParams(Map<String, Object> decl) {
        Map<String, Object> caps = (Map<String, Object>) decl.get("capabilities");
        Map<String, Object> transfer = (Map<String, Object>) caps.get("transfer");
        return (Map<String, Object>) transfer.get("params");
    }
}
