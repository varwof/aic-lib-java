package com.varwof.clc.runner;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.varwof.clc.Clc;
import com.varwof.clc.ClcJson;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** CLC-1.19 scheme-declaration helper: validation, digest and the domain map. */
public final class SchemeDecl {
    private static final Set<String> KNOWN = new HashSet<>(Arrays.asList(
            "bound", "enum", "exact", "quantity", "decimal-string", "subdomain", "path-prefix"));

    private SchemeDecl() {}

    /** Returns null when the declaration is well-formed, else a reason string. */
    public static String validate(Map<String, Object> decl) {
        if (!"CLC-SCHEME-v1".equals(decl.get("@version"))) {
            return "unsupported_declaration: " + decl.get("@version");
        }
        for (String m : Arrays.asList("scheme", "declaration_id", "clc_revision")) {
            if (decl.get(m) == null || "".equals(String.valueOf(decl.get(m)))) {
                return "invalid_declaration: missing " + m;
            }
        }
        Map<String, Map<String, Object>> caps = cast(decl.get("capabilities"));
        if (caps == null || caps.isEmpty()) {
            return "invalid_declaration: no capabilities";
        }
        for (Map.Entry<String, Map<String, Object>> c : caps.entrySet()) {
            Map<String, Map<String, Object>> params = cast(c.getValue().get("params"));
            if (params == null) {
                return "invalid_declaration: " + c.getKey() + ": no params";
            }
            for (Map.Entry<String, Map<String, Object>> p : params.entrySet()) {
                String domain = (String) p.getValue().get("domain");
                if (!KNOWN.contains(domain)) {
                    return "unsupported_domain: " + c.getKey() + "." + p.getKey() + " = \"" + domain + "\"";
                }
                Object unit = p.getValue().get("unit");
                boolean hasUnit = unit != null && !"".equals(String.valueOf(unit));
                if ("quantity".equals(domain) && !hasUnit) {
                    return "invalid_declaration: " + c.getKey() + "." + p.getKey() + " is quantity without unit";
                }
                if (!"quantity".equals(domain) && hasUnit) {
                    return "invalid_declaration: " + c.getKey() + "." + p.getKey() + " has unit outside quantity";
                }
            }
        }
        if (decl.get("digest") != null) {
            String want = digestOf(decl);
            String got = String.valueOf(decl.get("digest"));
            if (!want.equals(got)) {
                return "declaration_digest_mismatch: want " + want + ", got " + got;
            }
        }
        return null;
    }

    static String digestOf(Map<String, Object> decl) {
        Map<String, Object> body = new LinkedHashMap<>(decl);
        body.remove("digest");
        String canonical = ClcJson.canonicalJson(body);
        MessageDigest md;
        try {
            md = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
        byte[] h = md.digest(canonical.getBytes(StandardCharsets.UTF_8));
        return "sha256:" + Base64.getUrlEncoder().withoutPadding().encodeToString(h);
    }

    public static Map<String, Object> domainMap(Map<String, Object> decl, String capability) {
        Map<String, Object> dm = new LinkedHashMap<>();
        Map<String, Map<String, Object>> caps = cast(decl.get("capabilities"));
        if (caps == null || caps.get(capability) == null) {
            return dm;
        }
        Map<String, Map<String, Object>> params = cast(caps.get(capability).get("params"));
        if (params == null) {
            return dm;
        }
        for (Map.Entry<String, Map<String, Object>> p : params.entrySet()) {
            Map<String, Object> spec = new LinkedHashMap<>();
            spec.put("domain", p.getValue().get("domain"));
            if (p.getValue().get("unit") != null) {
                spec.put("unit", p.getValue().get("unit"));
            }
            dm.put(p.getKey(), spec);
        }
        return dm;
    }

    public static Map<String, Object> authorize(Map<String, Object> decl, String capability,
                                                List<Map<String, Object>> grants, Map<String, Object> op) {
        return Clc.authorizeSetWithDomains(grants, op, domainMap(decl, capability));
    }

    public static Map<String, Object> contains(Map<String, Object> decl, String capability,
                                               Map<String, Object> parent, Map<String, Object> child) {
        Map<String, Object> dm = domainMap(decl, capability);
        return Clc.containsWithDomains(parent, child, dm, dm);
    }

    @SuppressWarnings("unchecked")
    private static <T> T cast(Object o) {
        return (T) o;
    }
}
