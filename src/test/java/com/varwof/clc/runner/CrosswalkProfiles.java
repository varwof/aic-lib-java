package com.varwof.clc.runner;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.varwof.clc.Clc;
import com.varwof.clc.ClcJson;

/**
 * Carrier binding profiles for the cross-walk corpus (§13.12, Appendix A).
 * Each profile maps an external ecosystem's native structure to CLC grants; the
 * mapping is a test harness, not a product feature, so it lives with the test.
 * It mirrors the Go reference in {@code register/internal/crosswalkvectors} so
 * the corpus can be run against the Java engine on the same grants.
 *
 * <p>An unknown profile is an error, never a guess.
 */
final class CrosswalkProfiles {

    private CrosswalkProfiles() {}

    static List<Map<String, Object>> map(String profile, Map<String, Object> source) {
        switch (profile) {
            case "oauth-rar->clc-v1": {
                // RFC 9396 §2: {type, actions[], params}
                String type = str(source.get("type"));
                List<Object> actions = asList(source.get("actions"));
                if (type.isEmpty() || actions == null || actions.isEmpty()) {
                    throw new IllegalArgumentException("rar: type and at least one action are required");
                }
                List<Map<String, Object>> grants = new ArrayList<>();
                for (Object action : actions) {
                    Map<String, Object> g = new LinkedHashMap<>();
                    g.put("id", type + ":" + str(action));
                    putIfPresent(g, "params", source.get("params"));
                    grants.add(g);
                }
                return grants;
            }
            case "aic-jwt-da->clc-v1": {
                // AIC-JWT §5: capability[] = {id, params?, constraints?[]}
                List<Object> caps = asList(source.get("capabilities"));
                if (caps == null) throw new IllegalArgumentException("aic-jwt-da: capabilities required");
                List<Map<String, Object>> grants = new ArrayList<>();
                for (Object c : caps) {
                    Map<String, Object> cap = asMap(c);
                    Map<String, Object> g = new LinkedHashMap<>();
                    g.put("id", str(cap.get("id")));
                    putIfPresent(g, "params", cap.get("params"));
                    putIfPresent(g, "constraints", cap.get("constraints"));
                    grants.add(g);
                }
                return grants;
            }
            case "iicp->clc-v1": {
                // IICP monotonic trace: a grant carries capabilities[] entries
                // of {id, params?, constraints?}.  The trace linkage is a
                // carrier concept the CLC relation cannot see; checkProfilePair
                // enforces it before the pair reaches the relation.
                List<Object> caps = asList(source.get("capabilities"));
                if (caps == null) throw new IllegalArgumentException("iicp: capabilities required");
                List<Map<String, Object>> grants = new ArrayList<>();
                for (Object c : caps) {
                    Map<String, Object> cap = asMap(c);
                    String cid = str(cap == null ? null : cap.get("id"));
                    if (cid.isEmpty()) throw new IllegalArgumentException("iicp: capability id is required");
                    grants.add(grant(cid, cap.get("params") instanceof Map ? asMap(cap.get("params")) : null,
                            cap.get("constraints") instanceof List ? asList(cap.get("constraints")) : null));
                }
                return grants;
            }
            case "emilia-aeg->clc-v1": {
                String cls = str(source.get("capability_class"));
                if (cls.isEmpty()) throw new IllegalArgumentException("aeg: capability_class required");
                return List.of(grant(cls, null, null));
            }
            case "ucan->clc-v1": {
                String with = str(source.get("with"));
                String can = str(source.get("can"));
                if (with.isEmpty() || can.isEmpty()) {
                    throw new IllegalArgumentException("ucan: with and can are required");
                }
                return List.of(grant(with + ":" + can, null, null));
            }
            case "delegation-chain->clc-v1": {
                // Each link narrows: the effective grant is the §7 intersection.
                List<Object> links = asList(source.get("links"));
                if (links == null || links.isEmpty()) {
                    throw new IllegalArgumentException("delegation chain: at least one link required");
                }
                List<Map<String, Object>> grantList = new ArrayList<>();
                for (Object l : links) grantList.add(asMap(l));
                try {
                    return List.of(Clc.intersect(grantList));
                } catch (ClcJson.CLCError e) {
                    throw new IllegalArgumentException(e.getMessage());
                }
            }
            case "atn-manifest->clc-v1": {
                // ATN §5.1/§9.2: {id, action, schema_digest?, bounds?}
                String id = str(source.get("id"));
                String action = str(source.get("action"));
                if (id.isEmpty() || action.isEmpty()) {
                    throw new IllegalArgumentException("atn: id and action are required");
                }
                String cid = "atn/manifest-v1:" + id + ":" + action;
                String digest = str(source.get("schema_digest"));
                if (!digest.isEmpty()) {
                    // ATN §9.1 rule 2: a differing schema.digest is a different
                    // capability; carry it as a trailing path segment so a
                    // mismatch fails closed instead of comparing equal.
                    cid += ":" + digest.replace(":", "-").replace("/", "-");
                }
                return List.of(grant(cid, asMap(source.get("bounds")), null));
            }
            case "aat-i4->clc-v1": {
                // AAT-01 §4.5 (I4): {tool, args?}
                String tool = str(source.get("tool"));
                if (tool.isEmpty()) throw new IllegalArgumentException("aat: tool is required");
                return List.of(grant("aat/toolset-v1:" + tool, asMap(source.get("args")), null));
            }
            case "aip-attenuation->clc-v1": {
                // AIP-01 §4.4: {capability, budget?}; an absent budget is no
                // bound, not a bound of zero.
                String cap = str(source.get("capability"));
                if (cap.isEmpty()) throw new IllegalArgumentException("aip: capability is required");
                Map<String, Object> params = null;
                Object budget = source.get("budget");
                if (budget != null) {
                    params = new LinkedHashMap<>();
                    params.put("budget", budget);
                }
                return List.of(grant("aip/scope-v1:" + cap, params, null));
            }
            case "aae-constraint->clc-v1": {
                // AAE-02 §2.3/§3: {action, constraints?}
                String action = str(source.get("action"));
                if (action.isEmpty()) throw new IllegalArgumentException("aae: action is required");
                return List.of(grant("aae/mandate-v1:" + action, asMap(source.get("constraints")), null));
            }
            case "aoa-scope->clc-v1": {
                // AoA-02 §6.2: {operation}; a trailing * is the carrier wildcard.
                String op = str(source.get("operation"));
                if (op.isEmpty()) throw new IllegalArgumentException("aoa: operation is required");
                return List.of(grant("aoa/scope-v1:" + op, null, null));
            }
            case "aegis-delegation->clc-v1": {
                // AEGIS AIAM-1 §2.2/§3.2: {capability, context?}. Dots become
                // path segments; non-numeric context is not a declared bound and
                // is dropped (§8.1: leave such dimensions to the carrier).
                String cap = str(source.get("capability"));
                if (cap.isEmpty()) throw new IllegalArgumentException("aegis: capability is required");
                Map<String, Object> params = null;
                Map<String, Object> ctx = asMap(source.get("context"));
                if (ctx != null) {
                    for (Map.Entry<String, Object> e : ctx.entrySet()) {
                        if (e.getValue() instanceof ClcJson.JNum) {
                            if (params == null) params = new LinkedHashMap<>();
                            params.put(e.getKey(), e.getValue());
                        }
                    }
                }
                return List.of(grant("aegis/action-v1:" + cap.replace(".", ":"), params, null));
            }
            default:
                throw new IllegalArgumentException("unknown cross-walk profile \"" + profile + "\"");
        }
    }

    /** Applies a profile and requires exactly one grant (§13.3 relation arity). */
    static Map<String, Object> mapSingleGrant(String profile, Map<String, Object> source) {
        List<Map<String, Object>> grants = map(profile, source);
        if (grants.size() != 1) {
            throw new IllegalArgumentException(
                    "profile \"" + profile + "\" must map to exactly one grant, got " + grants.size());
        }
        return grants.get(0);
    }

    /** A profile-level failure raised before the containment relation. */
    static final class ProfileException extends IllegalArgumentException {
        final String code;

        ProfileException(String code, String message) {
            super(message);
            this.code = code;
        }
    }

    /**
     * Carrier-level linkage the CLC containment relation cannot see: for
     * iicp->clc-v1 the child must name the parent grant it attenuates.
     */
    static void checkProfilePair(String profile, Map<String, Object> parentSource,
            Map<String, Object> childSource) {
        if (!"iicp->clc-v1".equals(profile)) return;
        String grantId = str(parentSource.get("grant_id"));
        String parentGrantId = str(childSource.get("parent_grant_id"));
        if (grantId.isEmpty()) {
            throw new ProfileException("linkage_mismatch", "parent grant_id is required");
        }
        if (parentGrantId.isEmpty()) {
            throw new ProfileException("linkage_mismatch", "child parent_grant_id is required");
        }
        if (!parentGrantId.equals(grantId)) {
            throw new ProfileException("linkage_mismatch",
                    "child parent_grant_id \"" + parentGrantId + "\" does not name parent grant \"" + grantId + "\"");
        }
    }

    /**
     * The §13.4.5 delegation-mode lattice pre-check for a mode-carrying carrier.
     * CLC grants carry no mode, so the binding profile decides narrowing here;
     * an unknown profile or mode is an error, never a guess.
     */
    static String modePreCheck(String profile, String parentMode, String childMode) {
        if (!"aic-jwt-da->clc-v1".equals(profile)) {
            throw new IllegalArgumentException("unknown mode-lattice profile \"" + profile + "\"");
        }
        int parentRank = modeRank(parentMode);
        int childRank = modeRank(childMode);
        if (parentRank < 0 || childRank < 0) return "narrows";
        return childRank <= parentRank ? "narrows" : "delegation_mode_not_narrower";
    }

    private static int modeRank(String mode) {
        if (mode == null) return -1;
        switch (mode) {
            case "authorized":
                return 0;
            case "representative":
                return 1;
            default:
                throw new IllegalArgumentException(
                        "unknown AIC-JWT delegation mode \"" + mode + "\"");
        }
    }

    private static Map<String, Object> grant(String id, Map<String, Object> params, List<?> constraints) {
        Map<String, Object> g = new LinkedHashMap<>();
        g.put("id", id);
        putIfPresent(g, "params", params);
        putIfPresent(g, "constraints", constraints);
        return g;
    }

    private static void putIfPresent(Map<String, Object> g, String key, Object value) {
        if (value != null) g.put(key, value);
    }

    private static String str(Object o) {
        return o instanceof String ? (String) o : "";
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return o instanceof Map ? (Map<String, Object>) o : null;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> asList(Object o) {
        return o instanceof List ? (List<Object>) o : null;
    }
}
