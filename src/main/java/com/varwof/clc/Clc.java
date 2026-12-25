package com.varwof.clc;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * CLC-v1 Capability Language Core — Java implementation.
 *
 * Independent port of the Python reference implementation
 * (aic-capability-demo/clc_semantics.py).  Decision outputs (verdict, reason
 * code, merged intersection result) are meant to match Go/Python/TS exactly.
 */
public final class Clc {

    private Clc() {}

    public static final String VERDICT_ALLOW = "allow";
    public static final String VERDICT_DENY = "deny";
    public static final String VERDICT_ALLOW_UNRESOLVED = "allow_unresolved";

    public static final String RESERVED_SCHEME = "varwof/constraint-v1";
    public static final Set<String> KNOWN_CONSTRAINT_TYPES = Set.of("max_rows", "time", "network");
    public static final Set<String> RECOGNIZED_CONSTRAINT_IDENTITIES = new HashSet<>();

    static {
        for (String t : KNOWN_CONSTRAINT_TYPES) {
            RECOGNIZED_CONSTRAINT_IDENTITIES.add(RESERVED_SCHEME + ":" + t);
        }
    }

    public static final String CLC_REVISION = "CLC-1.20";
    public static final int MAX_PARAMS_SERIALIZED_BYTES = 512;
    public static final int MAX_PARAMS_NESTING = 32;

    private static final Pattern SCHEME_RE = Pattern.compile("[A-Za-z0-9-]+/[A-Za-z0-9-]+-v[0-9]+");

    /**
     * §7.1 collation: normalized strings compare octet by octet over their UTF-8
     * encodings, identical in every implementation.  This is deliberately NOT
     * String.compareTo, which orders UTF-16 code units and would place an astral
     * character (U+1F600, surrogate pair D83D DE00) before U+E000-U+FFFF.
     * Distinct from the §3.2.3 canonical-JSON key order, which is RFC 8785 and
     * therefore does use UTF-16 code-unit order.
     */
    public static final java.util.Comparator<Object> UTF8_ORDER = (a, b) -> {
        byte[] x = String.valueOf(a).getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] y = String.valueOf(b).getBytes(java.nio.charset.StandardCharsets.UTF_8);
        return java.util.Arrays.compareUnsigned(x, y);
    };

    // ------------------------------------------------------------------
    // Capability ID validation (§2)
    // ------------------------------------------------------------------
    public static void validateCapabilityId(String cid) {
        if (cid == null || cid.isEmpty()) {
            throw new ClcJson.MissingCapabilityID("missing_capability_id");
        }
        if (cid.equals("*")) throw new ClcJson.UnsupportedWildcard("unsupported_wildcard");
        if (cid.contains("**")) throw new ClcJson.UnsupportedWildcard("unsupported_wildcard");
        if (cid.contains("{")) throw new ClcJson.UnsupportedWildcard("unsupported_wildcard");
        if (cid.contains("}")) throw new ClcJson.UnsupportedWildcard("unsupported_wildcard");
        if (cid.contains("[")) throw new ClcJson.UnsupportedWildcard("unsupported_wildcard");
        if (cid.contains("]")) throw new ClcJson.UnsupportedWildcard("unsupported_wildcard");

        String[] parts = cid.split(":");
        for (int i = 0; i < parts.length; i++) {
            String p = parts[i];
            if (p.contains("*")) {
                if (!p.equals("*")) throw new ClcJson.UnsupportedWildcard("unsupported_wildcard");
                if (i != parts.length - 1) throw new ClcJson.UnsupportedWildcard("unsupported_wildcard");
                // §3 (clc-1.20): a trailing * needs a non-empty action before
                // it. A bare scheme:* names no class and is a forbidden shape,
                // not a namespace comparison (entail-007/-008).
                if (parts.length < 3) throw new ClcJson.UnsupportedWildcard("unsupported_wildcard");
            }
        }

        if (parts.length < 2) throw new ClcJson.InvalidCapabilityID("invalid_capability_id");
        if (!SCHEME_RE.matcher(parts[0]).matches()) throw new ClcJson.InvalidCapabilityID("invalid_capability_id");
    }

    // ------------------------------------------------------------------
    // params validation (§5.2, §6.2)
    // ------------------------------------------------------------------
    private static void rejectNonFinite(Object value) {
        if (value instanceof ClcJson.JNum) {
            double d = ((ClcJson.JNum) value).v;
            if (!Double.isFinite(d)) throw new ClcJson.InvalidParamsNumber("invalid_params_number");
        } else if (value instanceof Map) {
            for (Object v : ((Map<?, ?>) value).values()) rejectNonFinite(v);
        } else if (value instanceof List) {
            for (Object v : (List<?>) value) rejectNonFinite(v);
        }
    }

    /**
     * §6.2 step 3 (rev CLC-1.16): the I-JSON integer bound, 2^53 - 1.  A JSON
     * integer beyond it has no exact binary64 representation, so it is refused
     * fail-closed rather than rounded ([RFC7493] §2.2).
     */
    private static final long IJSON_MAX_INTEGER = 9007199254740991L;

    /**
     * The same bound on the decoded entry (§6.2 step 6), over every host numeric
     * carrier the engine accepts (§6.2 step 9).  A decoded value has already lost
     * the original token text, so what remains is judged as it arrives: an
     * integer-valued carrier whose magnitude exceeds the bound is refused, and a
     * boolean is not a carrier at all ({@link Boolean} is not a {@link Number}).
     *
     * <p>Note the asymmetry with the raw entry: a genuinely non-integer literal
     * such as {@code 4503599627370495.5} is accepted there, because step 1 fixed
     * its rounding deterministically.  Here {@code 1e300} arrives as an
     * integer-valued {@code double} and is refused — matching Go, Python and
     * TypeScript, which judge the decoded carrier the same way.
     */
    private static void rejectIJSONIntegerOverBound(Object value) {
        if (value instanceof ClcJson.JNum) {
            double d = ((ClcJson.JNum) value).v;
            if (Double.isFinite(d) && d == Math.rint(d) && Math.abs(d) > IJSON_MAX_INTEGER) {
                throw new ClcJson.InvalidParamsNumber("invalid_params_number");
            }
        } else if (value instanceof java.math.BigInteger) {
            if (((java.math.BigInteger) value).abs()
                    .compareTo(java.math.BigInteger.valueOf(IJSON_MAX_INTEGER)) > 0) {
                throw new ClcJson.InvalidParamsNumber("invalid_params_number");
            }
        } else if (value instanceof java.math.BigDecimal) {
            java.math.BigDecimal b = ((java.math.BigDecimal) value).stripTrailingZeros();
            if (b.scale() <= 0
                    && b.abs().compareTo(java.math.BigDecimal.valueOf(IJSON_MAX_INTEGER)) > 0) {
                throw new ClcJson.InvalidParamsNumber("invalid_params_number");
            }
        } else if (value instanceof Double || value instanceof Float
                || value instanceof Long || value instanceof Integer
                || value instanceof Short || value instanceof Byte) {
            if (value instanceof Double || value instanceof Float) {
                double d = ((Number) value).doubleValue();
                if (Double.isFinite(d) && d == Math.rint(d) && Math.abs(d) > IJSON_MAX_INTEGER) {
                    throw new ClcJson.InvalidParamsNumber("invalid_params_number");
                }
            } else if (Math.abs(((Number) value).longValue()) > IJSON_MAX_INTEGER) {
                throw new ClcJson.InvalidParamsNumber("invalid_params_number");
            }
        } else if (value instanceof Map) {
            for (Object v : ((Map<?, ?>) value).values()) rejectIJSONIntegerOverBound(v);
        } else if (value instanceof List) {
            for (Object item : (List<?>) value) rejectIJSONIntegerOverBound(item);
        }
    }

    private static void rejectUnpairedSurrogates(Object value) {
        if (value instanceof String) {
            String s = (String) value;
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (Character.isHighSurrogate(c) || Character.isLowSurrogate(c)) {
                    if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                        i++;
                        continue;
                    }
                    throw new ClcJson.InvalidParamsNumber(String.format("invalid_params_number: lone surrogate U+%04X", (int) c));
                }
            }
        } else if (value instanceof Map) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) value).entrySet()) {
                rejectUnpairedSurrogates(e.getKey());
                rejectUnpairedSurrogates(e.getValue());
            }
        } else if (value instanceof List) {
            for (Object item : (List<?>) value) rejectUnpairedSurrogates(item);
        }
    }

/**
     * §6.2 step 9 (rev CLC-1.16): host numeric carriers normalize to JSON number
     * semantics.  A Java host hands over {@code Long}, {@code Integer},
     * {@code Double}, {@code Float}, {@code BigInteger} or {@code BigDecimal}
     * where the engine carries its own {@link ClcJson.JNum} token.  These are all
     * the same JSON number — an encoding detail, not a distinct type — so they
     * are folded into the token before any layer runs, instead of falling into a
     * string-shaped comparison or an "unexpected type" refusal.  A
     * {@link Boolean} is not a {@link Number} and stays a boolean: §6.2 makes
     * booleans exact and never numeric.
     *
     * <p>Returns a normalized copy; the caller's structure is never mutated.
     */
    private static Object normalizeNumericCarriers(Object v) {
        if (v == null || v instanceof ClcJson.JNum || v instanceof String || v instanceof Boolean) return v;
        if (v instanceof Number) {
            Number n = (Number) v;
            return new ClcJson.JNum(n.doubleValue(), isIntegralCarrier(n));
        }
        if (v instanceof Map) {
            Map<Object, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                out.put(normalizeNumericCarriers(e.getKey()), normalizeNumericCarriers(e.getValue()));
            }
            return out;
        }
        if (v instanceof List) {
            List<Object> out = new ArrayList<>();
            for (Object item : (List<?>) v) out.add(normalizeNumericCarriers(item));
            return out;
        }
        return v;
    }

    /** Whether a host carrier denotes a JSON integer (the {@code isInt} facet). */
    private static boolean isIntegralCarrier(Number n) {
        if (n instanceof Byte || n instanceof Short || n instanceof Integer || n instanceof Long
                || n instanceof java.math.BigInteger) {
            return true;
        }
        if (n instanceof java.math.BigDecimal) {
            return ((java.math.BigDecimal) n).stripTrailingZeros().scale() <= 0;
        }
        double d = n.doubleValue();
        return Double.isFinite(d) && d == Math.rint(d);
    }

    public static void validateParams(Object params) {
          if (params == null) return;
          if (!(params instanceof Map)) {
              throw new ClcJson.InvalidParamsNumber("invalid_params_number");
          }
          // §6.2 step 9: fold host numeric carriers into the engine's own token
          // before validating, so every check below sees JSON numbers only.
          Object normalized = normalizeNumericCarriers(params);
          rejectNonFinite(normalized);
          rejectIJSONIntegerOverBound(normalized);
          rejectUnpairedSurrogates(normalized);

          if (paramsDepth(normalized, 1) > MAX_PARAMS_NESTING) throw new ClcJson.InvalidParamsSize("invalid_params_size");
          String serialized;
          try {
              serialized = ClcJson.canonicalJson(normalized);
          } catch (ClcJson.CanonicalJSONError e) {
              throw new ClcJson.InvalidParamsNumber("invalid_params_number: " + e.getMessage());
          }
          if (serialized.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > MAX_PARAMS_SERIALIZED_BYTES) {
              throw new ClcJson.InvalidParamsSize("invalid_params_size");
          }
          for (Map.Entry<String, Object> e : ((Map<String, Object>) normalized).entrySet()) {
              if (e.getValue() == null) {
                  throw new ClcJson.InvalidParamsNull("invalid_params_null: " + e.getKey());
              }
          }
      }

    private static int paramsDepth(Object v, int depth) {
        int maxDepth = depth;
        if (v instanceof Map) {
            for (Object c : ((Map<?, ?>) v).values()) maxDepth = Math.max(maxDepth, paramsDepth(c, depth + 1));
        } else if (v instanceof List) {
            for (Object c : (List<?>) v) maxDepth = Math.max(maxDepth, paramsDepth(c, depth + 1));
        }
        return maxDepth;
    }

    // ------------------------------------------------------------------
    // validate_raw_params (§6.2 step 6)
    // ------------------------------------------------------------------
    public static void validateRawParams(String raw) {
        // §6.2 step 8 (rev CLC-1.16): a leading UTF-8 BOM is not part of a JSON
        // text and MUST NOT be stripped.  Java's String.strip() uses
        // Character.isWhitespace, which excludes U+FEFF (a Cf format character),
        // so the check below would pass anyway — it is stated explicitly so no
        // future "be liberal in what you accept" trim can silently re-admit it,
        // which is exactly how ECMAScript trim() accepted a BOM-prefixed text
        // that Python and Go refuse.  Refused before parsing, and ahead of the
        // size/depth cap: the BOM outranks invalid_params_size.
        if (!raw.isEmpty() && raw.charAt(0) == '\uFEFF') {
            throw new ClcJson.InvalidParamsNumber("invalid_params_number: leading BOM");
        }
        String t = raw.strip();
        if (t.isEmpty() || !t.startsWith("{")) throw new ClcJson.InvalidParamsNumber("invalid_params_number");

        int[] scan;
        try {
            scan = ClcJson.scanRawParams(t);
        } catch (ClcJson.CanonicalJSONError e) {
            throw new ClcJson.InvalidParamsNumber("invalid_params_number");
        }
        int depth = scan[0], compactLen = scan[1];
        if (compactLen > MAX_PARAMS_SERIALIZED_BYTES || depth > MAX_PARAMS_NESTING) {
            throw new ClcJson.InvalidParamsSize("invalid_params_size");
        }

        List<String> dupKey = new ArrayList<>();
        List<String> badNumbers = new ArrayList<>();
        try {
            ClcJson.parseJson(t, dupKey, badNumbers);
        } catch (ClcJson.CLCError e) {
            throw new ClcJson.InvalidParamsNumber("invalid_params_number");
        }
        if (!dupKey.isEmpty()) throw new ClcJson.InvalidParamsDuplicateKey("invalid_params_duplicate_key: " + dupKey.get(0));
        if (!badNumbers.isEmpty()) throw new ClcJson.InvalidParamsNumber("invalid_params_number: " + badNumbers.get(0));
    }

    // ------------------------------------------------------------------
    // §9.4 canonical reason
    // ------------------------------------------------------------------
    public static String canonicalReason(String reason) {
        if (reason == null || reason.isEmpty()) return "";
        int idx = reason.indexOf(':');
        return idx == -1 ? reason : reason.substring(0, idx);
    }

    public static String namespaceOf(String capId) {
        String[] parts = capId.split(":");
        return parts.length >= 2 ? parts[0] + ":" + parts[1] : capId;
    }

    // ------------------------------------------------------------------
    // §9.3 layer 3/4 ID matching
    // ------------------------------------------------------------------
    public static MatchOutcome matchId(String grantId, String opId) { // [ok, reason]
        String[] gParts = grantId.split(":");
        String[] oParts = opId.split(":");

        if (!namespaceOf(grantId).equals(namespaceOf(opId))) {
            return new MatchOutcome(false, "different_namespace");
        }

        if (gParts.length != oParts.length) {
            if (gParts[gParts.length - 1].equals("*")) {
                if (oParts.length <= gParts.length - 1) {
                    return new MatchOutcome(false, "wildcard_requires_trailing_segment");
                }
                for (int i = 0; i < gParts.length - 1; i++) {
                    if (!gParts[i].equals(oParts[i])) return new MatchOutcome(false, "literal_mismatch");
                }
                return new MatchOutcome(true, "");
            }
            return new MatchOutcome(false, "literal_mismatch");
        }

        for (int i = 0; i < gParts.length; i++) {
            if (gParts[i].equals("*")) {
                if (i == gParts.length - 1) return new MatchOutcome(true, "");
                return new MatchOutcome(false, "literal_mismatch");
            }
            if (!gParts[i].equals(oParts[i])) return new MatchOutcome(false, "literal_mismatch");
        }
        return new MatchOutcome(true, "");
    }

    public static MatchOutcome matchIdOutcome(String grantId, String opId) {
        return matchId(grantId, opId);
    }

    public static final class MatchOutcome {
        public final boolean ok;
        public final String reason;
        public MatchOutcome(boolean ok, String reason) { this.ok = ok; this.reason = reason; }
    }

    // ------------------------------------------------------------------
    // §9.3 layer 5 empty bound
    // ------------------------------------------------------------------
    public static boolean isEmptyBound(Object v) {
        return (v instanceof List && ((List<?>) v).isEmpty())
                || (v instanceof Map && ((Map<?, ?>) v).isEmpty());
    }

    public static boolean hasEmptyBound(Map<String, Object> params) {
        for (Object v : params.values()) if (isEmptyBound(v)) return true;
        return false;
    }

    // ------------------------------------------------------------------
    // §9.3 layer 6-9 value subset
    // ------------------------------------------------------------------
    public static boolean isNumber(Object v) {
        return v instanceof ClcJson.JNum;
    }

    /**
     * A JSON number value in either representation (rev CLC-1.15): the engine's
     * own {@link ClcJson.JNum} token or a native Java {@link Number}.  The host
     * representation is an encoding detail, not semantics — every numeric type
     * is the same JSON number, and a bool is not a number.  Callers that need
     * the JNum token itself must keep using {@link #isNumber}.
     */
    private static Double jsonNumber(Object v) {
        if (v instanceof ClcJson.JNum) return ((ClcJson.JNum) v).v;
        if (v instanceof Number) return ((Number) v).doubleValue();
        return null;
    }

    public static ValueOutcome paramsSubset(Object opParams, Object grantParams) {
        if (grantParams == null || ((Map<?, ?>) grantParams).size() == 0) {
            return new ValueOutcome(true, "");
        }
        if (opParams == null) return new ValueOutcome(false, "params_missing");
        Map<String, Object> gp = (Map<String, Object>) grantParams;
        Map<String, Object> op = (Map<String, Object>) opParams;

        for (Object gv : gp.values()) {
            if (isEmptyBound(gv)) return new ValueOutcome(false, "empty_bound_denies_class");
        }
        for (Map.Entry<String, Object> e : gp.entrySet()) {
            if (e.getValue() == null) return new ValueOutcome(false, "invalid_params_null: " + e.getKey());
        }
        for (Map.Entry<String, Object> e : op.entrySet()) {
            if (e.getValue() == null) return new ValueOutcome(false, "invalid_params_null: " + e.getKey());
        }
        for (String k : gp.keySet()) {
            if (!op.containsKey(k)) return new ValueOutcome(false, "params_missing");
        }
        for (String k : op.keySet()) {
            if (!gp.containsKey(k)) return new ValueOutcome(false, "undeclared_param: " + k);
        }
        for (Map.Entry<String, Object> e : gp.entrySet()) {
            ValueOutcome o = valueSubset(op.get(e.getKey()), e.getValue());
            if (!o.ok) return o;
        }
        return new ValueOutcome(true, "");
    }

    public static ValueOutcome valueSubset(Object opVal, Object grantVal) {
        if (opVal == null) return new ValueOutcome(false, "invalid_params_null");
        if (grantVal == null) return new ValueOutcome(false, "empty_bound_denies_class");

        if (grantVal instanceof List) {
            List<?> grantList = (List<?>) grantVal;
            if (grantList.size() == 0) return new ValueOutcome(false, "empty_bound_denies_class");
            List<?> elems = opVal instanceof List ? (List<?>) opVal : List.of(opVal);
            for (Object o : elems) {
                if (!contains(grantList, o)) return new ValueOutcome(false, "not_in_enum");
            }
            return new ValueOutcome(true, "");
        }

        if (grantVal instanceof Boolean || opVal instanceof Boolean) {
            if (!(grantVal instanceof Boolean) || !(opVal instanceof Boolean)) {
                return new ValueOutcome(false, "params_exceed_grant");
            }
            if (!grantVal.equals(opVal)) return new ValueOutcome(false, "params_exceed_grant");
            return new ValueOutcome(true, "");
        }

        Double gn = jsonNumber(grantVal);
        if (gn != null) {
            Double on = jsonNumber(opVal);
            if (on == null) return new ValueOutcome(false, "params_exceed_grant");
            if (on > gn) return new ValueOutcome(false, "params_exceed_grant");
            return new ValueOutcome(true, "");
        }

        if (grantVal instanceof String) {
            if (!(opVal instanceof String) || !grantVal.equals(opVal)) return new ValueOutcome(false, "params_exceed_grant");
            return new ValueOutcome(true, "");
        }

        if (grantVal instanceof Map) {
            if (!(opVal instanceof Map)) return new ValueOutcome(false, "params_exceed_grant");
            Map<String, Object> gm = (Map<String, Object>) grantVal;
            Map<String, Object> om = (Map<String, Object>) opVal;
            if (gm.size() == 0) return new ValueOutcome(true, "");
            for (Map.Entry<String, Object> e : gm.entrySet()) {
                if (!om.containsKey(e.getKey())) return new ValueOutcome(false, "params_missing");
                ValueOutcome o = valueSubset(om.get(e.getKey()), e.getValue());
                if (!o.ok) return o;
            }
            for (String k : om.keySet()) {
                if (!gm.containsKey(k)) return new ValueOutcome(false, "undeclared_param: " + k);
            }
            return new ValueOutcome(true, "");
        }

        if (!ClcJson.eq(opVal, grantVal)) return new ValueOutcome(false, "params_exceed_grant");
        return new ValueOutcome(true, "");
    }

    private static boolean contains(List<?> list, Object o) {
        for (Object item : list) if (ClcJson.eq(item, o)) return true;
        return false;
    }

    public static final class ValueOutcome {
        public final boolean ok;
        public final String reason;
        public ValueOutcome(boolean ok, String reason) { this.ok = ok; this.reason = reason; }
    }

    // ------------------------------------------------------------------
    // §6.6 BoundMeet (rev CLC-1.15)
    // ------------------------------------------------------------------
    private static String boundFamily(Object b) {
        if (!(b instanceof Map)) return "invalid";
        Map<String, Object> m = (Map<String, Object>) b;
        if (m.containsKey("nested")) return "nested";
        if (m.containsKey("enum") || m.containsKey("min_items") || m.containsKey("max_items")) return "enum";
        if (m.containsKey("min") || m.containsKey("max") || m.containsKey("step")) return "numeric";
        return "none";
    }

    private static List<Object> canonicalEnumMembers(List<?> members) {
        Map<String, Object> seen = new LinkedHashMap<>();
        for (Object m : members) {
            String k;
            try {
                k = ClcJson.canonicalJson(m);
            } catch (Exception e) {
                k = String.valueOf(m);
            }
            if (!seen.containsKey(k)) seen.put(k, m);
        }
        List<String> sortedKeys = new ArrayList<>(seen.keySet());
        sortedKeys.sort(null);
        List<Object> out = new ArrayList<>();
        for (String k : sortedKeys) out.add(seen.get(k));
        return out;
    }

    private static boolean boundDeniesClass(Object b) {
        if (!(b instanceof Map)) return false;
        Map<String, Object> m = (Map<String, Object>) b;
        if (m.get("enum") instanceof List && ((List<?>) m.get("enum")).size() == 0) return true;
        Object nm = m.get("nested");
        if (nm instanceof Map) {
            for (Object x : ((Map<?, ?>) nm).values()) if (boundDeniesClass(x)) return true;
        }
        return false;
    }

    private static boolean boundsDenyClass(Object bounds) {
        if (!(bounds instanceof Map)) return false;
        for (Object b : ((Map<?, ?>) bounds).values()) if (boundDeniesClass(b)) return true;
        return false;
    }

    private static Object maxOf(Object a, Object b) {
        if (isNumber(a) && isNumber(b)) return ((ClcJson.JNum) a).v > ((ClcJson.JNum) b).v ? a : b;
        if (isNumber(a)) return a;
        if (isNumber(b)) return b;
        return null;
    }

    private static Object minOf(Object a, Object b) {
        if (isNumber(a) && isNumber(b)) return ((ClcJson.JNum) a).v < ((ClcJson.JNum) b).v ? a : b;
        if (isNumber(a)) return a;
        if (isNumber(b)) return b;
        return null;
    }

    private static boolean boundOptional(Object b) {
        return b instanceof Map && Boolean.TRUE.equals(((Map<String, Object>) b).get("optional"));
    }

    // rev CLC-1.15 §6.6: a cross-family Bound meet (numeric × enum, or
    // scalar × nested, either order) has no sound representation — the
    // CLC-1.14 filtered-enum result was broader than either source (it
    // accepted array requests, e.g. [3], that the numeric side fail-closes
    // at §6.5 layer 9).  Refused in either source order, before any member /
    // range / key-set math (design-notes D12).
    private static Object[] refusingMeet() {
        return new Object[]{new LinkedHashMap<String, Object>(), "invalid_params_binding"};
    }

    private static boolean isMultipleOf(Object v, Object step) {
        if (!isNumber(step)) return false;
        double s = ((ClcJson.JNum) step).v;
        if (s == 0) return false;
        double q = ((ClcJson.JNum) v).v / s;
        return q == (long) q && q * s == ((ClcJson.JNum) v).v;
    }

    private static Object[] boundMeet(Object a, Object b) { // [bound or null, reason]
        if (!(a instanceof Map) || !(b instanceof Map)) {
            return new Object[]{new LinkedHashMap<String, Object>(), "invalid_params_binding"};
        }
        Map<String, Object> am = new HashMap<>((Map<String, Object>) a);
        Map<String, Object> bm = new HashMap<>((Map<String, Object>) b);
        boolean opt = boundOptional(am) && boundOptional(bm);
        String af = boundFamily(am), bf = boundFamily(bm);
        if (af.equals("invalid") || bf.equals("invalid")) return new Object[]{new LinkedHashMap<String, Object>(), "invalid_params_binding"};
        if (af.equals("none") || bf.equals("none")) {
            Map<String, Object> src = af.equals("none") ? bm : am;
            Map<String, Object> res = new LinkedHashMap<>();
            for (Map.Entry<String, Object> e : src.entrySet()) if (!e.getKey().equals("optional")) res.put(e.getKey(), e.getValue());
            if (opt) res.put("optional", true);
            return new Object[]{res, ""};
        }
        Object[] me;
        if (af.equals("numeric") && bf.equals("numeric")) me = numericMeet(am, bm);
        else if (af.equals("enum") && bf.equals("enum")) me = enumMeet(am, bm);
        else if (af.equals("nested") && bf.equals("nested")) me = nestedMeet(am, bm);
        else if (af.equals("numeric") && bf.equals("enum")) return refusingMeet();
        else if (af.equals("enum") && bf.equals("numeric")) return refusingMeet();
        else if (af.equals("nested") || bf.equals("nested")) return refusingMeet();
        else return new Object[]{new LinkedHashMap<String, Object>(), "invalid_params_binding"};
        if (!((String) me[1]).isEmpty()) return new Object[]{new LinkedHashMap<String, Object>(), me[1]};
        Map<String, Object> res = (Map<String, Object>) me[0];
        res.remove("optional");
        if (opt) res.put("optional", true);
        return new Object[]{res, ""};
    }

    private static Object[] numericMeet(Map<String, Object> a, Map<String, Object> b) {
        Map<String, Object> res = new LinkedHashMap<>();
        Object mv = maxOf(a.get("min"), b.get("min"));
        if (mv != null) res.put("min", mv);
        mv = minOf(a.get("max"), b.get("max"));
        if (mv != null) res.put("max", mv);
        Object astep = a.get("step"), bstep = b.get("step");
        if (isNumber(astep) && isNumber(bstep)) {
            if (isMultipleOf(astep, bstep)) res.put("step", astep);
            else if (isMultipleOf(bstep, astep)) res.put("step", bstep);
            else return new Object[]{res, "invalid_params_binding"};
        } else if (isNumber(astep)) res.put("step", astep);
        else if (isNumber(bstep)) res.put("step", bstep);
        if (res.containsKey("min") && res.containsKey("max")
                && ((ClcJson.JNum) res.get("min")).v > ((ClcJson.JNum) res.get("max")).v) {
            return new Object[]{res, "no_overlap"};
        }
        return new Object[]{res, ""};
    }

    private static Object[] enumMeet(Map<String, Object> a, Map<String, Object> b) {
        Map<String, Object> res = new LinkedHashMap<>();
        Object ae = a.get("enum"), be = b.get("enum");
        if (ae instanceof List && be instanceof List) {
            List<Object> inter = new ArrayList<>();
            for (Object x : (List<?>) ae) if (contains((List<?>) be, x)) inter.add(x);
            if (inter.size() == 0) return new Object[]{res, "no_overlap"};
            res.put("enum", canonicalEnumMembers(inter));
        } else if (ae instanceof List) {
            res.put("enum", new ArrayList<>((List<?>) ae));
        } else if (be instanceof List) {
            res.put("enum", new ArrayList<>((List<?>) be));
        }
        Object mv = maxOf(a.get("min_items"), b.get("min_items"));
        if (mv != null) res.put("min_items", mv);
        mv = minOf(a.get("max_items"), b.get("max_items"));
        if (mv != null) res.put("max_items", mv);
        if (res.containsKey("min_items") && res.containsKey("max_items")
                && ((ClcJson.JNum) res.get("min_items")).v > ((ClcJson.JNum) res.get("max_items")).v) {
            return new Object[]{res, "no_overlap"};
        }
        return new Object[]{res, ""};
    }

    private static Object[] nestedMeet(Map<String, Object> a, Map<String, Object> b) {
        Object an = a.get("nested"), bn = b.get("nested");
        if (!(an instanceof Map) || !(bn instanceof Map) || ((Map<?, ?>) an).size() != ((Map<?, ?>) bn).size()) {
            return new Object[]{res(), "no_overlap"};
        }
        Map<String, Object> res = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : ((Map<String, Object>) an).entrySet()) {
            String k = e.getKey();
            if (!((Map<?, ?>) bn).containsKey(k)) return new Object[]{res(), "no_overlap"};
            Object[] m = boundMeet(e.getValue(), ((Map<String, Object>) bn).get(k));
            if (!((String) m[1]).isEmpty()) return new Object[]{res(), m[1]};
            res.put(k, m[0]);
        }
        Map<String, Object> wrap = new LinkedHashMap<>();
        wrap.put("nested", res);
        return new Object[]{wrap, ""};
    }

    private static Map<String, Object> res() {
        return new LinkedHashMap<>();
    }

    private static Map<String, Object> intersectBounds(Map<String, Object> a, Map<String, Object> b) {
        Map<String, Object> out = new LinkedHashMap<>(a);
        for (Map.Entry<String, Object> e : b.entrySet()) {
            String k = e.getKey();
            if (out.containsKey(k)) {
                Object[] m = boundMeet(out.get(k), e.getValue());
                String err = (String) m[1];
                if (!err.isEmpty()) {
                    if (err.equals("no_overlap")) throw new ClcJson.CapabilityNotAuthorized(err);
                    throw new ClcJson.InvalidParamsBinding(err);
                }
                out.put(k, m[0]);
            } else {
                out.put(k, e.getValue());
            }
        }
        return out;
    }

    // ------------------------------------------------------------------
    // §5.2 params_subset (non-declared variant — used by property runner)
    // ------------------------------------------------------------------
    public static ValueOutcome paramsSubsetDeclared(Map<String, Object> opParams, Map<String, Object> grantParams) {
        if (grantParams == null || grantParams.size() == 0) return new ValueOutcome(true, "");
        if (opParams == null) return new ValueOutcome(false, "params_missing");
        for (Object gv : grantParams.values()) {
            if (isEmptyBound(gv)) return new ValueOutcome(false, "empty_bound_denies_class");
        }
        for (Map.Entry<String, Object> e : grantParams.entrySet()) {
            if (e.getValue() == null) return new ValueOutcome(false, "invalid_params_null: " + e.getKey());
        }
        for (Map.Entry<String, Object> e : opParams.entrySet()) {
            if (e.getValue() == null) return new ValueOutcome(false, "invalid_params_null: " + e.getKey());
        }
        for (String k : grantParams.keySet()) {
            if (!opParams.containsKey(k)) return new ValueOutcome(false, "params_missing");
        }
        for (String k : opParams.keySet()) {
            if (!grantParams.containsKey(k)) return new ValueOutcome(false, "undeclared_param: " + k);
        }
        for (Map.Entry<String, Object> e : grantParams.entrySet()) {
            ValueOutcome o = valueSubset(opParams.get(e.getKey()), e.getValue());
            if (!o.ok) return o;
        }
        return new ValueOutcome(true, "");
    }

    // ------------------------------------------------------------------
    // §6.5 bound validation
    // ------------------------------------------------------------------
    public static String validateBound(Object b) {
        if (!(b instanceof Map)) return "invalid_params_binding: bound is not an object";
        boolean hasNumeric = false, hasEnum = false, hasNested = false;
        for (Map.Entry<String, Object> e : ((Map<String, Object>) b).entrySet()) {
            String k = e.getKey();
            Object v = e.getValue();
            if (k.equals("min") || k.equals("max") || k.equals("step")) hasNumeric = true;
            else if (k.equals("enum") || k.equals("min_items") || k.equals("max_items")) hasEnum = true;
            else if (k.equals("nested")) hasNested = true;
            else if (k.equals("optional")) {
                if (!(v instanceof Boolean)) return "invalid_params_binding: optional is not a boolean";
            } else {
                return "invalid_params_binding: unknown Bound member " + k;
            }
        }
        if ((hasNumeric ? 1 : 0) + (hasEnum ? 1 : 0) + (hasNested ? 1 : 0) > 1) {
            return "invalid_params_binding: mixed bound families";
        }
        for (String k : List.of("min", "max", "step")) {
            if (b instanceof Map && ((Map<?, ?>) b).containsKey(k) && !isNumber(((Map<?, ?>) b).get(k))) {
                return "invalid_params_binding: " + k + " is not a number";
            }
        }
        if (((Map<?, ?>) b).containsKey("step") && ((ClcJson.JNum) ((Map<?, ?>) b).get("step")).v <= 0) {
            return "invalid_params_binding: step must be positive";
        }
        if (((Map<?, ?>) b).containsKey("min") && ((Map<?, ?>) b).containsKey("max")
                && ((ClcJson.JNum) ((Map<?, ?>) b).get("min")).v > ((ClcJson.JNum) ((Map<?, ?>) b).get("max")).v) {
            return "invalid_params_binding: min > max";
        }
        if (((Map<?, ?>) b).containsKey("enum") && !(((Map<?, ?>) b).get("enum") instanceof List)) {
            return "invalid_params_binding: enum is not an array";
        }
        for (String k : List.of("min_items", "max_items")) {
            if (((Map<?, ?>) b).containsKey(k)) {
                Object n = ((Map<?, ?>) b).get(k);
                if (!isNumber(n) || ((ClcJson.JNum) n).v < 0 || ((ClcJson.JNum) n).v != Math.floor(((ClcJson.JNum) n).v)) {
                    return "invalid_params_binding: " + k + " is not a non-negative integer";
                }
            }
        }
        if (((Map<?, ?>) b).containsKey("min_items") && ((Map<?, ?>) b).containsKey("max_items")
                && ((ClcJson.JNum) ((Map<?, ?>) b).get("min_items")).v > ((ClcJson.JNum) ((Map<?, ?>) b).get("max_items")).v) {
            return "invalid_params_binding: min_items > max_items";
        }
        if (((Map<?, ?>) b).containsKey("nested")) {
            Object nested = ((Map<?, ?>) b).get("nested");
            if (!(nested instanceof Map)) return "invalid_params_binding: nested is not an object";
            for (Object nb : ((Map<?, ?>) nested).values()) {
                String r = validateBound(nb);
                if (!r.isEmpty()) return r;
            }
        }
        return "";
    }

    public static String validateParamBounds(Object bounds, Map<String, Object> params) {
        if (bounds == null) return "";
        try {
            validateParams(bounds);
        } catch (ClcJson.CLCError e) {
            return e.getMessage();
        }
        for (Map.Entry<String, Object> e : ((Map<String, Object>) bounds).entrySet()) {
            String k = e.getKey();
            if (k.isEmpty()) return "invalid_params_binding: empty key";
            if (params != null && params.containsKey(k)) {
                return "invalid_params_binding: " + k + " in both params and param_bounds";
            }
            String r = validateBound(e.getValue());
            if (!r.isEmpty()) return r;
        }
        return "";
    }

    // ------------------------------------------------------------------
    // bound_subset (§6.5)
    // ------------------------------------------------------------------
    public static ValueOutcome boundSubset(Object opVal, Object bound) {
        if (!(bound instanceof Map)) return new ValueOutcome(false, "invalid_params_binding");
        Map<String, Object> bm = (Map<String, Object>) bound;
        if (bm.containsKey("enum")) {
            List<?> gv = (List<?>) bm.get("enum");
            if (gv.size() == 0) return new ValueOutcome(false, "empty_bound_denies_class");
            List<?> elems = opVal instanceof List ? (List<?>) opVal : List.of(opVal);
            for (Object o : elems) if (!contains(gv, o)) return new ValueOutcome(false, "not_in_enum");
        }
        if (bm.containsKey("min_items") || bm.containsKey("max_items")) {
            int card = opVal instanceof List ? ((List<?>) opVal).size() : 1;
            if (bm.containsKey("min_items") && card < ((ClcJson.JNum) bm.get("min_items")).v) return new ValueOutcome(false, "params_cardinality");
            if (bm.containsKey("max_items") && card > ((ClcJson.JNum) bm.get("max_items")).v) return new ValueOutcome(false, "params_cardinality");
        }
        if (bm.containsKey("nested")) {
            if (!(opVal instanceof Map)) return new ValueOutcome(false, "params_exceed_grant");
            return nestedSubset((Map<String, Object>) opVal, (Map<String, Object>) bm.get("nested"));
        }
        if (bm.containsKey("min") || bm.containsKey("max") || bm.containsKey("step")) {
            if (!isNumber(opVal)) return new ValueOutcome(false, "params_exceed_grant");
            double d = ((ClcJson.JNum) opVal).v;
            if (bm.containsKey("min") && d < ((ClcJson.JNum) bm.get("min")).v) return new ValueOutcome(false, "params_out_of_range");
            if (bm.containsKey("max") && d > ((ClcJson.JNum) bm.get("max")).v) return new ValueOutcome(false, "params_out_of_range");
            if (bm.containsKey("step") && !isMultipleOf(opVal, bm.get("step"))) return new ValueOutcome(false, "params_not_multiple");
        }
        return new ValueOutcome(true, "");
    }

    private static ValueOutcome nestedSubset(Map<String, Object> op, Map<String, Object> nested) {
        for (Map.Entry<String, Object> e : nested.entrySet()) {
            String k = e.getKey();
            Object b = e.getValue();
            if (!op.containsKey(k)) {
                if (boundOptional(b)) continue;
                return new ValueOutcome(false, "params_missing");
            }
            ValueOutcome o = boundSubset(op.get(k), b);
            if (!o.ok) return o;
        }
        for (String k : op.keySet()) {
            if (!nested.containsKey(k)) return new ValueOutcome(false, "undeclared_param: " + k);
        }
        return new ValueOutcome(true, "");
    }

    // ------------------------------------------------------------------
    // message-level: materialize defaults / declared entailment
    // ------------------------------------------------------------------
    public static Map<String, Object> materializeDefaults(Map<String, Object> grant, Map<String, Object> op, Object defaults) {
        if (defaults == null) return op;
        Set<String> declared = new HashSet<>();
        Object gp = grant.get("params");
        Object gb = grant.get("param_bounds");
        if (gp instanceof Map) declared.addAll(((Map<String, Object>) gp).keySet());
        if (gb instanceof Map) declared.addAll(((Map<String, Object>) gb).keySet());
        Map<String, Object> params = new LinkedHashMap<>();
        Object opParams = op.get("params");
        if (opParams instanceof Map) params.putAll((Map<String, Object>) opParams);
        boolean injected = false;
        for (Map.Entry<String, Object> e : ((Map<String, Object>) defaults).entrySet()) {
            String k = e.getKey();
            if (!declared.contains(k)) continue;
            if (!params.containsKey(k)) {
                params.put(k, e.getValue());
                injected = true;
            }
        }
        if (!injected) return op;
        Map<String, Object> out = new LinkedHashMap<>(op);
        out.put("params", params);
        return out;
    }

    private static ValueOutcome entailsDeclared(Object opParams, Map<String, Object> grantParams, Map<String, Object> grantBounds) {
        for (Object gv : grantParams.values()) {
            if (isEmptyBound(gv)) return new ValueOutcome(false, "empty_bound_denies_class");
        }
        for (Map.Entry<String, Object> e : grantParams.entrySet()) {
            if (e.getValue() == null) return new ValueOutcome(false, "invalid_params_null: " + e.getKey());
        }
        if (opParams != null) {
            for (Map.Entry<String, Object> e : ((Map<String, Object>) opParams).entrySet()) {
                if (e.getValue() == null) return new ValueOutcome(false, "invalid_params_null: " + e.getKey());
            }
        }
        Set<String> declared = new HashSet<>(grantParams.keySet());
        declared.addAll(grantBounds.keySet());
        for (String k : grantParams.keySet()) {
            if (opParams == null || !((Map<String, Object>) opParams).containsKey(k)) return new ValueOutcome(false, "params_missing");
        }
        for (Map.Entry<String, Object> e : grantBounds.entrySet()) {
            if (boundOptional(e.getValue())) continue;
            if (opParams == null || !((Map<String, Object>) opParams).containsKey(e.getKey())) return new ValueOutcome(false, "params_missing");
        }
        if (opParams != null) {
            for (String k : ((Map<String, Object>) opParams).keySet()) {
                if (!declared.contains(k)) return new ValueOutcome(false, "undeclared_param: " + k);
            }
        }
        for (Map.Entry<String, Object> e : grantParams.entrySet()) {
            ValueOutcome o = valueSubset(((Map<String, Object>) opParams).get(e.getKey()), e.getValue());
            if (!o.ok) return o;
        }
        for (Map.Entry<String, Object> e : grantBounds.entrySet()) {
            if (opParams == null || !((Map<String, Object>) opParams).containsKey(e.getKey())) continue;
            ValueOutcome o = boundSubset(((Map<String, Object>) opParams).get(e.getKey()), e.getValue());
            if (!o.ok) return o;
        }
        return new ValueOutcome(true, "");
    }

    // ------------------------------------------------------------------
    // §5.3 entails
    // ------------------------------------------------------------------
    public static Map<String, Object> entails(Map<String, Object> grant, Map<String, Object> op) {
        try {
            validateCapabilityId((String) grant.get("id"));
        } catch (ClcJson.CLCError e) {
            return decisionEntails(false, e.getMessage());
        }
        try {
            validateCapabilityId((String) op.get("id"));
        } catch (ClcJson.CLCError e) {
            return decisionEntails(false, e.getMessage());
        }

        String gScheme = ((String) grant.get("id")).split(":")[0];
        String oScheme = ((String) op.get("id")).split(":")[0];
        if (!gScheme.equals(oScheme)) {
            return decisionEntails(false, "different_namespace");
        }

        MatchOutcome m = matchIdOutcome((String) grant.get("id"), (String) op.get("id"));
        if (!m.ok) return decisionEntails(false, m.reason);

        Object gp = grant.get("params");
        Object gb = grant.get("param_bounds");
        boolean hasParams = gp instanceof Map && ((Map<?, ?>) gp).size() > 0;
        boolean hasBounds = gb instanceof Map && ((Map<?, ?>) gb).size() > 0;
        if (!hasParams && !hasBounds) {
            Map<String, Object> r = decisionEntails(true, "");
            return r;
        }

        String r = validateParamBounds(gb, (Map<String, Object>) gp);
        if (!r.isEmpty()) return decisionEntails(false, r);

        if (hasParams) {
            try {
                validateParams(gp);
            } catch (ClcJson.CLCError e) {
                return decisionEntails(false, e.getMessage());
            }
        }
        if (op.get("params") != null) {
            try {
                validateParams(op.get("params"));
            } catch (ClcJson.CLCError e) {
                return decisionEntails(false, e.getMessage());
            }
        }

        ValueOutcome o = entailsDeclared(op.get("params"), (Map<String, Object>) (gp instanceof Map ? gp : Map.of()),
                (Map<String, Object>) (gb instanceof Map ? gb : Map.of()));
        if (!o.ok) return decisionEntails(false, o.reason);

        Map<String, Object> result = decisionEntails(true, "");
        return result;
    }

    private static Map<String, Object> decisionEntails(boolean entails, String reason) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("entails", entails);
        if (reason != null && !reason.isEmpty()) m.put("reason", reason);
        return m;
    }

    // ------------------------------------------------------------------
    // intersect_value
    // ------------------------------------------------------------------
    public static ObjectValue intersectValue(Object a, Object b) {
        boolean aBool = a instanceof Boolean, bBool = b instanceof Boolean;
        if (aBool != bBool) return new ObjectValue(null, "no_overlap");
        if (aBool && bBool) {
            if (a.equals(b)) return new ObjectValue(a, "");
            return new ObjectValue(null, "no_overlap");
        }
        if (a instanceof ClcJson.JNum && b instanceof ClcJson.JNum) {
            double da = ((ClcJson.JNum) a).v, db = ((ClcJson.JNum) b).v;
            return new ObjectValue(normalizeIntShape(da <= db ? a : b), "");
        }
        if (a instanceof List && b instanceof List) {
            List<Object> result = new ArrayList<>();
            for (Object x : (List<?>) a) if (contains((List<?>) b, x)) result.add(normalizeIntShape(x));
            if (result.size() == 0) return new ObjectValue(null, "no_overlap");
            return new ObjectValue(result, "");
        }
        if (a instanceof Map && b instanceof Map) {
            if (!((Map<?, ?>) a).keySet().equals(((Map<?, ?>) b).keySet())) return new ObjectValue(null, "no_overlap");
            Map<String, Object> result = new LinkedHashMap<>();
            for (Object k : ((Map<?, ?>) a).keySet()) {
                ObjectValue o = intersectValue(((Map<?, ?>) a).get(k), ((Map<?, ?>) b).get(k));
                if (!o.err.isEmpty()) return new ObjectValue(null, o.err);
                result.put((String) k, o.value);
            }
            if (result.size() == 0) return new ObjectValue(null, "no_overlap");
            return new ObjectValue(result, "");
        }
        if (ClcJson.eq(a, b)) return new ObjectValue(a, "");
        return new ObjectValue(null, "no_overlap");
    }

    public static final class ObjectValue {
        public final Object value;
        public final String err;
        public ObjectValue(Object value, String err) { this.value = value; this.err = err; }
    }

    // §2.4 / cross-type audit 2026-09-25: 1 and 1.0 are one IEEE-754 value;
    // an intersection member must keep the integer shape ([1], not [1.0]) so
    // result_params bytes match Go/Python/TS (rev CLC-1.15).
    private static Object normalizeIntShape(Object o) {
        if (o instanceof ClcJson.JNum) {
            ClcJson.JNum n = (ClcJson.JNum) o;
            if (n.v == Math.floor(n.v) && Double.isFinite(n.v)) return new ClcJson.JNum(n.v, true);
        }
        return o;
    }

    // ------------------------------------------------------------------
    // §6 intersect
    // ------------------------------------------------------------------
    public static Map<String, Object> intersect(List<Map<String, Object>> grants) {
        if (grants.isEmpty()) throw new ClcJson.CapabilityNotAuthorized("absent_source");

        for (Map<String, Object> g : grants) {
            Object p = g.get("params");
            if (p instanceof Map && hasEmptyBound((Map<String, Object>) p)) {
                throw new ClcJson.CapabilityNotAuthorized("empty_bound_denies_class");
            }
        }
        for (Map<String, Object> g : grants) {
            if (boundsDenyClass(g.get("param_bounds"))) {
                throw new ClcJson.CapabilityNotAuthorized("empty_bound_denies_class");
            }
        }

        Set<String> paramsKeys = new HashSet<>(), boundsKeys = new HashSet<>();
        for (Map<String, Object> g : grants) {
            if (g.get("params") instanceof Map) paramsKeys.addAll(((Map<String, Object>) g.get("params")).keySet());
            if (g.get("param_bounds") instanceof Map) boundsKeys.addAll(((Map<String, Object>) g.get("param_bounds")).keySet());
        }
        // Intersection must be clean.
        for (String k : paramsKeys) if (boundsKeys.contains(k)) throw new ClcJson.InvalidParamsBinding("invalid_params_binding");

        Map<String, Object> result = new LinkedHashMap<>(grants.get(0));

        for (int gi = 1; gi < grants.size(); gi++) {
            Map<String, Object> g = grants.get(gi);
            // §7 rule 2: the result must be covered by every source, so the
            // narrower identifier wins (params-free entailment comparison).
            if (!result.get("id").equals(g.get("id"))) {
                if (entailsBroadchecks(result.get("id"), g.get("id"))) {
                    result.put("id", g.get("id")); // g is narrower
                } else if (!entailsBroadchecks(g.get("id"), result.get("id"))) {
                    throw new ClcJson.CapabilityNotAuthorized("no_overlap");
                }
            }

            Object rp = result.get("params");
            Object gp2 = g.get("params");
            if (rp != null && gp2 != null) {
                Map<String, Object> intersected = new LinkedHashMap<>();
                for (Map.Entry<String, Object> e : ((Map<String, Object>) rp).entrySet()) {
                    String k = e.getKey();
                    if (((Map<String, Object>) gp2).containsKey(k)) {
                        ObjectValue ov = intersectValue(e.getValue(), ((Map<String, Object>) gp2).get(k));
                        if (!ov.err.isEmpty()) throw new ClcJson.CapabilityNotAuthorized(ov.err);
                        intersected.put(k, ov.value);
                    } else {
                        intersected.put(k, e.getValue());
                    }
                }
                for (Map.Entry<String, Object> e : ((Map<String, Object>) gp2).entrySet()) {
                    if (!((Map<String, Object>) rp).containsKey(e.getKey())) {
                        intersected.put(e.getKey(), e.getValue());
                    }
                }
                result.put("params", intersected);
            } else if (gp2 == null) {
                // g declares no constraint: keep accumulated params
            } else {
                result.put("params", gp2);
            }

            Object rb = result.get("param_bounds");
            Object gb2 = g.get("param_bounds");
            Map<String, Object> rbMap = rb instanceof Map ? (Map<String, Object>) rb : Map.of();
            Map<String, Object> gbMap = gb2 instanceof Map ? (Map<String, Object>) gb2 : Map.of();
            if (!rbMap.isEmpty() && !gbMap.isEmpty()) {
                result.put("param_bounds", intersectBounds(rbMap, gbMap));
            } else if (!gbMap.isEmpty()) {
                result.put("param_bounds", new LinkedHashMap<>(gbMap));
            }

            List<Object> resultConstraints = new ArrayList<>();
            if (result.get("constraints") instanceof List) resultConstraints.addAll((List<?>) result.get("constraints"));
            List<Object> gConstraints = g.get("constraints") instanceof List ? (List<Object>) g.get("constraints") : new ArrayList<>();
            Set<Object> union = new LinkedHashSet<>(resultConstraints);
            union.addAll(gConstraints);
            result.put("constraints", new ArrayList<>(union));
        }
        return result;
    }

    private static Map<String, Object> commonNarrow(Map<String, Object> result, Map<String, Object> g) {
        return result;
    }

    private static boolean entailsBroadchecks(Object resultId, Object gId) {
        Map<String, Object> r = entails(Map.of("id", resultId), Map.of("id", gId));
        return r.get("entails") instanceof Boolean && (Boolean) r.get("entails");
    }

    // ------------------------------------------------------------------
    // Constraints (§8.1)
    // ------------------------------------------------------------------
    private static final Pattern TIME_OF_DAY_RE = Pattern.compile("^([01]?[0-9]|2[0-3]):([0-5][0-9])(:([0-5][0-9]))?$");
    private static final Pattern IPV4_CIDR_RE = Pattern.compile("^([0-9]{1,3}\\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$");
    private static final Pattern IPV6_SHAPE_RE = Pattern.compile("^[0-9a-fA-F:]+$");
    private static final int MAX_TIME_WINDOWS = 32;
    private static final int MAX_CIDR_LIST = 32;

    public static void validateConstraint(String c) {
        String[] parts = c.split(":");
        if (parts.length < 2 || !RECOGNIZED_CONSTRAINT_IDENTITIES.contains(parts[0] + ":" + parts[1])) {
            throw new ClcJson.UnknownConstraint("unknown_constraint");
        }
        String constraintType = parts[1];

        if (constraintType.equals("max_rows")) {
            if (parts.length != 3 || !isStrictJsonInteger(parts[2])) {
                throw new ClcJson.InvalidConstraint("invalid_constraint: " + c);
            }
            // The constraint operand is not exempt from the I-JSON bound (§8.1
            // max_rows × key-closure reconciliation, rev CLC-1.16): an integer
            // magnitude above 2^53-1 has no exact binary64 representation, so
            // binding it would round the ceiling and decide "op <= grant" on a
            // value the signer never wrote.  Refused as invalid_constraint.
            if (ClcJson.exceedsIJSONIntegerBound(parts[2])) {
                throw new ClcJson.InvalidConstraint("invalid_constraint: " + c);
            }
        } else if (constraintType.equals("time")) {
            String joined = constraintParams(c);
            if (!joined.startsWith("window:") || !validTimeWindowJson(joined.substring("window:".length()))) {
                throw new ClcJson.InvalidConstraint("invalid_constraint: " + c);
            }
        } else if (constraintType.equals("network")) {
            String joined = constraintParams(c);
            if (!joined.startsWith("cidr:") || !validCidrListJson(joined.substring("cidr:".length()))) {
                throw new ClcJson.InvalidConstraint("invalid_constraint: " + c);
            }
        }
    }

    private static String constraintParams(String c) {
        String[] parts = c.split(":");
        if (parts.length < 3) return "";
        return String.join(":", java.util.Arrays.copyOfRange(parts, 2, parts.length));
    }

    private static boolean isStrictJsonInteger(String s) {
        if (s == null || s.isEmpty()) return false;
        if (s.length() > 1 && s.charAt(0) == '0') return false;
        for (char ch : s.toCharArray()) if (!(ch >= '0' && ch <= '9')) return false;
        return true;
    }

    private static int[] parseHms(String t) {
        java.util.regex.Matcher m = TIME_OF_DAY_RE.matcher(t);
        if (!m.matches()) throw new IllegalArgumentException("unmatched time-of-day " + t);
        int h = Integer.parseInt(m.group(1));
        int minute = Integer.parseInt(m.group(2));
        int sec = m.group(4) != null ? Integer.parseInt(m.group(4)) : 0;
        return new int[]{h, minute, sec};
    }

    private static int secondsOfDay(String t) {
        int[] ht = parseHms(t);
        return ht[0] * 3600 + ht[1] * 60 + ht[2];
    }

    private static boolean validTimeWindowJson(String raw) {
        Object segments;
        try {
            segments = ClcJson.parseJson(raw, new ArrayList<>(), new ArrayList<>());
        } catch (ClcJson.CLCError e) {
            return false;
        }
        if (!(segments instanceof List) || ((List<?>) segments).isEmpty() || ((List<?>) segments).size() > MAX_TIME_WINDOWS) return false;
        int prevEnd = -1;
        for (Object s : ((List<?>) segments)) {
            if (!(s instanceof Map)) return false;
            Map<String, Object> m = (Map<String, Object>) s;
            if (!m.keySet().equals(Set.of("start", "end"))) return false;
            Object start = m.get("start"), end = m.get("end");
            if (!(start instanceof String) || !(end instanceof String)) return false;
            if (!TIME_OF_DAY_RE.matcher((String) start).matches() || !TIME_OF_DAY_RE.matcher((String) end).matches()) return false;
            int startSod = secondsOfDay((String) start);
            int endSod = secondsOfDay((String) end);
            if (end.equals("00:00")) endSod = 86400;
            if (startSod >= endSod) return false;
            if (start.equals("00:00") && end.equals("00:00")) return false;
            if (prevEnd >= 0 && startSod < prevEnd) return false;
            prevEnd = endSod;
        }
        return true;
    }

    private static boolean validIpv4Octets(String ip) {
        try {
            for (String p : ip.split("\\.")) {
                int v = Integer.parseInt(p);
                if (v < 0 || v > 255) return false;
            }
            return true;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static boolean validCidrString(String s) {
        int slash = s.lastIndexOf('/');
        if (slash <= 0 || slash == s.length() - 1) return false;
        String ipPart = s.substring(0, slash), prefix = s.substring(slash + 1);
        if (!isStrictJsonInteger(prefix)) return false;
        int mask;
        try {
            mask = Integer.parseInt(prefix);
        } catch (NumberFormatException e) {
            return false;
        }
        if (mask < 0 || mask > 128) return false;
        if (ipPart.contains(":")) {
            if (mask > 128) return false;
            boolean ok = IPV6_SHAPE_RE.matcher(ipPart).matches() && !(ipPart.endsWith(":") && !ipPart.endsWith("::"));
            return ok;
        }
        if (mask > 32) return false;
        return IPV4_CIDR_RE.matcher(s).matches() && validIpv4Octets(ipPart);
    }

    private static boolean validCidrListJson(String raw) {
        Object cidrList;
        try {
            cidrList = ClcJson.parseJson(raw, new ArrayList<>(), new ArrayList<>());
        } catch (ClcJson.CLCError e) {
            return false;
        }
        if (!(cidrList instanceof List) || ((List<?>) cidrList).isEmpty() || ((List<?>) cidrList).size() > MAX_CIDR_LIST) return false;
        for (Object e : ((List<?>) cidrList)) {
            if (!(e instanceof String) || !validCidrString((String) e)) return false;
        }
        return true;
    }

    public static String checkConstraint(String c, Map<String, Object> op) {
        String[] parts = c.split(":");
        if (parts.length < 3) return null;
        if (!RECOGNIZED_CONSTRAINT_IDENTITIES.contains(parts[0] + ":" + parts[1])) return null;

        String constraintType = parts[1];
        if (constraintType.equals("max_rows")) {
            if (parts.length != 3 || !isStrictJsonInteger(parts[2])) return null;
            int maxVal;
            try {
                maxVal = Integer.parseInt(parts[2]);
            } catch (NumberFormatException e) {
                return "max_rows:violated";
            }
            Object params = op.get("params");
            Map<String, Object> pm = params instanceof Map ? (Map<String, Object>) params : Map.of();
            if (!pm.containsKey("max_rows")) return "max_rows:violated";
            Double dn = jsonNumber(pm.get("max_rows"));
            if (dn == null) return "max_rows:violated";
            double d = dn;
            if (!Double.isFinite(d) || d != Math.floor(d)) return "max_rows:violated";
            if (d < 0) return "max_rows:violated";
            if (d > maxVal) return "max_rows:violated";
        }
        return null;
    }

    private static boolean coreEvaluatesConstraint(String c) {
        String[] parts = c.split(":");
        if (parts.length < 2) return false;
        return parts[0].equals(RESERVED_SCHEME) && parts[1].equals("max_rows");
    }

    // ------------------------------------------------------------------
    // validate_time_helpers for resolve (§8.5)
    // ------------------------------------------------------------------
    private static final Pattern RFC3339_RE = Pattern.compile("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d+)?(Z|[+-]\\d{2}:\\d{2})$");

    private static OffsetDateTime validNow(String now) {
        if (now == null || !RFC3339_RE.matcher(now).matches()) return null;
        try {
            String s = now.replace("Z", "+00:00");
            OffsetDateTime dt = OffsetDateTime.parse(s);
            if (dt.getOffset() == null) return null;
            return dt.withOffsetSameInstant(java.time.ZoneOffset.UTC);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static Boolean evalCoreTimeWindow(String c, OffsetDateTime now) {
        try {
            validateConstraint(c);
        } catch (ClcJson.CLCError e) {
            return null;
        }
        String[] parts = c.split(":");
        if (parts.length < 2 || !(parts[0] + ":" + parts[1]).equals(RESERVED_SCHEME + ":time")) return null;
        String joined = constraintParams(c);
        if (!joined.startsWith("window:")) return null;
        Object segments = ClcJson.parseJson(joined.substring("window:".length()), new ArrayList<>(), new ArrayList<>());
        int sod = now.getHour() * 3600 + now.getMinute() * 60 + now.getSecond();
        for (Object seg : (List<?>) segments) {
            Map<String, Object> m = (Map<String, Object>) seg;
            int start = secondsOfDay((String) m.get("start"));
            int end = secondsOfDay((String) m.get("end"));
            if (m.get("end").equals("00:00")) end = 86400;
            if (start <= sod && sod < end) return true;
        }
        return false;
    }

    private static String violatedReason(String c) {
        String[] parts = c.split(":");
        if (parts.length >= 2 && !parts[1].isEmpty()) return parts[1] + ":violated";
        return "violated";
    }

    private static String stricterStatus(String a, String b) {
        int rankA = rank(a), rankB = rank(b);
        return rankB > rankA ? b : a;
    }

    private static int rank(String s) {
        switch (s) {
            case "violated": return 2;
            case "satisfied": return 1;
            default: return 0;
        }
    }

    /** §8.5 consumer-clock resolution (rev CLC-1.11). */
    public static Map<String, Object> resolve(Map<String, Object> decision, List<Map<String, Object>> resolutions, String now) {
        if (resolutions == null) resolutions = new ArrayList<>();
        if (VERDICT_DENY.equals(decision.get("verdict")) || VERDICT_ALLOW.equals(decision.get("verdict"))) {
            return new LinkedHashMap<>(decision);
        }
        if (!VERDICT_ALLOW_UNRESOLVED.equals(decision.get("verdict"))) {
            Map<String, Object> r = deny("invalid_resolution");
            return r;
        }

        for (Map<String, Object> r : resolutions) {
            if (!(r instanceof Map) || r.get("constraint") == null
                    || "".equals(r.get("constraint")) || !VALID_RESOLUTION_STATUSES.contains(r.get("status"))) {
                return deny("invalid_resolution");
            }
        }
        OffsetDateTime nowDt = null;
        if (now != null) {
            nowDt = validNow(now);
            if (nowDt == null) {
                Map<String, Object> r = deny("invalid_timestamp");
                return r;
            }
        }

        Set<Object> obligations = new java.util.TreeSet<>(UTF8_ORDER);
        if (decision.get("unresolved") instanceof List) obligations.addAll((List<?>) decision.get("unresolved"));
        List<Object> remainder = new ArrayList<>();
        for (Object o : obligations) {
            String os = (String) o;
            String status = "unknown";
            for (Map<String, Object> r : resolutions) {
                if (r.get("constraint").equals(os)) {
                    status = stricterStatus(status, (String) r.get("status"));
                }
            }
            if (nowDt != null) {
                Boolean clock = evalCoreTimeWindow(os, nowDt);
                if (clock != null) {
                    status = stricterStatus(status, clock ? "satisfied" : "violated");
                }
            }
            if (status.equals("violated")) {
                Map<String, Object> r = deny(violatedReason(os));
                return r;
            }
            if (!status.equals("satisfied")) remainder.add(o);
        }

        if (remainder.isEmpty()) {
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("verdict", VERDICT_ALLOW);
            return r;
        }
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("verdict", VERDICT_ALLOW_UNRESOLVED);
        r.put("unresolved", remainder);
        return r;
    }

    private static Map<String, Object> deny(String reason) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("verdict", VERDICT_DENY);
        if (reason != null) m.put("reason", reason);
        return m;
    }

    public static final Set<String> VALID_RESOLUTION_STATUSES = Set.of("satisfied", "violated", "unknown");

    // ------------------------------------------------------------------
    // §8 / §9.3 decision functions
    // ------------------------------------------------------------------
    public static Map<String, Object> authorize(Map<String, Object> grant, Map<String, Object> op) {
        List<Map<String, Object>> grants = new ArrayList<>();
        if (grant != null) grants.add(grant);
        return authorizeSet(grants, op);
    }

    public static Map<String, Object> authorizeJsonText(List<Map<String, Object>> grants, String opId, String rawParams) {
        // §9 (clc-1.20) order: the grant-side pre-check resolves first, then
        // the §6.2 boundary checks on the received text, then step 1's
        // operation-identifier validation.
        boolean anyId = false;
        for (Map<String, Object> g : grants) {
            if (g != null && g.get("id") != null && !String.valueOf(g.get("id")).isEmpty()) { anyId = true; break; }
        }
        if (!anyId) return deny("capability_not_authorized");
        Object params = null;
        if (rawParams != null && !rawParams.isEmpty()) {
            try {
                validateRawParams(rawParams);
            } catch (ClcJson.CLCError exc) {
                Map<String, Object> r = deny(exc.getMessage());
                return r;
            }
            try {
                params = ClcJson.parseJson(rawParams, new ArrayList<>(), new ArrayList<>());
            } catch (ClcJson.CLCError e) {
                Map<String, Object> r = deny("invalid_params_number");
                return r;
            }
        }
        Map<String, Object> op = new LinkedHashMap<>();
        op.put("id", opId);
        if (params != null) op.put("params", params);
        return authorizeSet(grants, op);
    }

    public static Map<String, Object> authorizeSet(List<Map<String, Object>> grants, Map<String, Object> op) {
        boolean anyId = false;
        for (Map<String, Object> g : grants) {
            if (g != null && g.get("id") != null && !String.valueOf(g.get("id")).isEmpty()) { anyId = true; break; }
        }
        if (!anyId) return deny("capability_not_authorized");

        if (op == null) return deny("missing_capability_id");
        if (op.get("id") == null || String.valueOf(op.get("id")).isEmpty()) return deny("missing_capability_id");

        try {
            validateCapabilityId((String) op.get("id"));
        } catch (ClcJson.CLCError e) {
            return deny(e.getMessage());
        }
        try {
            validateParams(op.get("params"));
        } catch (ClcJson.CLCError e) {
            return deny(e.getMessage());
        }

        List<Object> unresolved = new ArrayList<>();
        String denyReasonFirst = "";
        boolean anyAllowed = false;
        for (Map<String, Object> g : grants) {
            if (g == null || g.get("id") == null || String.valueOf(g.get("id")).isEmpty()) continue;
            Map<String, Object> result = entails(g, op);
            if (!(result.get("entails") instanceof Boolean) || !(Boolean) result.get("entails")) {
                String reason = (String) result.get("reason");
                if (isParamsLevelReason(reason) && denyReasonFirst.isEmpty()) denyReasonFirst = reason;
                continue;
            }

            boolean failed = false;
            List<Object> pg = new ArrayList<>();
            List<Object> constraints = g.get("constraints") instanceof List ? (List<Object>) g.get("constraints") : new ArrayList<>();
            for (Object c : constraints) {
                String cs = (String) c;
                try {
                    validateConstraint(cs);
                } catch (ClcJson.CLCError e) {
                    failed = true;
                    if (denyReasonFirst.isEmpty()) denyReasonFirst = e.getMessage();
                    break;
                }
                String violation = checkConstraint(cs, op);
                if (violation != null) {
                    failed = true;
                    if (denyReasonFirst.isEmpty()) denyReasonFirst = violation;
                    break;
                }
                if (!coreEvaluatesConstraint(cs)) pg.add(c);
            }
            if (failed) continue;

            anyAllowed = true;
            unresolved.addAll(pg);
        }

        if (!anyAllowed) {
            if (!denyReasonFirst.isEmpty()) return deny(denyReasonFirst);
            return deny("capability_not_authorized");
        }
        List<Object> uniq = new ArrayList<>(new java.util.TreeSet<>(UTF8_ORDER));
        uniq.addAll(unresolved);
        if (!uniq.isEmpty()) {
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("verdict", VERDICT_ALLOW_UNRESOLVED);
            r.put("unresolved", uniq);
            return r;
        }
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("verdict", VERDICT_ALLOW);
        return r;
    }

    private static boolean isParamsLevelReason(String reason) {
        if (reason == null) return false;
        for (String prefix : new String[]{
                "params_missing", "undeclared_param", "params_exceed_grant",
                "empty_bound_denies_class", "not_in_enum", "invalid_params_null",
                "invalid_params_duplicate_key", "invalid_params_number",
                "invalid_params_size", "unsupported_language_revision",
                "params_cardinality", "params_out_of_range",
                "params_not_multiple", "invalid_params_binding"}) {
            if (reason.startsWith(prefix)) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // revision compatibility (§12.1)
    // ------------------------------------------------------------------
    private static final Pattern REVISION_RE = Pattern.compile("^CLC-(\\d+)\\.(\\d+)$");

    public static boolean revisionCompatible(String inputRevision) {
        java.util.regex.Matcher m = REVISION_RE.matcher(inputRevision);
        if (!m.matches()) return false;
        int iMaj = Integer.parseInt(m.group(1)), iMin = Integer.parseInt(m.group(2));
        java.util.regex.Matcher m2 = REVISION_RE.matcher(CLC_REVISION);
        m2.matches();
        int maj = Integer.parseInt(m2.group(1)), minor = Integer.parseInt(m2.group(2));
        return iMaj == maj && iMin <= minor;
    }

    // ------------------------------------------------------------------
    // CLC-D: contains (§13), constraint_union (§7.1), authorize_with_chain (§13.11)
    // ------------------------------------------------------------------
    public static Map<String, Object> contains(Map<String, Object> parent, Map<String, Object> child) {
        for (Map<String, Object> g : List.of(parent, child)) {
            try {
                validateCapabilityId((String) g.get("id"));
            } catch (ClcJson.CLCError e) {
                return containsResult(false, e.getMessage());
            }
            Object gp = g.get("params");
            if (gp != null) {
                try {
                    validateParams(gp);
                } catch (ClcJson.CLCError e) {
                    return containsResult(false, e.getMessage());
                }
            }
            String r = validateParamBounds(g.get("param_bounds"), (Map<String, Object>) gp);
            if (!r.isEmpty()) return containsResult(false, r);
        }

        MatchOutcome mo = matchIdOutcome((String) parent.get("id"), (String) child.get("id"));
        if (!mo.ok) {
            if (mo.reason.equals("different_namespace")) return containsResult(false, mo.reason);
            return containsResult(false, "child_exceeds_parent");
        }

        Object pp = parent.get("params");
        Object cp = child.get("params");
        Object pbn = parent.get("param_bounds");
        Object cbn = child.get("param_bounds");
        boolean parentUnconstrained = (pp == null || (pp instanceof Map && ((Map<?, ?>) pp).isEmpty()))
                && (pbn == null || (pbn instanceof Map && ((Map<?, ?>) pbn).isEmpty()));
        boolean childUnconstrained = (cp == null || (cp instanceof Map && ((Map<?, ?>) cp).isEmpty()))
                && (cbn == null || (cbn instanceof Map && ((Map<?, ?>) cbn).isEmpty()));
        if (parentUnconstrained) {
            // Parent unconstrained (absent OR {}): contains any child params.
        } else if (childUnconstrained) {
            return containsResult(false, "params_not_narrower");
        } else {
            Map<String, Object> ppm = pp instanceof Map ? (Map<String, Object>) pp : Map.of();
            Map<String, Object> cpm = cp instanceof Map ? (Map<String, Object>) cp : Map.of();
            Map<String, Object> pbm = pbn instanceof Map ? (Map<String, Object>) pbn : Map.of();
            Map<String, Object> cbm = cbn instanceof Map ? (Map<String, Object>) cbn : Map.of();
            for (Map.Entry<String, Object> e : ppm.entrySet()) {
                String k = e.getKey();
                if (!cpm.containsKey(k)) return containsResult(false, "params_not_narrower");
                if (containsWithin(cpm.get(k), e.getValue()) != null) return containsResult(false, "params_not_narrower");
            }
            for (Map.Entry<String, Object> e : pbm.entrySet()) {
                String k = e.getKey();
                if (!cbm.containsKey(k)) return containsResult(false, "params_not_narrower");
                if (boundWithin(cbm.get(k), e.getValue()) != null) return containsResult(false, "params_not_narrower");
            }
            for (String k : cpm.keySet()) {
                if (!ppm.containsKey(k)) return containsResult(false, "params_not_narrower");
            }
            for (String k : cbm.keySet()) {
                if (!pbm.containsKey(k)) return containsResult(false, "params_not_narrower");
            }
        }
        return containsResult(true, "");
    }

    private static Map<String, Object> containsResult(boolean c, String reason) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("contains", c);
        m.put("reason", reason);
        return m;
    }

    private static String containsWithin(Object childVal, Object parentBound) {
        if (childVal == null) return "invalid_params_null";
        if (parentBound == null) return null;
        ValueOutcome o = valueSubset(childVal, parentBound);
        return o.ok ? null : o.reason;
    }

    /** §13.4.3: report "" (within) or reason. */
    public static String boundWithin(Object child, Object parent) {
        if (!(child instanceof Map) || !(parent instanceof Map)) return "params_not_narrower";
        Map<String, Object> cm = (Map<String, Object>) child, pm = (Map<String, Object>) parent;
        if (!boundOptional(pm) && boundOptional(cm)) return "params_not_narrower";
        if (pm.containsKey("min")) {
            if (!cm.containsKey("min") || ((ClcJson.JNum) cm.get("min")).v < ((ClcJson.JNum) pm.get("min")).v) return "params_not_narrower";
        }
        if (pm.containsKey("max")) {
            if (!cm.containsKey("max") || ((ClcJson.JNum) cm.get("max")).v > ((ClcJson.JNum) pm.get("max")).v) return "params_not_narrower";
        }
        if (pm.containsKey("step")) {
            if (!cm.containsKey("step") || !isMultipleOf(cm.get("step"), pm.get("step"))) return "params_not_narrower";
        }
        if (pm.containsKey("enum")) {
            if (!cm.containsKey("enum")) return "params_not_narrower";
            for (Object e : (List<?>) cm.get("enum")) {
                if (!contains((List<?>) pm.get("enum"), e)) return "params_not_narrower";
            }
        }
        if (pm.containsKey("min_items")) {
            if (!cm.containsKey("min_items") || ((ClcJson.JNum) cm.get("min_items")).v < ((ClcJson.JNum) pm.get("min_items")).v) return "params_not_narrower";
        }
        if (pm.containsKey("max_items")) {
            if (!cm.containsKey("max_items") || ((ClcJson.JNum) cm.get("max_items")).v > ((ClcJson.JNum) pm.get("max_items")).v) return "params_not_narrower";
        }
        if (pm.containsKey("nested")) {
            if (!cm.containsKey("nested")) return "params_not_narrower";
            Map<String, Object> pc = (Map<String, Object>) pm.get("nested");
            Map<String, Object> cc = (Map<String, Object>) cm.get("nested");
            for (Map.Entry<String, Object> e : pc.entrySet()) {
                String k = e.getKey();
                if (!cc.containsKey(k)) return "params_not_narrower";
                if (boundWithin(cc.get(k), e.getValue()) != null) return "params_not_narrower";
            }
            for (String k : cc.keySet()) {
                if (!pc.containsKey(k)) return "params_not_narrower";
            }
        }
        return null;
    }

    /** §7.1 derived chain-constraint projection (rev CLC-1.12). */
    public static List<Object> constraintUnion(List<Map<String, Object>> chain) {
        if (chain.isEmpty()) throw new ClcJson.CapabilityNotAuthorized("absent_source");
        Set<Object> out = new java.util.TreeSet<>(UTF8_ORDER);
        for (Map<String, Object> g : chain) {
            out.addAll(g.get("constraints") instanceof List ? (List<?>) g.get("constraints") : new ArrayList<>());
        }
        return new ArrayList<>(out);
    }

    /** §13.11 fused chain check (rev CLC-1.13). */
    public static Map<String, Object> authorizeWithChain(List<Map<String, Object>> chain, Map<String, Object> op) {
        if (chain.isEmpty()) return deny("absent_source");
        for (int i = 0; i < chain.size() - 1; i++) {
            Map<String, Object> r = contains(chain.get(i), chain.get(i + 1));
            if (!(r.get("contains") instanceof Boolean) || !(Boolean) r.get("contains")) {
                return deny((String) r.get("reason"));
            }
        }
        Map<String, Object> effective;
        try {
            effective = intersect(chain);
        } catch (ClcJson.CLCError e) {
            return deny(e.getMessage());
        }
        return authorize(effective, op);
    }

    // --- Declared parameter domains (CLC-1.19 §6.7) ------------------------------

    /**
     * Result of {@link #normalizeForDomains}: the rewritten parameter map plus a
     * canonical reason code when normalization failed. {@code params} is
     * {@code null} exactly when {@code reason} is non-empty.
     */
    public record DomainNormalization(Map<String, Object> params, String reason) {
    }

    private static final java.util.Set<String> KNOWN_DOMAINS_ALL = new java.util.HashSet<>(
            java.util.Arrays.asList("bound", "enum", "exact", "quantity", "decimal-string", "subdomain", "path-prefix"));
    private static final java.util.Set<String> STRING_DOMAINS = new java.util.HashSet<>(
            java.util.Arrays.asList("decimal-string", "subdomain", "path-prefix"));
    private static final java.util.Set<String> SHAPE_DOMAINS = new java.util.HashSet<>(
            java.util.Arrays.asList("bound", "enum", "exact"));

    private static class Decimal {
        final java.math.BigInteger n;
        final int e;
        Decimal(java.math.BigInteger n, int e) { this.n = n; this.e = e; }
    }

    private static Decimal parseDecimal(String s) {
        if (s == null || s.isEmpty()) return null;
        // No trimming: whitespace is not part of the §6.7 decimal grammar, so
        // " 500 " is a malformed binding rather than the number 500.
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("^([+-]?)(\\d+)(?:\\.(\\d+))?(?:[eE]([+-]?\\d+))?$").matcher(s);
        if (!m.matches()) return null;
        String sign = m.group(1);
        String intp = m.group(2);
        String frac = m.group(3) == null ? "" : m.group(3);
        String exp = m.group(4);
        String digits = (intp + frac).replaceFirst("^0+(?=\\d)", "");
        if (digits.isEmpty()) digits = "0";
        java.math.BigInteger n = new java.math.BigInteger(sign.equals("-") ? "-" + digits : digits);
        int e = (exp == null ? 0 : Integer.parseInt(exp)) - frac.length();
        return new Decimal(n, e);
    }

    private static int cmpDecimal(Decimal a, Decimal b) {
        int e = Math.min(a.e, b.e);
        java.math.BigInteger A = a.n.multiply(java.math.BigInteger.TEN.pow(a.e - e));
        java.math.BigInteger B = b.n.multiply(java.math.BigInteger.TEN.pow(b.e - e));
        return A.compareTo(B);
    }

    private static boolean cleanPath(String p) {
        if (p == null || !p.startsWith("/")) return false;
        if (p.length() > 1 && p.endsWith("/")) return false;
        String[] segs = p.split("/");
        for (int i = 1; i < segs.length; i++) {
            String seg = segs[i];
            if (seg.isEmpty() || seg.equals(".") || seg.equals("..")) return false;
        }
        return true;
    }

    /**
     * Lower-cases a DNS name, strips one trailing root dot and rejects
     * whitespace or any empty label, returning {@code ""} for a name that is
     * not a valid subdomain part.  Whitespace is rejected rather than trimmed:
     * a peer that sends " example.com" has a malformed binding, not the domain
     * example.com.
     */
    private static String normalizeDomainName(String s) {
        if (s == null
                || s.codePoints().anyMatch(cp -> Character.isWhitespace(cp) || Character.isSpaceChar(cp))) {
            return "";
        }
        String t = s.toLowerCase(java.util.Locale.ROOT);
        if (t.endsWith(".")) t = t.substring(0, t.length() - 1);
        if (t.isEmpty()) return "";
        for (String label : t.split("\\.", -1)) {
            if (label.isEmpty()) return "";
        }
        return t;
    }

    private static String[] stringDomainCovers(String domain, Object parent, Object child) {
        if (!(parent instanceof String) || !(child instanceof String)) {
            return new String[]{"false", "invalid_params_binding"};
        }
        String p = (String) parent;
        String c = (String) child;
        if ("decimal-string".equals(domain)) {
            Decimal dp = parseDecimal(p);
            Decimal dc = parseDecimal(c);
            if (dp == null || dc == null) return new String[]{"false", "invalid_params_binding"};
            return cmpDecimal(dc, dp) <= 0 ? new String[]{"true", ""} : new String[]{"false", "params_exceed_grant"};
        }
        if ("subdomain".equals(domain)) {
            // A DNS name: lower-cased, one trailing root dot stripped, and every
            // label non-empty (matches register/semantics/domains.go).
            String pp = normalizeDomainName(p);
            String cc = normalizeDomainName(c);
            if (pp.isEmpty() || cc.isEmpty()) return new String[]{"false", "invalid_params_binding"};
            if (cc.equals(pp) || cc.endsWith("." + pp)) return new String[]{"true", ""};
            return new String[]{"false", "params_exceed_grant"};
        }
        if ("path-prefix".equals(domain)) {
            if (!cleanPath(p) || !cleanPath(c)) return new String[]{"false", "invalid_params_binding"};
            String pp2 = p.equals("/") ? "/" : p.replaceAll("/$", "");
            if (c.equals(pp2) || c.startsWith(pp2.equals("/") ? "/" : pp2 + "/")) return new String[]{"true", ""};
            return new String[]{"false", "params_exceed_grant"};
        }
        return new String[]{"false", "unsupported_domain"};
    }

    private static Map<String, Object> copyParams(Map<String, Object> params) {
        if (params == null) return null;
        return new LinkedHashMap<>(params);
    }

    /**
     * Rewrite every declared {@code quantity} value into its normalized number.
     * Declared string-shaped domains ({@code decimal-string}, {@code subdomain},
     * {@code path-prefix}) are decided by the caller's pre-check and pass
     * through unchanged here; a domain name the revision does not define is
     * refused with {@code unsupported_domain}. Mirrors Go's
     * {@code semantics.NormalizeForDomains}.
     */
    public static DomainNormalization normalizeForDomains(Map<String, Object> params, Map<String, Object> dm) {
        if (params == null || params.isEmpty() || dm == null || dm.isEmpty()) {
            return new DomainNormalization(params, "");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : params.entrySet()) {
            String k = e.getKey();
            Object v = e.getValue();
            Map<String, Object> spec = (Map<String, Object>) dm.get(k);
            if (spec == null) {
                out.put(k, v);
                continue;
            }
            String domain = (String) spec.get("domain");
            if (domain == null) {
                out.put(k, v);
                continue;
            }
            if (SHAPE_DOMAINS.contains(domain)) {
                out.put(k, v);
                continue;
            }
            if (STRING_DOMAINS.contains(domain)) {
                out.put(k, v);
                continue;
            }
            if (!KNOWN_DOMAINS_ALL.contains(domain)) {
                return new DomainNormalization(null, "unsupported_domain");
            }
            if (!(v instanceof Map)) {
                return new DomainNormalization(null, "invalid_params_binding");
            }
            Map<String, Object> q = (Map<String, Object>) v;
            Object valObj = q.get("value");
            Object unitObj = q.get("unit");
            if (!(valObj instanceof Number) || !(unitObj instanceof String) || ((String) unitObj).isEmpty()) {
                return new DomainNormalization(null, "invalid_params_binding");
            }
            Number valN = (Number) valObj;
            double val = valN.doubleValue();
            if (Double.isNaN(val) || Double.isInfinite(val)) {
                return new DomainNormalization(null, "invalid_params_binding");
            }
            String unit = (String) unitObj;
            String specUnit = spec.get("unit") == null ? null : (String) spec.get("unit");
            if (!unit.equals(specUnit)) {
                return new DomainNormalization(null, "unit_mismatch");
            }
            int scale = 0;
            if (q.containsKey("scale")) {
                Object s = q.get("scale");
                if (!(s instanceof Number)) return new DomainNormalization(null, "invalid_params_binding");
                double sd = ((Number) s).doubleValue();
                if (sd != Math.floor(sd)) return new DomainNormalization(null, "invalid_params_binding");
                scale = (int) sd;
            }
            out.put(k, val * Math.pow(10.0, -scale));
        }
        return new DomainNormalization(out, "");
    }

    private static Map<String, Object> neutralize(Map<String, Object> params, String name) {
        if (params == null) return null;
        Map<String, Object> out = new LinkedHashMap<>(params);
        out.put(name, "domain-covered");
        return out;
    }

    public static Map<String, Object> authorizeSetWithDomains(List<Map<String, Object>> grants, Map<String, Object> op, Map<String, Object> dm) {
        Map<String, Object> opParams = copyParams(op != null ? (Map<String, Object>) op.get("params") : null);
        List<Map<String, Object>> norm = new ArrayList<>();
        for (Map<String, Object> g : grants) {
            Map<String, Object> gParams = copyParams(g != null ? (Map<String, Object>) g.get("params") : null);
            boolean usable = true;
            if (dm != null) {
                for (Map.Entry<String, Object> de : dm.entrySet()) {
                    String name = de.getKey();
                    Map<String, Object> spec = (Map<String, Object>) de.getValue();
                    String domain = spec == null ? null : (String) spec.get("domain");
                    if (domain == null || !STRING_DOMAINS.contains(domain)) continue;
                    if (gParams == null || opParams == null) continue;
                    if (!gParams.containsKey(name) || !opParams.containsKey(name)) continue;
                    String[] res = stringDomainCovers(domain, gParams.get(name), opParams.get(name));
                    boolean ok = "true".equals(res[0]);
                    if (!ok) {
                        if ("invalid_params_binding".equals(res[1])) {
                            return deny(res[1]);
                        }
                        usable = false;
                        break;
                    }
                    gParams.put(name, "domain-covered");
                    opParams.put(name, "domain-covered");
                }
            }
            if (!usable) continue;
            DomainNormalization nr = normalizeForDomains(gParams, dm);
            String nreason = nr.reason();
            if (nreason != null && !nreason.isEmpty()) {
                return deny(nreason);
            }
            Map<String, Object> gg = new LinkedHashMap<>(g);
            gg.put("params", nr.params());
            norm.add(gg);
        }
        if (!grants.isEmpty() && norm.isEmpty()) {
            return deny("params_exceed_grant");
        }
        DomainNormalization nrOp = normalizeForDomains(opParams, dm);
        String nreasonOp = nrOp.reason();
        if (nreasonOp != null && !nreasonOp.isEmpty()) {
            return deny(nreasonOp);
        }
        Map<String, Object> opOut = new LinkedHashMap<>(op);
        opOut.put("params", nrOp.params());
        return authorizeSet(norm, opOut);
    }

    public static Map<String, Object> entailsWithDomains(Map<String, Object> grant, Map<String, Object> op, Map<String, Object> dm) {
        Map<String, Object> gp = copyParams(grant != null ? (Map<String, Object>) grant.get("params") : null);
        Map<String, Object> opp = copyParams(op != null ? (Map<String, Object>) op.get("params") : null);
        if (dm != null) {
            for (Map.Entry<String, Object> de : dm.entrySet()) {
                String name = de.getKey();
                Map<String, Object> spec = (Map<String, Object>) de.getValue();
                String domain = spec == null ? null : (String) spec.get("domain");
                if (domain == null || !STRING_DOMAINS.contains(domain)) continue;
                if (gp == null || opp == null) continue;
                if (!gp.containsKey(name) || !opp.containsKey(name)) continue;
                String[] res = stringDomainCovers(domain, gp.get(name), opp.get(name));
                boolean ok = "true".equals(res[0]);
                if (!ok) {
                    return decisionEntails(false, (String) res[1]);
                }
                gp.put(name, "domain-covered");
                opp.put(name, "domain-covered");
            }
        }
        DomainNormalization nr1 = normalizeForDomains(gp, dm);
        if (nr1.reason() != null && !nr1.reason().isEmpty()) {
            return decisionEntails(false, nr1.reason());
        }
        DomainNormalization nr2 = normalizeForDomains(opp, dm);
        if (nr2.reason() != null && !nr2.reason().isEmpty()) {
            return decisionEntails(false, nr2.reason());
        }
        Map<String, Object> gg = new LinkedHashMap<>(grant);
        gg.put("params", nr1.params());
        Map<String, Object> oo = new LinkedHashMap<>(op);
        oo.put("params", nr2.params());
        return entails(gg, oo);
    }

    public static Map<String, Object> containsWithDomains(Map<String, Object> parent, Map<String, Object> child, Map<String, Object> parentDm, Map<String, Object> childDm) {
        Map<String, Object> pp = copyParams(parent != null ? (Map<String, Object>) parent.get("params") : null);
        Map<String, Object> cp = copyParams(child != null ? (Map<String, Object>) child.get("params") : null);
        if (parentDm != null && childDm != null) {
            for (Map.Entry<String, Object> de : parentDm.entrySet()) {
                String name = de.getKey();
                Map<String, Object> pspec = (Map<String, Object>) de.getValue();
                Map<String, Object> cspec = (Map<String, Object>) childDm.get(name);
                if (cspec == null) continue;
                String pd = pspec == null ? null : (String) pspec.get("domain");
                String cd = cspec == null ? null : (String) cspec.get("domain");
                if (pd == null || cd == null || !pd.equals(cd)) {
                    return containsResult(false, "params_not_narrower");
                }
                if (STRING_DOMAINS.contains(pd)) {
                    if (pp != null && cp != null && pp.containsKey(name) && cp.containsKey(name)) {
                        String[] res = stringDomainCovers(pd, pp.get(name), cp.get(name));
                        boolean ok = "true".equals(res[0]);
                        if (!ok) {
                            return containsResult(false, "params_not_narrower");
                        }
                        pp.put(name, "domain-covered");
                        cp.put(name, "domain-covered");
                    }
                }
            }
        }
        DomainNormalization nr1 = normalizeForDomains(pp, parentDm);
        if (nr1.reason() != null && !nr1.reason().isEmpty()) {
            return containsResult(false, "params_not_narrower");
        }
        DomainNormalization nr2 = normalizeForDomains(cp, childDm);
        if (nr2.reason() != null && !nr2.reason().isEmpty()) {
            return containsResult(false, "params_not_narrower");
        }
        Map<String, Object> gg = new LinkedHashMap<>(parent);
        gg.put("params", nr1.params());
        Map<String, Object> cc = new LinkedHashMap<>(child);
        cc.put("params", nr2.params());
        return contains(gg, cc);
    }

}
