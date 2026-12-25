package com.varwof.clc;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * CLC-v1 JSON value model, RFC 8785 (JCS) canonicalization and the §6.2 raw
 * params boundary scanner.  Independent port of the Python reference
 * implementation (aic-capability-demo/clc_semantics.py).
 *
 * Numbers preserve their JSON literal shape (integer vs. float) in {@link
 * JNum#isInt} so that a merged result renders the same way Python's
 * json.dumps does (1 vs 1.0).
 */
public final class ClcJson {

    private ClcJson() {}

    /** CLC-v1 violation. Message is the normative or detailed reason string. */
    public static class CLCError extends RuntimeException {
        public CLCError(String reason) { super(reason); }
    }

    public static final class UnsupportedWildcard extends CLCError { public UnsupportedWildcard(String r){super(r);} }
    public static final class InvalidCapabilityID extends CLCError { public InvalidCapabilityID(String r){super(r);} }
    public static final class MissingCapabilityID extends CLCError { public MissingCapabilityID(String r){super(r);} }
    public static final class InvalidParamsNull extends CLCError { public InvalidParamsNull(String r){super(r);} }
    public static final class ParamsMissing extends CLCError { public ParamsMissing(String r){super(r);} }
    public static final class ParamsUndeclared extends CLCError { public ParamsUndeclared(String r){super(r);} }
    public static final class CapabilityNotAuthorized extends CLCError { public CapabilityNotAuthorized(String r){super(r);} }
    public static final class UnknownConstraint extends CLCError { public UnknownConstraint(String r){super(r);} }
    public static final class InvalidConstraint extends CLCError { public InvalidConstraint(String r){super(r);} }
    public static final class InvalidParamsDuplicateKey extends CLCError { public InvalidParamsDuplicateKey(String r){super(r);} }
    public static final class InvalidParamsNumber extends CLCError { public InvalidParamsNumber(String r){super(r);} }
    public static final class InvalidParamsSize extends CLCError { public InvalidParamsSize(String r){super(r);} }
    public static final class InvalidParamsBinding extends CLCError { public InvalidParamsBinding(String r){super(r);} }
    public static final class UnsupportedLanguageRevision extends CLCError { public UnsupportedLanguageRevision(String r){super(r);} }
    public static final class CanonicalJSONError extends CLCError { public CanonicalJSONError(String r){super(r);} }

    /** A JSON number: IEEE-754 double plus its literal integer/float shape. */
    public static final class JNum {
        public final double v;
        public final boolean isInt;
        public JNum(double v, boolean isInt) { this.v = v; this.isInt = isInt; }
        @Override public boolean equals(Object o) {
            return o instanceof JNum && ((JNum) o).v == v;
        }
        @Override public int hashCode() {
            long bits = Double.doubleToLongBits(v);
            return (int) (bits ^ (bits >>> 32));
        }
        @Override public String toString() {
            if (isInt && v >= Long.MIN_VALUE && v <= Long.MAX_VALUE) {
                return String.valueOf((long) v);
            }
            return Double.toString(v);
        }
    }

    // Type helpers -----------------------------------------------------------

    public static boolean isNum(Object o) { return o instanceof JNum; }
    public static boolean isBool(Object o) { return o instanceof Boolean; }
    public static boolean isStr(Object o) { return o instanceof String; }
    public static boolean isMap(Object o) { return o instanceof Map; }
    public static boolean isList(Object o) { return o instanceof List; }

    /** Python-like numeric equality: 1 == 1.0 (bools excluded). */
    public static boolean numEq(Object a, Object b) {
        return a instanceof JNum && b instanceof JNum && ((JNum) a).v == ((JNum) b).v;
    }

    /** Deep Python-like value equality used for membership and dict compare. */
    public static boolean eq(Object a, Object b) {
        if (a == null || b == null) return a == b;
        if (a instanceof JNum || b instanceof JNum) return numEq(a, b);
        if (a instanceof Boolean || b instanceof Boolean) return a instanceof Boolean && b instanceof Boolean && a.equals(b);
        if (a instanceof String || b instanceof String) return a instanceof String && b instanceof String && a.equals(b);
        if (a instanceof Map && b instanceof Map) {
            Map<?, ?> ma = (Map<?, ?>) a, mb = (Map<?, ?>) b;
            if (ma.size() != mb.size()) return false;
            for (Object k : ma.keySet()) {
                if (!mb.containsKey(k)) return false;
                if (!eq(ma.get(k), mb.get(k))) return false;
            }
            return true;
        }
        if (a instanceof List && b instanceof List) {
            List<?> la = (List<?>) a, lb = (List<?>) b;
            if (la.size() != lb.size()) return false;
            for (int i = 0; i < la.size(); i++) if (!eq(la.get(i), lb.get(i))) return false;
            return true;
        }
        return false;
    }

    /** Number of UTF-8 octets for a Unicode code point. */
    public static int utf8Len(int cp) {
        if (cp < 0x80) return 1;
        if (cp < 0x800) return 2;
        if (cp < 0x10000) return 3;
        return 4;
    }

    public static int utf8LenChar(String s, int i) {
        char c = s.charAt(i);
        int cp = c;
        if (Character.isHighSurrogate(c) && i + 1 < s.length()) {
            char lo = s.charAt(i + 1);
            if (Character.isLowSurrogate(lo)) cp = Character.toCodePoint(c, lo);
        }
        if (Character.isSurrogate((char) cp)) {
            throw new InvalidParamsNumber("invalid_params_number: lone surrogate in input");
        }
        return utf8Len(cp);
    }

    // RFC 8785 (JCS) ---------------------------------------------------------

    /**
     * ECMAScript Number::toString (RFC 8785 §3.2.2.3).
     *
     * <p>JDK 17's {@code Double.toString} uses the legacy Dragon algorithm and,
     * on a small fraction of values (e.g. the minimum subnormal 5e-324 →
     * "4.9E-324"), emits a decimal that is NOT the shortest round-trip form,
     * diverging from ECMAScript / Python repr / .NET.  This implementation
     * instead searches for the fewest significant digits whose IEEE-754
     * round-to-nearest-even round-trip reproduces the double exactly, verifying
     * each candidate against {@link Double#parseDouble} (correctly rounded),
     * then applies the ECMAScript formatting rules.
     */
    public static String canonicalNumber(double value) {
        if (value == 0) return "0"; // +0 and -0
        if (!Double.isFinite(value)) throw new CanonicalJSONError("canonical_invalid_number");
        String sign = value < 0 ? "-" : "";
        double a = Math.abs(value);
        // Decimal digits for a, from Double.toString: correct exponent, digit
        // count is a lower bound for the shortest round-trip.
        String src = Double.toString(a);
        BigDecimal base = new BigDecimal(src);
        int p = base.precision() - base.scale() - 1; // floor(log10(a)), correct
        String working = src;                        // precision digits round-trip
        int prec = base.precision();
        // exact value a = M * 2**P (P may be negative)
        long bits = Double.doubleToLongBits(a);
        BigInteger M = BigInteger.valueOf(bits & 0xFFFFFFFFFFFFFL);
        int P;
        if ((bits & 0x7FF0000000000000L) == 0) { P = -1074; }
        else { M = M.setBit(52); P = (int) ((bits >>> 52) & 0x7FF) - 1075; }
        for (int k = prec; k >= 1; k--) {
            int e = p - (k - 1);                    // candidate = s * 10**e
            long s0 = floorScaled(M, P, e);         // floor(a * 10**-e)
            long bestS = 0;
            for (long off = -1; off <= 2; off++) {
                long s = s0 + off;
                if (s <= 0 || s >= pow10(k)) continue; // need exactly k digits
                String candStr = (e == 0) ? Long.toString(s) : s + "E" + e;
                if (Double.parseDouble(candStr) != a) continue; // round-trip gate
                // ECMAScript picks the candidate closest to the exact value
                if (bestS == 0 || closerToA(s, e, M, P, bestS)) bestS = s;
            }
            if (bestS == 0) break;                   // minimal digit count is k+1
            working = (e == 0) ? Long.toString(bestS) : bestS + "E" + e;
        }
        return sign + format(new BigDecimal(working));
    }

    /** floor(a * 10**-e) for the exact value a = M*2**P as (num/den) division. */
    private static long floorScaled(BigInteger M, int P, int e) {
        // a * 10**-e = M * 2**P * 5**-e * 2**-e = M * 5**(-e) * 2**(P-e)
        BigInteger num = M, den = BigInteger.ONE;
        if (e <= 0) num = num.multiply(BigInteger.valueOf(5).pow(-e));  // 5**(-e)
        else den = den.multiply(BigInteger.valueOf(5).pow(e));
        int shift = P - e;
        if (shift >= 0) num = num.shiftLeft(shift);
        else den = den.shiftLeft(-shift);
        return num.divide(den).longValueExact();
    }

    /** True if s_cand (as s_cand * 10**e) is strictly closer to a = M*2**P than prev (prev * 10**e). */
    private static boolean closerToA(long sNew, int e, BigInteger M, int P, long sOld) {
        // exact comparison of |s*10**e - a|: compare s*10**e against a, both exactly.
        int cNew = cmpDecimalToA(sNew, e, M, P);
        int cOld = cmpDecimalToA(sOld, e, M, P);
        if (cNew == 0) return true;            // exact match wins
        if (cOld == 0) return false;
        if (cNew != cOld) {                    // straddle a: smaller distance wins
            // compare (sNew+sOld)*10**e vs 2a = M*2**(P+1)
            int cSum = cmpDecimalToA(sNew + sOld, e, M, P + 1);
            if (cSum == 0) return (sNew & 1) == 0; // exact midpoint: round half to even
            return cNew < 0 ? cSum > 0 : cSum < 0;
        }
        // same side: closer = larger when below (negative), smaller when above
        if (cNew < 0) return sNew > sOld;      // both below a
        return sNew < sOld;                    // both above a
    }

    /** Sign of s * 10**e - M * 2**P (exact). */
    private static int cmpDecimalToA(long s, int e, BigInteger M, int P) {
        // s*10**e vs M*2**P:  s * 5**e * 2**e  vs  M * 2**P
        BigInteger sNum = BigInteger.valueOf(s), sDen = BigInteger.ONE;
        if (e >= 0) sNum = sNum.multiply(BigInteger.valueOf(5).pow(e)).shiftLeft(e);
        else sDen = sDen.shiftLeft(-e).multiply(BigInteger.valueOf(5).pow(-e));
        BigInteger aNum = M, aDen = BigInteger.ONE;
        if (P >= 0) aNum = aNum.shiftLeft(P);
        else aDen = aDen.shiftLeft(-P);
        return sNum.multiply(aDen).compareTo(aNum.multiply(sDen));
    }

    private static long pow10(int n) {
        long v = 1;
        for (int i = 0; i < n; i++) v *= 10;
        return v;
    }

    /** ECMAScript rendering from a decimal value (mantissa × power of ten). */
    private static String format(BigDecimal bd) {
        String unscaled = bd.unscaledValue().toString();
        int exponent = -bd.scale();
        String digits = unscaled.replaceFirst("0+$", "");
        if (digits.isEmpty()) return "0";
        exponent += unscaled.length() - digits.length();
        int k = digits.length();
        int n = k + exponent; // value = 0.<digits> * 10**n
        if (k <= n && n <= 21) {
            return digits + repeat('0', n - k);
        }
        if (0 < n && n <= 21) {
            return digits.substring(0, n) + "." + digits.substring(n);
        }
        if (-6 < n && n <= 0) {
            return "0." + repeat('0', -n) + digits;
        }
        String mantissa = k == 1 ? digits : digits.substring(0, 1) + "." + digits.substring(1);
        int e = n - 1;
        return mantissa + "e" + (e >= 0 ? "+" : "-") + Math.abs(e);
    }

    private static String repeat(char c, int n) {
        StringBuilder sb = new StringBuilder(n);
        for (int i = 0; i < n; i++) sb.append(c);
        return sb.toString();
    }

    /** RFC 8785 §3.2.2.2 string serialization over code points. */
    public static String jcsEscapeString(String s) {
        StringBuilder out = new StringBuilder("\"");
        int i = 0;
        while (i < s.length()) {
            int cp = s.codePointAt(i);
            int chCount = Character.charCount(cp);
            if (cp == '"') out.append("\\\"");
            else if (cp == '\\') out.append("\\\\");
            else if (cp == '\b') out.append("\\b");
            else if (cp == '\f') out.append("\\f");
            else if (cp == '\n') out.append("\\n");
            else if (cp == '\r') out.append("\\r");
            else if (cp == '\t') out.append("\\t");
            else if (cp < 0x20) out.append(String.format("\\u%04x", cp));
            else if (cp >= 0xD800 && cp <= 0xDFFF) {
                throw new CanonicalJSONError(String.format("canonical_lone_surrogate: U+%04X", cp));
            } else {
                out.appendCodePoint(cp);
            }
            i += chCount;
        }
        out.append('"');
        return out.toString();
    }

    /** RFC 8785 (JCS) canonical serialization. */
    public static String canonicalJson(Object value) {
        if (value == null) return "null";
        if (value instanceof Boolean) return value.toString();
        if (value instanceof String) return jcsEscapeString((String) value);
        if (value instanceof JNum) return canonicalNumber(((JNum) value).v);
        if (value instanceof List) {
            StringBuilder sb = new StringBuilder("[");
            boolean first = true;
            for (Object item : (List<Object>) value) {
                if (!first) sb.append(',');
                sb.append(canonicalJson(item));
                first = false;
            }
            return sb.append(']').toString();
        }
        if (value instanceof Map) {
            List<String> keys = new ArrayList<>(((Map<String, Object>) value).keySet());
            keys.sort(null); // UTF-16 code unit order (§3.2.3)
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (String key : keys) {
                if (!first) sb.append(',');
                sb.append(jcsEscapeString(key)).append(':').append(canonicalJson(((Map<String, Object>) value).get(key)));
                first = false;
            }
            return sb.append('}').toString();
        }
        throw new CanonicalJSONError("canonical_unexpected_type: " + value.getClass().getSimpleName());
    }

    public static String sha256Hex(String s) {
        return hex(sha256(s.getBytes(StandardCharsets.UTF_8)));
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    public static String b64url(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    // §4.3 ActionId -----------------------------------------------------------

    /** `clc-action:1:<type>:<suite>:<b64url(sha256(JCS(projection)))>`. */
    public static String computeActionId(String actionType, List<String> materialFields,
                                         String suite, Map<String, Object> action) {
        Map<String, Object> projection = new LinkedHashMap<>();
        for (String field : materialFields) {
            if (!action.containsKey(field)) {
                throw new CanonicalJSONError("action_not_matchable: " + field);
            }
            projection.put(field, action.get(field));
        }
        byte[] digest = sha256(canonicalJson(projection).getBytes(StandardCharsets.UTF_8));
        return "clc-action:1:" + actionType + ":" + suite + ":" + b64url(digest);
    }

    // Deterministic rendering helpers ------------------------------------------

    /** Python json.dumps(obj, sort_keys=True) equivalent over this value model. */
    public static String sortKeysDump(Object value) {
        StringBuilder sb = new StringBuilder();
        dumpSorted(value, sb);
        return sb.toString();
    }

    private static void dumpSorted(Object value, StringBuilder sb) {
        if (value == null) { sb.append("null"); return; }
        if (value instanceof String) sb.append(jcsEscapeString((String) value));
        else if (value instanceof Boolean) sb.append(value);
        else if (value instanceof JNum) {
            JNum n = (JNum) value;
            if (n.isInt) sb.append(String.valueOf((long) n.v));
            else sb.append(Double.toString(n.v));
        } else if (value instanceof List) {
            sb.append('[');
            List<?> list = (List<?>) value;
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) sb.append(", ");
                dumpSorted(list.get(i), sb);
            }
            sb.append(']');
        } else if (value instanceof Map) {
            List<String> keys = new ArrayList<>(((Map<String, Object>) value).keySet());
            keys.sort(null);
            sb.append('{');
            for (int i = 0; i < keys.size(); i++) {
                if (i > 0) sb.append(", ");
                String k = keys.get(i);
                sb.append(jcsEscapeString(k)).append(": ");
                dumpSorted(((Map<String, Object>) value).get(k), sb);
            }
            sb.append('}');
        }
    }

    // JSON parser --------------------------------------------------------------

    private static final Pattern RAW_NUMBER_TOKEN =
            Pattern.compile("-?(?:0|[1-9]\\d*)(?:\\.\\d+)?(?:[eE][+-]?\\d+)?");

    /** §6.2 step 3 (rev CLC-1.16): the I-JSON integer bound, 2^53 - 1. */
    private static final BigDecimal IJSON_MAX_INTEGER = new BigDecimal("9007199254740991");

    /**
     * Exact integer bound (I-JSON, RFC 7493 §2.2; rev CLC-1.16): an integer-valued
     * number whose magnitude exceeds 2^53 - 1 has no exact binary64
     * representation and its value is not preserved across implementations, so
     * it is refused fail-closed instead of being rounded.
     *
     * <p>The bound is judged on the mathematical value of the <em>received
     * token</em> (exact decimal via {@link BigDecimal}), never on a double
     * parse: {@code 9007199254740993} rounds up to 2^53 in binary64, and
     * {@code 9007199254740993.0} would launder the same integer through a
     * fraction spelling.  Non-integer numbers are unaffected — step 1 already
     * fixed their rounding deterministically across implementations.
     */
    public static boolean exceedsIJSONIntegerBound(String lit) {
        BigDecimal v;
        try {
            v = new BigDecimal(lit);
        } catch (NumberFormatException e) {
            return false;   // not a well-formed literal; the shape check reports it
        }
        if (v.compareTo(IJSON_MAX_INTEGER) <= 0 && v.compareTo(IJSON_MAX_INTEGER.negate()) >= 0) {
            return false;   // inside the bound
        }
        return v.stripTrailingZeros().scale() <= 0;   // integer-valued and over the bound
    }

    /** Number of significant digits of a JSON number literal (Python dup). */
    public static int significantDigits(String lit) {
        String s = lit;
        int ei = s.toLowerCase().indexOf('e');
        if (ei != -1) s = s.substring(0, ei);
        s = s.replaceFirst("^[+-]", "");
        if (s.contains(".")) s = s.replace(".", "");
        s = s.replaceFirst("^0+", "").replaceFirst("0+$", "");
        return s.length();
    }

    private static final class ParseState {
        String s;
        int i = 0;
        final List<String> dupKeys = new ArrayList<>();
        final List<String> badNumbers = new ArrayList<>();
        ParseState(String s) { this.s = s; }
    }

    /** Parse JSON into the value model; appends duplicate keys and bad numbers. */
    public static Object parseJson(String text, List<String> dupKeys, List<String> badNumbers) {
        ParseState st = new ParseState(text);
        Object v = parseValue(st);
        skipWs(st);
        if (st.i < st.s.length()) throw new InvalidParamsNumber("invalid_params_number");
        dupKeys.addAll(st.dupKeys);
        badNumbers.addAll(st.badNumbers);
        return v;
    }

    private static void skipWs(ParseState st) {
        while (st.i < st.s.length() && " \t\n\r".indexOf(st.s.charAt(st.i)) != -1) st.i++;
    }

    private static Object parseValue(ParseState st) {
        skipWs(st);
        if (st.i >= st.s.length()) throw new InvalidParamsNumber("invalid_params_number");
        char c = st.s.charAt(st.i);
        switch (c) {
            case '{': return parseObject(st);
            case '[': return parseArray(st);
            case '"': return parseString(st);
            case 't':
                expect(st, "true");
                return Boolean.TRUE;
            case 'f':
                expect(st, "false");
                return Boolean.FALSE;
            case 'n':
                expect(st, "null");
                return null;
            default:
                if (c == '-' || (c >= '0' && c <= '9')) return parseNumber(st);
                throw new InvalidParamsNumber("invalid_params_number");
        }
    }

    private static void expect(ParseState st, String lit) {
        if (!st.s.startsWith(lit, st.i)) throw new InvalidParamsNumber("invalid_params_number");
        st.i += lit.length();
    }

    private static Map<String, Object> parseObject(ParseState st) {
        st.i++; // {
        skipWs(st);
        Map<String, Object> map = new LinkedHashMap<>();
        if (st.i < st.s.length() && st.s.charAt(st.i) == '}') { st.i++; return map; }
        java.util.Set<String> seen = new java.util.HashSet<>();
        while (true) {
            skipWs(st);
            if (st.i >= st.s.length() || st.s.charAt(st.i) != '"') throw new InvalidParamsNumber("invalid_params_number");
            String key = parseString(st);
            if (!seen.add(key) && st.dupKeys.isEmpty()) st.dupKeys.add(key);
            skipWs(st);
            if (st.i >= st.s.length() || st.s.charAt(st.i) != ':') throw new InvalidParamsNumber("invalid_params_number");
            st.i++;
            map.put(key, parseValue(st));
            skipWs(st);
            if (st.i >= st.s.length()) throw new InvalidParamsNumber("invalid_params_number");
            char c = st.s.charAt(st.i);
            if (c == ',') { st.i++; continue; }
            if (c == '}') { st.i++; return map; }
            throw new InvalidParamsNumber("invalid_params_number");
        }
    }

    private static List<Object> parseArray(ParseState st) {
        st.i++; // [
        skipWs(st);
        List<Object> list = new ArrayList<>();
        if (st.i < st.s.length() && st.s.charAt(st.i) == ']') { st.i++; return list; }
        while (true) {
            list.add(parseValue(st));
            skipWs(st);
            if (st.i >= st.s.length()) throw new InvalidParamsNumber("invalid_params_number");
            char c = st.s.charAt(st.i);
            if (c == ',') { st.i++; continue; }
            if (c == ']') { st.i++; return list; }
            throw new InvalidParamsNumber("invalid_params_number");
        }
    }

    private static String parseString(ParseState st) {
        st.i++; // "
        StringBuilder sb = new StringBuilder();
        while (true) {
            if (st.i >= st.s.length()) throw new InvalidParamsNumber("invalid_params_number");
            char c = st.s.charAt(st.i);
            if (c == '"') { st.i++; return sb.toString(); }
            if (c == '\\') {
                st.i++;
                if (st.i >= st.s.length()) throw new InvalidParamsNumber("invalid_params_number");
                char esc = st.s.charAt(st.i);
                switch (esc) {
                    case '"': sb.append('"'); st.i++; break;
                    case '\\': sb.append('\\'); st.i++; break;
                    case '/': sb.append('/'); st.i++; break;
                    case 'b': sb.append('\b'); st.i++; break;
                    case 'f': sb.append('\f'); st.i++; break;
                    case 'n': sb.append('\n'); st.i++; break;
                    case 'r': sb.append('\r'); st.i++; break;
                    case 't': sb.append('\t'); st.i++; break;
                    case 'u': {
                        if (st.i + 4 >= st.s.length()) throw new InvalidParamsNumber("invalid_params_number");
                        int cp;
                        try {
                            cp = Integer.parseInt(st.s.substring(st.i + 1, st.i + 5), 16);
                        } catch (NumberFormatException ex) {
                            throw new InvalidParamsNumber("invalid_params_number");
                        }
                        st.i += 5;
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (st.i + 6 >= st.s.length() || st.s.charAt(st.i) != '\\' || st.s.charAt(st.i + 1) != 'u') {
                                throw new InvalidParamsNumber("invalid_params_number");
                            }
                            int lo;
                            try {
                                lo = Integer.parseInt(st.s.substring(st.i + 2, st.i + 6), 16);
                            } catch (NumberFormatException ex) {
                                throw new InvalidParamsNumber("invalid_params_number");
                            }
                            if (!(lo >= 0xDC00 && lo <= 0xDFFF)) throw new InvalidParamsNumber("invalid_params_number");
                            sb.append((char) cp).append((char) lo);
                            st.i += 6;
                        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                            throw new InvalidParamsNumber("invalid_params_number");
                        } else {
                            sb.append((char) cp);
                        }
                        break;
                    }
                    default:
                        throw new InvalidParamsNumber("invalid_params_number");
                }
            } else {
                if (c < 0x20) throw new InvalidParamsNumber("invalid_params_number");
                sb.append(c);
                st.i++;
            }
        }
    }

    private static JNum parseNumber(ParseState st) {
        Matcher m = RAW_NUMBER_TOKEN.matcher(st.s);
        m.region(st.i, st.s.length());
        if (!m.lookingAt()) throw new InvalidParamsNumber("invalid_params_number");
        String lit = m.group();
        st.i = m.end();
        boolean isInt = !(lit.contains(".") || lit.contains("e") || lit.contains("E"));
        double v;
        try {
            v = Double.parseDouble(lit);
        } catch (NumberFormatException ex) {
            st.badNumbers.add(lit);
            v = 0.0;
        }
        if (!Double.isFinite(v) || significantDigits(lit) > 17 || exceedsIJSONIntegerBound(lit)) {
            st.badNumbers.add(lit);
        }
        return new JNum(v, isInt);
    }

    // §6.2 raw params scanner ----------------------------------------------------

    /** JCS (RFC 8785 §3.2.2.2) octet length of a decoded code point. */
    public static int jcsOctets(int cp) {
        if (cp == 0x22 || cp == 0x5C || cp == 0x08 || cp == 0x09 || cp == 0x0A || cp == 0x0C || cp == 0x0D) return 2;
        if (cp < 0x20) return 6;
        return utf8Len(cp);
    }

    /** @return int[]{max nesting depth, compact octet length} of raw params text. */
    public static int[] scanRawParams(String t) {
        int depth = 0, maxDepth = 0, length = 0;
        boolean inString = false;
        int i = 0;
        int n = t.length();
        while (i < n) {
            char ch = t.charAt(i);
            if (inString) {
                if (ch == '\\' && i + 1 < n) {
                    char nxt = t.charAt(i + 1);
                    if (nxt == 'u' && i + 5 < n) {
                        int cp;
                        try {
                            cp = Integer.parseInt(t.substring(i + 2, i + 6), 16);
                        } catch (NumberFormatException ex) {
                            length += 2;
                            i += 2;
                            continue;
                        }
                        int consumed = 6;
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            boolean ok = i + 12 < n && t.charAt(i + 6) == '\\' && t.charAt(i + 7) == 'u';
                            String loHex = ok ? t.substring(i + 8, i + 12) : "";
                            if (!ok || !loHex.chars().allMatch(c -> "0123456789abcdefABCDEF".indexOf(c) != -1)) {
                                throw new CanonicalJSONError("invalid_params_number: lone surrogate escape");
                            }
                            int lo = Integer.parseInt(loHex, 16);
                            if (!(lo >= 0xDC00 && lo <= 0xDFFF)) {
                                throw new CanonicalJSONError("invalid_params_number: lone surrogate escape");
                            }
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                            consumed = 12;
                        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                            throw new CanonicalJSONError("invalid_params_number: lone surrogate escape");
                        }
                        length += jcsOctets(cp);
                        i += consumed;
                        continue;
                    }
                    char dec;
                    switch (nxt) {
                        case 'n': dec = '\n'; break;
                        case 't': dec = '\t'; break;
                        case 'r': dec = '\r'; break;
                        case 'b': dec = '\b'; break;
                        case 'f': dec = '\f'; break;
                        default: dec = nxt;
                    }
                    length += jcsOctets(dec);
                    i += 2;
                    continue;
                }
                if (ch == '"') inString = false;
                int cp = t.codePointAt(i);
                if (Character.isSurrogate((char) cp)) {
                    throw new InvalidParamsNumber("invalid_params_number: lone surrogate in input");
                }
                length += utf8Len(cp);
                i += Character.charCount(cp);
                continue;
            }
            if (ch == '"') {
                inString = true;
                length += 1;
            } else if (ch == '{' || ch == '[') {
                depth++;
                maxDepth = Math.max(maxDepth, depth);
                length += 1;
            } else if (ch == '}' || ch == ']') {
                depth = Math.max(0, depth - 1);
                length += 1;
            } else if (ch == '-' || (ch >= '0' && ch <= '9')) {
                Matcher m = RAW_NUMBER_TOKEN.matcher(t);
                m.region(i, n);
                if (m.lookingAt()) {
                    String lit = m.group();
                    double num;
                    try {
                        num = Double.parseDouble(lit);
                    } catch (NumberFormatException ex) {
                        num = Double.NaN;
                    }
                    // §6.2 step 4 measures the JCS form: a non-finite received
                    // token cannot have one, so count its raw octets instead.
                    length += (Double.isFinite(num) ? canonicalNumber(num).length()
                            : lit.getBytes(StandardCharsets.UTF_8).length);
                    i = m.end();
                    continue;
                }
                length += utf8LenChar(t, i);
            } else if (!(ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r')) {
                length += utf8LenChar(t, i);
            }
            i++;
        }
        return new int[]{maxDepth, length};
    }
}