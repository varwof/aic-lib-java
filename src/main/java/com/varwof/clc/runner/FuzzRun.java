package com.varwof.clc.runner;

import com.varwof.clc.Clc;
import com.varwof.clc.ClcJson;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CLC differential fuzz runner for the Java port.
 *
 * Mirrors fuzz/run_py.py exactly:
 *   - raw_path:     §6.2 raw-text normalization via validateRawParams, then a
 *                   fresh strict decode and authorizeSet.
 *   - decoded_path: strict decode of the same text, then authorizeSet directly
 *                   (a lone-surrogate escape / structural failure is the same
 *                   stable denial Python produces via its permissive decode +
 *                   validate_params, so a decode exception maps to
 *                   invalid_params_number).
 *   - canonical_sha256: sha256 of canonicalJson(decoded params value); "" when
 *                   no value is producible.
 *
 * Emits result JSONL:
 *   {"id":..., "impl":"java",
 *    "raw_path":{"verdict":...,"reason":...},
 *    "decoded_path":{"verdict":...,"reason":...},
 *    "canonical_sha256":"..."}
 * On an uncaught exception it emits an {"id","impl":"java","error"} row and
 * continues (compare.py reports those under "unstable").
 *
 * Usage: FuzzRun <cases.jsonl>
 */
public class FuzzRun {

    public static void main(String[] args) throws Exception {
        Path src = Path.of(args.length > 0 ? args[0] : "cases.jsonl");
        for (String line : Files.readAllLines(src, StandardCharsets.UTF_8)) {
            line = line.strip();
            if (line.isEmpty()) continue;
            String cid = "?";
            Map<String, Object> res;
            try {
                Map<String, Object> caseMap = envelope(line);
                if (caseMap.get("id") != null) cid = String.valueOf(caseMap.get("id"));
                res = evalCase(caseMap);
            } catch (Throwable t) {
                res = new LinkedHashMap<>();
                res.put("id", cid);
                res.put("impl", "java");
                res.put("error", t.getClass().getSimpleName() + ": " + t.getMessage());
            }
            System.out.println(serialize(res));
        }
    }

    /** Parse the case envelope (written by gen_cases.py with ensure_ascii=True). */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> envelope(String line) {
        return (Map<String, Object>) ClcJson.parseJson(line, new ArrayList<>(), new ArrayList<>());
    }

    private static List<Map<String, Object>> effectiveGrants(Map<String, Object> caseMap) {
        Object g = caseMap.get("grants");
        if (g != null) return (List<Map<String, Object>>) (List<?>) g;
        Object grant = caseMap.get("grant");
        return new ArrayList<>(List.of((Map<String, Object>) grant)); // null ok
    }

    private static Map<String, Object> evalCase(Map<String, Object> caseMap) throws Exception {
        Object rawObj = caseMap.get("raw");
        String raw = rawObj == null ? null : String.valueOf(rawObj);
        boolean noParams = Boolean.TRUE.equals(caseMap.get("no_params"));
        Object rawB64 = caseMap.get("raw_b64");
        if (rawB64 != null) {
            byte[] bytes = Base64.getDecoder().decode(String.valueOf(rawB64));
            raw = decodeUtf8SurrogateEscape(bytes);
        }
        String opId = String.valueOf(caseMap.get("op_id"));
        List<Map<String, Object>> grants = effectiveGrants(caseMap);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", String.valueOf(caseMap.get("id")));
        out.put("impl", "java");

        Map<String, Object> op;
        if (noParams) {
            op = opWith(opId, null);
            out.put("raw_path", authorize(grants, op));
        } else {
            String code = "";
            try {
                Clc.validateRawParams(raw);
            } catch (ClcJson.CLCError e) {
                code = Clc.canonicalReason(e.getMessage());
            }
            if (!code.isEmpty()) {
                Map<String, Object> d = new LinkedHashMap<>();
                d.put("verdict", "deny");
                d.put("reason", code);
                out.put("raw_path", d);
            } else {
                Object params = null;
                try {
                    params = ClcJson.parseJson(raw, new ArrayList<>(), new ArrayList<>());
                } catch (ClcJson.CLCError e) {
                    params = null;
                }
                if (params == null) {
                    Map<String, Object> d = new LinkedHashMap<>();
                    d.put("verdict", "deny");
                    d.put("reason", "invalid_params_number");
                    out.put("raw_path", d);
                } else {
                    out.put("raw_path", authorize(grants, opWith(opId, params)));
                }
            }
        }

        // ---- decoded object path ------------------------------------------------
        Object decodedParams = null;
        boolean decodedOk = false;
        if (noParams) {
            out.put("decoded_path", authorize(grants, opWith(opId, null)));
            decodedOk = true;
        } else {
            try {
                decodedParams = ClcJson.parseJson(raw, new ArrayList<>(), new ArrayList<>());
                out.put("decoded_path", authorize(grants, opWith(opId, decodedParams)));
                decodedOk = true;
            } catch (Throwable t) {
                Map<String, Object> d = new LinkedHashMap<>();
                d.put("verdict", "deny");
                d.put("reason", "invalid_params_number");
                out.put("decoded_path", d);
            }
        }

        // ---- value-layer canonical digest ----------------------------------------
        try {
            String sha = "";
            if (noParams) {
                sha = ClcJson.sha256Hex(ClcJson.canonicalJson(null));
            } else if (decodedOk && decodedParams instanceof Map) {
                sha = ClcJson.sha256Hex(ClcJson.canonicalJson(decodedParams));
            }
            out.put("canonical_sha256", sha);
        } catch (Throwable t) {
            out.put("canonical_sha256", "");
        }
        return out;
    }

    private static Map<String, Object> opWith(String opId, Object params) {
        Map<String, Object> op = new LinkedHashMap<>();
        op.put("id", opId);
        if (params != null) op.put("params", params);
        return op;
    }

    /** authorize mirrors run_py._authorize: only CLCError is a clean denial. */
    private static Map<String, Object> authorize(List<Map<String, Object>> grants, Map<String, Object> op) {
        try {
            Map<String, Object> res = Clc.authorizeSet(grants, op);
            Map<String, Object> pr = new LinkedHashMap<>();
            pr.put("verdict", String.valueOf(res.get("verdict")));
            Object reason = res.get("reason");
            pr.put("reason", Clc.canonicalReason(reason == null ? "" : String.valueOf(reason)));
            Object un = res.get("unresolved");
            if (un instanceof List && !((List<?>) un).isEmpty()) {
                pr.put("unresolved", un);
            }
            return pr;
        } catch (ClcJson.CLCError e) {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("verdict", "deny");
            d.put("reason", Clc.canonicalReason(e.getMessage()));
            return d;
        }
        // any other exception propagates to the per-case handler -> error row
    }

    /**
     * Python's surrogateescape: valid UTF-8 sequences decode normally; each
     * invalid / overlong / surrogate byte becomes U+DC00+byte (a lone
     * surrogate), matching run_py.py's bytes.decode("utf-8", surrogateescape).
     */
    static String decodeUtf8SurrogateEscape(byte[] buf) {
        StringBuilder out = new StringBuilder(buf.length);
        int n = buf.length;
        for (int i = 0; i < n;) {
            int b = buf[i] & 0xFF;
            if (b < 0x80) {
                out.append((char) b);
                i++;
                continue;
            }
            int len = 0;
            int code = 0;
            if ((b & 0xE0) == 0xC0) { len = 2; code = b & 0x1F; }
            else if ((b & 0xF0) == 0xE0) { len = 3; code = b & 0x0F; }
            else if ((b & 0xF8) == 0xF0) { len = 4; code = b & 0x07; }
            if (len == 0 || i + len > n) {
                out.append((char) (0xDC00 + b));
                i++;
                continue;
            }
            boolean ok = true;
            for (int j = 1; j < len; j++) {
                int cb = buf[i + j] & 0xFF;
                if ((cb & 0xC0) != 0x80) { ok = false; break; }
                code = (code << 6) | (cb & 0x3F);
            }
            if (!ok) {
                out.append((char) (0xDC00 + b));
                i++;
                continue;
            }
            int min = len == 2 ? 0x80 : len == 3 ? 0x800 : 0x10000;
            if (code < min || code > 0x10FFFF || (code >= 0xD800 && code <= 0xDFFF)) {
                out.append((char) (0xDC00 + b));
                i++;
                continue;
            }
            if (code <= 0xFFFF) {
                out.append((char) code);
            } else {
                code -= 0x10000;
                out.append((char) (0xD800 + (code >> 10)));
                out.append((char) (0xDC00 + (code & 0x3FF)));
            }
            i += len;
        }
        return out.toString();
    }

    /** ASCII-safe JSON string for a single logical line (Python ensure_ascii). */
    private static String escape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20 || c > 0x7E) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.append('"').toString();
    }

    private static String serialize(Map<String, Object> m) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Object> e : m.entrySet()) {
            if (!first) sb.append(",");
            first = false;
            sb.append(escape(e.getKey())).append(':');
            Object v = e.getValue();
            if (v == null) {
                sb.append("null");
            } else if (v instanceof Map) {
                sb.append(serialize((Map<String, Object>) v));
            } else if (v instanceof List) {
                sb.append('[');
                boolean f2 = true;
                for (Object o : (List<?>) v) {
                    if (!f2) sb.append(",");
                    f2 = false;
                    sb.append(o == null ? "null" : escape(String.valueOf(o)));
                }
                sb.append(']');
            } else {
                sb.append(escape(String.valueOf(v)));
            }
        }
        return sb.append('}').toString();
    }
}