package com.varwof.clc;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A typed, suite-tagged content identity for the material content of one action
 * (§4.2, §4.3, §6.4).
 *
 * <p>Only the action type's declared material fields enter the digest; an
 * undeclared field carries no action identity, and a declared field that is
 * absent makes the action non-matchable.  The identifier is the language's own
 * projection identity, not a CAID: a mapping to a CAID needs a relying-party
 * pinned Action-Mapping Profile and is never assumed to be the same string.
 *
 * <p>Matching is content correlation only.  It validates no signature and
 * authorizes nothing; anything it cannot decide is {@link MatchVerdict#INDETERMINATE},
 * which consumers must treat as "not matched".
 */
public final class ActionId {

    /** The only canonicalization+digest suite defined in v1. */
    public static final String SUITE_JCS_SHA256 = "jcs-sha256";
    /** Digest algorithm emitted for {@link #SUITE_JCS_SHA256}. */
    public static final String DIGEST_ALG_SHA256 = "sha-256";

    private static final String PREFIX = "clc-action:1";
    private static final int SHA256_SIZE = 32;

    /** The identifier's action type. */
    public final String type;
    /** The canonicalization+digest suite. */
    public final String suite;
    /** The material-projection digest. */
    public final Digest digest;

    public ActionId(String type, String suite, Digest digest) {
        this.type = type == null ? "" : type;
        this.suite = suite == null ? "" : suite;
        this.digest = digest;
    }

    /**
     * A hash over a canonical byte string, in the same shape the record layer
     * uses ({@code alg} plus raw bytes).  Kept inside the CLC core so this class
     * does not depend on the audit layer.
     */
    public static final class Digest {
        public final String alg;
        private final byte[] value;

        public Digest(String alg, byte[] value) {
            this.alg = alg == null ? "" : alg;
            this.value = value == null ? new byte[0] : value.clone();
        }

        public byte[] value() {
            return value.clone();
        }

        public boolean usable() {
            return !alg.isEmpty() && value.length > 0;
        }

        public String hex() {
            StringBuilder sb = new StringBuilder(value.length * 2);
            for (byte b : value) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16))
                        .append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Digest d)) return false;
            return alg.equals(d.alg) && Arrays.equals(value, d.value);
        }

        @Override
        public int hashCode() {
            return 31 * alg.hashCode() + Arrays.hashCode(value);
        }

        @Override
        public String toString() {
            return alg + ":" + hex();
        }
    }

    /** A malformed action, type definition or identifier string. */
    public static final class ActionShapeException extends ClcJson.CLCError {
        public ActionShapeException(String reason) { super(reason); }
    }

    /** An unknown canonicalization+digest suite. */
    public static final class ActionSuiteException extends ClcJson.CLCError {
        public ActionSuiteException(String reason) { super(reason); }
    }

    /** A declared material field is absent. */
    public static final class ActionNotMatchableException extends ClcJson.CLCError {
        public ActionNotMatchableException(String reason) { super(reason); }
    }

    /** A mapping profile dropped or altered material content. */
    public static final class ActionProjectionLossyException extends ClcJson.CLCError {
        public ActionProjectionLossyException(String reason) { super(reason); }
    }

    private static ActionShapeException shape(String detail) {
        return new ActionShapeException("action_shape: " + detail);
    }

    private static ActionSuiteException badSuite(String suite) {
        return new ActionSuiteException("action_suite: \"" + suite + "\"");
    }

    private static ActionNotMatchableException notMatchable(String field, String type) {
        return new ActionNotMatchableException(
                "action_not_matchable: material field \"" + field + "\" absent for " + type);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ActionId a)) return false;
        return type.equals(a.type) && suite.equals(a.suite)
                && Objects.equals(digest, a.digest);
    }

    @Override
    public int hashCode() {
        return Objects.hash(type, suite, digest);
    }

    /** Renders {@code clc-action:1:<type>:<suite>:<digest-b64url>}. */
    @Override
    public String toString() {
        byte[] value = digest == null ? new byte[0] : digest.value();
        return PREFIX + ":" + type + ":" + suite + ":" + ClcJson.b64url(value);
    }

    /** Checks the identifier's own shape. */
    public void validate() {
        if (type.isEmpty()) throw shape("action type required");
        if (!SUITE_JCS_SHA256.equals(suite)) throw badSuite(suite);
        if (digest == null || !digest.usable()) throw shape("action digest required");
        if (digest.value().length != SHA256_SIZE) {
            throw shape(suite + " digest must be " + SHA256_SIZE + " bytes, got "
                    + digest.value().length);
        }
    }

    /** Parses the string form. */
    public static ActionId parse(String s) {
        String text = s == null ? "" : s;
        String[] parts = text.split(":", -1);
        if (parts.length != 5 || !"clc-action".equals(parts[0]) || !"1".equals(parts[1])) {
            throw shape("\"" + text + "\"");
        }
        String encoded = parts[4];
        // Go's RawURLEncoding rejects padding and the standard alphabet; the
        // JDK URL decoder is more permissive, so reject those spellings first.
        if (encoded.indexOf('=') >= 0 || encoded.indexOf('+') >= 0
                || encoded.indexOf('/') >= 0 || encoded.length() % 4 == 1) {
            throw shape("digest is not base64url: \"" + text + "\"");
        }
        byte[] raw;
        try {
            raw = Base64.getUrlDecoder().decode(encoded);
        } catch (IllegalArgumentException e) {
            throw shape("digest is not base64url: \"" + text + "\"");
        }
        ActionId id = new ActionId(parts[2], parts[3],
                new Digest(digestAlgOf(parts[3]), raw));
        id.validate();
        return id;
    }

    private static String digestAlgOf(String suite) {
        return SUITE_JCS_SHA256.equals(suite) ? DIGEST_ALG_SHA256 : "";
    }

    /**
     * Projects the action onto the type's material field set and returns its
     * typed identity.  A declared field that is absent makes the action
     * non-matchable.
     */
    public static ActionId compute(ActionTypeDefinition definition, String suite,
                                   Map<String, Object> action) {
        definition.validate();
        if (!SUITE_JCS_SHA256.equals(suite)) throw badSuite(suite);
        Map<String, Object> projection = materialProjection(definition, action);
        byte[] sum = sha256(ClcJson.canonicalJson(projection)
                .getBytes(StandardCharsets.UTF_8));
        return new ActionId(definition.type(), suite,
                new Digest(digestAlgOf(suite), sum));
    }

    /** Alias for {@link #compute} matching the Go name. */
    public static ActionId computeActionId(ActionTypeDefinition definition, String suite,
                                           Map<String, Object> action) {
        return compute(definition, suite, action);
    }

    /**
     * Returns exactly the map that {@link #compute} hashes, so a caller can
     * disclose what entered the identity (and nothing else did).
     */
    public static Map<String, Object> materialProjection(ActionTypeDefinition definition,
                                                         Map<String, Object> action) {
        definition.validate();
        Map<String, Object> source = action == null ? Map.of() : action;
        Map<String, Object> out = new LinkedHashMap<>();
        for (String field : definition.materialFields()) {
            if (!source.containsKey(field)) throw notMatchable(field, definition.type());
            out.put(field, source.get(field));
        }
        return out;
    }

    /**
     * Per-field digests of the material projection in deterministic order —
     * what an Action-Mapping Profile may project without losing identity.
     */
    public static List<String> materialFieldDigest(ActionTypeDefinition definition,
                                                   Map<String, Object> action) {
        Map<String, Object> projection = materialProjection(definition, action);
        List<String> fields = new ArrayList<>(projection.keySet());
        fields.sort((a, b) -> Arrays.compareUnsigned(
                a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8)));
        List<String> out = new ArrayList<>(fields.size());
        for (String field : fields) {
            String canonical = ClcJson.canonicalJson(projection.get(field));
            out.add(field + ":" + ClcJson.sha256Hex(canonical));
        }
        return out;
    }

    /**
     * Compares a natively verified evidence identity with the executor's
     * observed identity.  Anything it cannot decide is
     * {@link MatchVerdict#INDETERMINATE}.
     */
    public static MatchVerdict match(ActionId observed, ActionId evidence) {
        if (!valid(observed) || !valid(evidence)) return MatchVerdict.INDETERMINATE;
        if (!observed.type.equals(evidence.type) || !observed.suite.equals(evidence.suite)) {
            return MatchVerdict.INDETERMINATE;
        }
        return Objects.equals(observed.digest, evidence.digest)
                ? MatchVerdict.MATCH : MatchVerdict.NOT_EQUIVALENT;
    }

    private static boolean valid(ActionId id) {
        if (id == null) return false;
        try {
            id.validate();
            return true;
        } catch (ClcJson.CLCError e) {
            return false;
        }
    }

    /**
     * Applies a pinned profile and compares the projection with the expected
     * identity.  Every failure mode — unpinned profile, projector error, or a
     * projection that changes material content — is indeterminate, never a
     * match.
     */
    public static MatchVerdict mapAndMatch(ActionMappingProfile profile,
                                           ActionProjector projector,
                                           ActionId evidence, ActionId expected) {
        if (profile == null || !profile.pinned() || projector == null) {
            return MatchVerdict.INDETERMINATE;
        }
        ActionId projected;
        try {
            projected = projector.project(profile, evidence);
        } catch (Exception e) {
            return MatchVerdict.INDETERMINATE;
        }
        if (projected == null || expected == null
                || !projected.type.equals(expected.type)
                || !projected.suite.equals(expected.suite)) {
            return MatchVerdict.INDETERMINATE;
        }
        return match(expected, projected);
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
