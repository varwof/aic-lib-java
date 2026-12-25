package com.varwof.clc.runner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * Runs the §13.8.1 obligations 6 and 7 (rev CLC-1.18) over the profile
 * declaration file, on the Java side.
 *
 * <p>This mirrors {@code register/internal/crosswalkvectors/profiles.go}: the
 * rule is pinned by data plus a decision procedure, and the decision procedure
 * runs in more than one implementation.  Both implementations share an author,
 * so this is regression evidence, not the independent-implementation bar of
 * Section 12.
 *
 * <ul>
 *   <li>obligation 6 — a profile that concludes a chain result from adjacent
 *       pairs alone declares its transitivity basis; a profile that makes no
 *       such claim declares none;</li>
 *   <li>obligation 7 — a carrier's conjunctive field is routed to the
 *       constraint union or to the carrier, never reported as containment;</li>
 *   <li>coverage — one declaration per profile the two cross-walk corpora
 *       use, and none for a profile they do not.</li>
 * </ul>
 */
public class ProfileDeclarationsTest {

    private static final Set<String> BASES =
            new HashSet<>(List.of("definition-derived", "mechanically-checkable", "asserted"));

    private static String declarationsPath() {
        return Runner.corpusPath("CLC_PROFILE_DECLARATIONS",
                "/capability/data/_vectors/clc-v1/profile-declarations.json");
    }

    /** The obligation-6 and obligation-7 decision procedure. */
    @SuppressWarnings("unchecked")
    private static List<String> check(Map<String, Object> d) {
        List<String> issues = new ArrayList<>();
        if (isBlank(str(d.get("profile")))) issues.add("missing-profile");

        Map<String, Object> cc = d.get("chain_check") instanceof Map
                ? (Map<String, Object>) d.get("chain_check") : Map.of();
        boolean relies = bool(cc.get("relies_on_transitivity"));
        boolean iterates = bool(cc.get("iterates_hops"));
        String basis = str(cc.get("basis"));
        String domain = str(cc.get("domain"));
        String procedure = str(cc.get("procedure"));
        String argument = str(cc.get("argument"));

        if (relies) {
            if (!iterates) issues.add("transitivity-without-iteration");
            if (basis == null || basis.isEmpty()) {
                issues.add("basis-missing");
            } else if (!BASES.contains(basis)) {
                issues.add("unknown-basis");
            } else if ("definition-derived".equals(basis)) {
                if (domain == null || domain.isEmpty() || argument == null || argument.isEmpty()) {
                    issues.add("domain-or-argument-missing");
                }
            } else if ("mechanically-checkable".equals(basis)) {
                if (domain == null || domain.isEmpty() || procedure == null || procedure.isEmpty()) {
                    issues.add("domain-or-procedure-missing");
                }
            }
        } else if (basis != null && !basis.isEmpty()) {
            issues.add("basis-without-claim");
        }

        Map<String, Object> ua = d.get("union_axis") instanceof Map
                ? (Map<String, Object>) d.get("union_axis") : Map.of();
        String routed = str(ua.get("routed_to"));
        int fields = ua.get("fields") instanceof List ? ((List<Object>) ua.get("fields")).size() : 0;
        if ("constraint-union".equals(routed) || "carrier-enforced".equals(routed)) {
            if (fields == 0) issues.add("union-axis-fields-mismatch");
        } else if ("not-applicable".equals(routed)) {
            if (fields != 0) issues.add("union-axis-fields-mismatch");
        } else {
            issues.add("union-axis-misrouted");
        }
        return issues;
    }

    @Test
    public void declarationsConformAndCoverTheCorpora() {
        String path = declarationsPath();
        assumeTrue(new File(path).isFile(), "profile declarations unavailable: " + path);
        Map<String, Object> doc = Runner.loadJsonObject(path);
        assertEquals("clc-profile-declarations-v1", str(doc.get("schema")));

        List<Object> decls = asList(doc.get("declarations"));
        assertTrue(decls.size() > 0, "no declarations");
        Set<String> seen = new HashSet<>();
        for (Object o : decls) {
            Map<String, Object> dec = asMap(o);
            String profile = str(dec.get("profile"));
            assertTrue(seen.add(profile), "duplicate declaration for " + profile);
            assertEquals(List.of(), check(dec), "obligation 6/7 violated by " + profile);
        }

        Set<String> used = profilesInCorpora();
        assertEquals(used, seen, "declarations must cover exactly the profiles the corpora use");

        List<Object> examples = asList(doc.get("examples"));
        assertTrue(examples.size() > 0, "no illustrative declaration pins the accept path");
        for (Object o : examples) {
            Map<String, Object> ex = asMap(o);
            assertEquals(List.of(), check(ex), "example declaration refused: " + str(ex.get("profile")));
        }

        List<Object> negatives = asList(doc.get("negative_cases"));
        assertTrue(negatives.size() > 0, "no negative cases");
        for (Object o : negatives) {
            Map<String, Object> nc = asMap(o);
            List<String> got = check(asMap(nc.get("declaration")));
            assertTrue(got.contains(str(nc.get("want"))),
                    nc.get("id") + ": want " + nc.get("want") + ", got " + got);
        }
    }

    private static Set<String> profilesInCorpora() {
        Set<String> used = new HashSet<>();
        for (String rel : List.of(
                "/capability/data/_vectors/clc-v1/crosswalk-vectors.json",
                "/capability/data/_vectors/clc-d/containment-crosswalk-vectors.json")) {
            String p = Runner.corpusPath("CLC_CROSSWALK_CORPUS_HOME", rel);
            if (!new File(p).isFile()) {
                p = Runner.corpusPath("CLC_CROSSWALK_CORPUS_HOME",
                        rel.replace("/capability", "/../capability"));
            }
            assumeTrue(new File(p).isFile(), "corpus unavailable: " + p);
            for (Object o : Runner.loadJsonArray(p)) {
                String profile = str(asMap(o).get("profile"));
                if (profile != null && !profile.isEmpty()) used.add(profile);
            }
        }
        return used;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> asList(Object o) {
        return o instanceof List ? (List<Object>) o : List.of();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return o instanceof Map ? (Map<String, Object>) o : new LinkedHashMap<>();
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }

    private static boolean bool(Object o) {
        return Boolean.TRUE.equals(o);
    }

    private static boolean isBlank(String s) {
        return s == null || s.isEmpty();
    }
}
