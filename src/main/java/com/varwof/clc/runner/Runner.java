package com.varwof.clc.runner;

import com.varwof.clc.ClcJson;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Shared helpers for the CLC-v1 corpora runners. */
public final class Runner {

    private Runner() {}

    /** Resolve a corpus path: env override wins, else the sibling capability clone. */
    public static String corpusPath(String envVar, String relative) {
        String env = System.getenv(envVar);
        if (env != null && !env.isEmpty()) return env;
        String home = System.getProperty("clc.home");
        if (home != null && !home.isEmpty()) return home + relative;
        return ".." + relative;
    }

    public static List<Object> loadJsonArray(String path) {
        Object doc = loadJson(path);
        if (!(doc instanceof List)) throw new IllegalArgumentException("not a JSON array: " + path);
        return (List<Object>) doc;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> loadJsonObject(String path) {
        Object doc = loadJson(path);
        if (!(doc instanceof Map)) throw new IllegalArgumentException("not a JSON object: " + path);
        return (Map<String, Object>) doc;
    }

    public static Object loadJson(String path) {
        try {
            String text = Files.readString(Paths.get(path), StandardCharsets.UTF_8);
            return ClcJson.parseJson(text, new ArrayList<>(), new ArrayList<>());
        } catch (IOException e) {
            throw new RuntimeException("cannot read " + path + ": " + e.getMessage(), e);
        }
    }

    public static String canonicalReason(String reason) {
        if (reason == null || reason.isEmpty()) return "";
        int idx = reason.indexOf(':');
        return idx == -1 ? reason : reason.substring(0, idx);
    }

    public static String pad(String s, int w) {
        if (s.length() >= w) return s;
        StringBuilder sb = new StringBuilder(s);
        while (sb.length() < w) sb.append(' ');
        return sb.toString();
    }
}