package com.varwof.aic;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Thread-safe capability-plugin registry (Go {@code types.PluginRegistry}).
 * Registration is by scheme; duplicate schemes are rejected rather than
 * silently replacing a policy.
 */
public final class PluginRegistry {

    private final Map<String, CapabilityPlugin> plugins = new LinkedHashMap<>();
    private static final PluginRegistry GLOBAL = new PluginRegistry();

    /** Register a plugin; duplicate or empty schemes fail closed. */
    public synchronized void register(CapabilityPlugin plugin) {
        if (plugin == null) {
            throw new AicException("plugin: nil plugin");
        }
        String scheme = plugin.scheme();
        if (scheme == null || scheme.isEmpty()) {
            throw new AicException("plugin: empty scheme");
        }
        if (plugins.containsKey(scheme)) {
            throw new AicException("plugin: scheme \"" + scheme + "\" already registered");
        }
        plugins.put(scheme, plugin);
    }

    /** Find a plugin by scheme. */
    public synchronized CapabilityPlugin find(String scheme) {
        CapabilityPlugin plugin = plugins.get(scheme);
        if (plugin == null) {
            throw new AicException("plugin: no plugin for scheme \"" + scheme + "\"");
        }
        return plugin;
    }

    /** Find and execute in one call. */
    public PluginResult execute(String scheme, Capability cap, PluginContext ctx) {
        return find(scheme).execute(cap, ctx);
    }

    /** Clear the registry. */
    public synchronized void reset() {
        plugins.clear();
    }

    public synchronized int size() {
        return plugins.size();
    }

    public synchronized List<String> keys() {
        return List.copyOf(new ArrayList<>(plugins.keySet()));
    }

    // ---- process-wide registry ----

    public static void registerPlugin(CapabilityPlugin plugin) {
        GLOBAL.register(plugin);
    }

    public static CapabilityPlugin findPlugin(String scheme) {
        return GLOBAL.find(scheme);
    }

    public static PluginResult executePlugin(String scheme, Capability cap,
            PluginContext ctx) {
        return GLOBAL.execute(scheme, cap, ctx);
    }

    /** Testing only. */
    public static void resetPlugins() {
        GLOBAL.reset();
    }

    public static int globalSize() {
        return GLOBAL.size();
    }

    public static List<String> globalKeys() {
        return GLOBAL.keys();
    }
}
