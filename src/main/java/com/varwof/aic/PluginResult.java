package com.varwof.aic;

import java.util.LinkedHashMap;
import java.util.Map;

/** Result of one capability-plugin execution (Go {@code types.PluginResult}). */
public record PluginResult(PluginDecision decision, String reason,
        Map<String, String> metadata) {

    public PluginResult {
        if (decision == null) {
            throw new AicException("plugin: decision is required");
        }
        metadata = metadata == null
                ? Map.of() : Map.copyOf(new LinkedHashMap<>(metadata));
    }

    public static PluginResult allow(String reason) {
        return new PluginResult(PluginDecision.ALLOW, reason == null ? "" : reason, Map.of());
    }

    public static PluginResult deny(String reason) {
        return new PluginResult(PluginDecision.DENY, reason == null ? "" : reason, Map.of());
    }
}
