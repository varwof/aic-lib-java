package com.varwof.aic;

/** A capability plugin (Go {@code types.CapabilityPlugin}). */
public interface CapabilityPlugin {

    /** The capability scheme this plugin serves. */
    String scheme();

    /** Execute the plugin for an already-authorized capability. */
    PluginResult execute(Capability cap, PluginContext ctx);
}
