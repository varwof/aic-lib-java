package com.varwof.clc;

/**
 * Projects one natively verified action identity into the expected action type
 * under a pinned profile.  The projector belongs to the native verifier; the
 * CLC core does not parse foreign formats.
 */
@FunctionalInterface
public interface ActionProjector {
    ActionId project(ActionMappingProfile profile, ActionId input) throws Exception;
}
