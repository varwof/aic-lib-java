package com.varwof.clc;

/**
 * A relying-party-pinned Action-Mapping Profile (§6.4).
 *
 * <p>The profile names a projection by its content hash.  A profile without a
 * usable digest cannot be pinned, and an unpinned profile establishes nothing.
 */
public record ActionMappingProfile(String id, ActionId.Digest digest) {

    public ActionMappingProfile {
        id = id == null ? "" : id;
    }

    /** Reports whether the profile is usable as a relying-party pin. */
    public boolean pinned() {
        return !id.isEmpty() && digest != null && digest.usable();
    }
}
