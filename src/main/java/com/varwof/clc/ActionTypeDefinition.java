package com.varwof.clc;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * The declared material field set of one action type (§4.2).
 *
 * <p>The relying party pins the definition source (§6.4 step 3).  Only the
 * declared fields enter the action identity; an undeclared field carries no
 * action identity at all, and a declared field that is missing makes the action
 * non-matchable.
 */
public record ActionTypeDefinition(String type, List<String> materialFields) {

    public ActionTypeDefinition {
        type = type == null ? "" : type;
        List<String> copy = new ArrayList<>();
        if (materialFields != null) {
            for (String field : materialFields) copy.add(field == null ? "" : field);
        }
        materialFields = List.copyOf(copy);
    }

    /** Checks the definition itself. */
    public void validate() {
        if (type.isEmpty()) {
            throw new ActionId.ActionShapeException("action_shape: action type required");
        }
        if (materialFields.isEmpty()) {
            throw new ActionId.ActionShapeException(
                    "action_shape: action type " + type + " declares no material fields");
        }
        Set<String> seen = new HashSet<>();
        for (String field : materialFields) {
            if (field.isEmpty()) {
                throw new ActionId.ActionShapeException("action_shape: empty material field name");
            }
            if (!seen.add(field)) {
                throw new ActionId.ActionShapeException(
                        "action_shape: duplicate material field \"" + field + "\"");
            }
        }
    }
}
