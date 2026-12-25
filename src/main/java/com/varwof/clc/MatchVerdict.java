package com.varwof.clc;

/**
 * §6.4's decision about two action identities.
 *
 * <p>{@link #MATCH} means the evidence is about exactly this action;
 * {@link #NOT_EQUIVALENT} means both identities are comparable and differ;
 * {@link #INDETERMINATE} means the comparison cannot be made here (an invalid
 * identity, a different action type or a different suite).  An indeterminate
 * comparison is never a match.
 */
public enum MatchVerdict {
    MATCH,
    NOT_EQUIVALENT,
    INDETERMINATE
}
