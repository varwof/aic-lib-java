package com.varwof.aic;

/**
 * Deployment-side signature algorithm policy for AIC validation. Mirrors Go
 * {@code types.AlgorithmPolicy}; the zero policy imposes no extra restriction.
 */
public record AlgorithmPolicy(boolean requirePQC) {
    public static AlgorithmPolicy none() {
        return new AlgorithmPolicy(false);
    }

    public static AlgorithmPolicy pqcRequired() {
        return new AlgorithmPolicy(true);
    }
}
