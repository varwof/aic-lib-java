package com.varwof.aic;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Context during capability-plugin execution (Go {@code types.PluginContext}).
 *
 * <p>The optional HTTP fields mirror a request-facing gateway. {@code userPerm}
 * carries the legacy v1.4 object when a caller still has one; current callers
 * use {@link PrincipalAuthorization} and leave it null.</p>
 */
public final class PluginContext {

    public final Aic aic;
    public final Object userPerm;
    public final String target;
    public final String clientCn;
    public final List<String> roles;
    public final String agentId;
    public final String method;
    public final String path;
    public final Map<String, List<String>> query;
    public final Map<String, String> headers;
    public final byte[] body;

    private PluginContext(Builder b) {
        this.aic = b.aic;
        this.userPerm = b.userPerm;
        this.target = b.target;
        this.clientCn = b.clientCn;
        this.roles = b.roles == null ? List.of() : List.copyOf(b.roles);
        this.agentId = b.agentId;
        this.method = b.method;
        this.path = b.path;
        this.query = copyQuery(b.query);
        this.headers = b.headers == null ? Map.of() : Map.copyOf(b.headers);
        this.body = b.body == null ? null : b.body.clone();
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private Aic aic;
        private Object userPerm;
        private String target;
        private String clientCn;
        private List<String> roles;
        private String agentId;
        private String method;
        private String path;
        private Map<String, List<String>> query;
        private Map<String, String> headers;
        private byte[] body;

        public Builder aic(Aic value) {
            this.aic = value;
            return this;
        }

        public Builder userPerm(Object value) {
            this.userPerm = value;
            return this;
        }

        public Builder target(String value) {
            this.target = value;
            return this;
        }

        public Builder clientCn(String value) {
            this.clientCn = value;
            return this;
        }

        public Builder roles(List<String> value) {
            this.roles = value;
            return this;
        }

        public Builder agentId(String value) {
            this.agentId = value;
            return this;
        }

        public Builder method(String value) {
            this.method = value;
            return this;
        }

        public Builder path(String value) {
            this.path = value;
            return this;
        }

        public Builder query(Map<String, List<String>> value) {
            this.query = value;
            return this;
        }

        public Builder headers(Map<String, String> value) {
            this.headers = value;
            return this;
        }

        public Builder body(byte[] value) {
            this.body = value;
            return this;
        }

        public PluginContext build() {
            return new PluginContext(this);
        }
    }

    private static Map<String, List<String>> copyQuery(Map<String, List<String>> input) {
        if (input == null || input.isEmpty()) {
            return Map.of();
        }
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry : input.entrySet()) {
            out.put(entry.getKey(), entry.getValue() == null
                    ? List.of() : new ArrayList<>(entry.getValue()));
        }
        return out;
    }
}
