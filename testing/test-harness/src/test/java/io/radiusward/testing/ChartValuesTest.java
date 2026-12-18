/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * The Helm chart's values against what describes them: every key of {@code values.yaml} has an entry in
 * {@code values.schema.json}, so a value of the wrong type is refused and a misspelled key is not silently ignored,
 * and is named in {@code docs/operations/kubernetes.md}. A value added to the chart fails here until it has both.
 */
class ChartValuesTest {

    private static final Pattern KEY = Pattern.compile("^( *)([A-Za-z][A-Za-z0-9]*):(.*)$");

    private static Path root() {
        Path p = Path.of("").toAbsolutePath();
        while (p != null && !Files.exists(p.resolve("mvnw"))) {
            p = p.getParent();
        }
        return p;
    }

    /** A key of {@code values.yaml}: its path from the top, and whether it holds further keys. */
    private record Value(List<String> path, boolean parent) {
        String dotted() {
            return String.join(".", path);
        }

        String name() {
            return path.getLast();
        }
    }

    /** The keys of the chart's values file, by indentation; comments, lists and inline maps are values, not keys. */
    private static List<Value> values() throws IOException {
        List<String> lines = Files.readAllLines(root().resolve("deploy/helm/radiusward/values.yaml"));
        List<Value> out = new ArrayList<>();
        Deque<String> path = new ArrayDeque<>();
        Deque<Integer> indents = new ArrayDeque<>();
        for (String line : lines) {
            Matcher m = KEY.matcher(line);
            if (!m.matches()) {
                continue; // a comment, a blank line, a list item
            }
            int indent = m.group(1).length();
            while (!indents.isEmpty() && indents.peekLast() >= indent) {
                indents.removeLast();
                path.removeLast();
            }
            path.addLast(m.group(2));
            indents.addLast(indent);
            String rest = m.group(3).replaceAll("#.*", "").trim();
            out.add(new Value(List.copyOf(path), rest.isEmpty()));
        }
        return out;
    }

    @Test
    void everyValueIsInTheSchema() throws IOException {
        String schema = Files.readString(root().resolve("deploy/helm/radiusward/values.schema.json"));
        List<Value> values = values();
        assertThat(values).as("the values file was read").hasSizeGreaterThan(100);
        List<String> missing = new ArrayList<>();
        for (Value v : values) {
            if (insidePassedThrough(v)) {
                continue; // the schema describes the object, not what Kubernetes takes inside it
            }
            // the entry of a key follows its parent's in the file: found in order, each within what is left
            int at = 0;
            for (String key : v.path()) {
                at = schema.indexOf("\"" + key + "\": {", at);
                if (at < 0) {
                    missing.add(v.dotted());
                    break;
                }
                at++;
            }
        }
        assertThat(missing).as("values without an entry in values.schema.json").isEmpty();
    }

    @Test
    void everyValueIsNamedInTheKubernetesGuide() throws IOException {
        String guide = Files.readString(root().resolve("docs/operations/kubernetes.md"));
        List<String> missing = new ArrayList<>();
        for (Value v : values()) {
            if (insidePassedThrough(v)) {
                continue; // resources.requests.cpu and the like: documented as their object
            }
            boolean named = guide.contains("`" + v.dotted() + "`") // the whole path
                    || guide.contains("`" + v.dotted() + "[]`") // a list of entries
                    || (v.path().size() > 1
                            && Pattern.compile("`[A-Za-z.]*\\." + Pattern.quote(v.name()) + "`")
                                    .matcher(guide)
                                    .find()); // after its sibling in a row: `.tag`, `.tls.containerPort`
            if (!named && !v.parent()) {
                missing.add(v.dotted());
            }
        }
        assertThat(missing)
                .as("values docs/operations/kubernetes.md does not name")
                .isEmpty();
    }

    /** Objects the chart hands to Kubernetes as they are: described and documented as a whole, not key by key. */
    private static final List<String> PASSED_THROUGH = List.of("resources", "monitoringNamespaceSelector", "labels");

    /** Whether {@code v} is a key inside one of {@link #PASSED_THROUGH}. */
    private static boolean insidePassedThrough(Value v) {
        return v.path().subList(0, v.path().size() - 1).stream().anyMatch(PASSED_THROUGH::contains);
    }
}
