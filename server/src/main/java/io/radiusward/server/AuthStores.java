/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.CredentialVerifier;
import io.radiusward.auth.CredentialVerifierProvider;
import io.radiusward.auth.IdentityStore;
import io.radiusward.auth.IdentityStoreProvider;
import io.radiusward.auth.StoreContext;
import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.radius.codec.AttributeText;
import io.radiusward.radius.dictionary.AttributeDef;
import io.radiusward.radius.dictionary.Dictionary;
import io.radiusward.radius.dictionary.VendorDef;
import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.stream.Stream;
import org.agrona.collections.IntHashSet;
import org.agrona.collections.Object2ObjectHashMap;

/**
 * The identity stores of a RADIUS server ({@code auth.stores}, {@code auth.store.<name>.*}), created through
 * {@link IdentityStoreProvider}s on the class path and in {@code auth.plugins.dir}, and which of them answer each NAS
 * entry ({@code nas.<name>.auth.stores}, default all, in order).
 *
 * @param chap stores where CHAP may use the cleartext password ({@code auth.store.<name>.chap = true})
 * @param verifiers credential verifiers by name ({@code auth.verifiers}, {@code auth.verifier.<name>.*}, ADR 0025)
 * @param storeVerifiers the verifier that checks the users of a store without a password of their own ({@code
 *     auth.store.<name>.verifier})
 * @param mschap stores where MS-CHAP may derive the NT hash from the cleartext password
 *     ({@code auth.store.<name>.mschap = true}); {@code NT-Password} needs no opt-in
 * @param bcryptMaxCost the highest bcrypt cost verified ({@code auth.bcrypt.max.cost}); a stored hash above it is
 *     rejected instead of occupying a worker for seconds
 * @param replyVendors per NAS entry, the vendors whose attributes its replies may carry ({@code nas.<name>.reply.vendors},
 *     by default from {@code nas.<name>.vendor}); a NAS entry without one gets every reply item
 * @param plugins the providers given in code (an embedded server), kept for the next reload
 */
record AuthStores(
        Map<String, IdentityStore> stores,
        List<String> order,
        Map<String, List<String>> perNas,
        Map<String, Boolean> chap,
        Duration cacheTtl,
        int cacheMax,
        int bcryptMaxCost,
        Map<String, IntHashSet> replyVendors,
        Map<String, Boolean> mschap,
        Map<String, CredentialVerifier> verifiers,
        Map<String, String> storeVerifiers,
        EapConfig eap,
        AuthPlugins plugins)
        implements AutoCloseable {

    /** Vendors whose attributes a NAS of this vendor also understands (Juniper's E-series / ERX attributes). */
    private static final Map<String, List<Integer>> RELATED = Map.of("juniper", List.of(4874));

    static AuthStores from(Config config, int workers) {
        return from(config, workers, null);
    }

    /**
     * @param dictionary checks reply items where a store reads its users up front, and resolves vendor names;
     *     {@code null} skips both (tests)
     */
    static AuthStores from(Config config, int workers, Dictionary dictionary) {
        return from(config, workers, dictionary, AuthPlugins.NONE);
    }

    /**
     * What {@code auth.*} and the NAS entries ask for, read and cross-checked without loading a plug-in or opening a
     * store: the stores in order with their type and settings, the verifiers, and which stores each NAS entry asks.
     *
     * @param stores by name, in {@code auth.stores} order
     * @param verifiers by name, in {@code auth.verifiers} order
     * @param perNas the stores of the NAS entries that name their own ({@code nas.<name>.auth.stores})
     */
    record Plan(
            java.util.SequencedMap<String, Store> stores,
            java.util.SequencedMap<String, Verifier> verifiers,
            Map<String, List<String>> perNas) {

        /**
         * One identity store: {@code auth.store.<name>.*}.
         *
         * @param verifier the verifier that checks its users when they have no password of their own, or {@code null}
         */
        record Store(String type, Map<String, String> settings, boolean chap, boolean mschap, String verifier) {}

        /** One credential verifier: {@code auth.verifier.<name>.*}. */
        record Verifier(String type, Map<String, String> settings) {}
    }

    /** Reads and cross-checks {@link Plan}: every name a store, a NAS entry or a store's verifier refers to exists. */
    static Plan plan(Config config) {
        List<String> names = config.list("auth.stores", List.of());
        if (names.isEmpty()) {
            throw new ConfigException("auth.stores: name at least one identity store (auth.store.<name>.type)");
        }
        java.util.SequencedMap<String, Plan.Verifier> verifiers = new java.util.LinkedHashMap<>();
        for (String name : config.list("auth.verifiers", List.of())) {
            String prefix = "auth.verifier." + name + ".";
            verifiers.put(name, new Plan.Verifier(config.string(prefix + "type"), Map.copyOf(config.subset(prefix))));
        }
        java.util.SequencedMap<String, Plan.Store> stores = new java.util.LinkedHashMap<>();
        for (String name : names) {
            String prefix = "auth.store." + name + ".";
            Map<String, String> settings = Map.copyOf(config.subset(prefix));
            String verifier = settings.get("verifier");
            if (verifier != null && !verifiers.containsKey(verifier)) {
                throw new ConfigException(prefix + "verifier: unknown verifier " + verifier + " (auth.verifiers: "
                        + verifiers.keySet() + ")");
            }
            stores.put(
                    name,
                    new Plan.Store(
                            config.string(prefix + "type"),
                            settings,
                            config.bool(prefix + "chap", false),
                            config.bool(prefix + "mschap", false),
                            verifier));
        }
        Map<String, List<String>> perNas = new Object2ObjectHashMap<>();
        for (String nas : config.names("nas")) {
            List<String> list = config.list("nas." + nas + ".auth.stores", List.of());
            for (String s : list) {
                if (!stores.containsKey(s)) {
                    throw new ConfigException("nas." + nas + ".auth.stores: unknown store " + s);
                }
            }
            if (!list.isEmpty()) {
                perNas.put(nas, List.copyOf(list));
            }
        }
        return new Plan(stores, verifiers, perNas);
    }

    /** As {@link #from(Config, int, Dictionary)}, with providers given in code next to the plug-ins. */
    static AuthStores from(Config config, int workers, Dictionary dictionary, AuthPlugins plugins) {
        Plan plan = plan(config); // every reference checked before a plug-in loads or a store opens
        ClassLoader loader = plugins(config);
        Map<String, IdentityStoreProvider> providers = providers(IdentityStoreProvider.class, loader);
        inCode(providers, plugins.stores(), IdentityStoreProvider::type, "identity store");
        Map<String, CredentialVerifierProvider> verifierProviders = providers(CredentialVerifierProvider.class, loader);
        inCode(verifierProviders, plugins.verifiers(), CredentialVerifierProvider::type, "credential verifier");
        Map<String, IdentityStore> stores = new Object2ObjectHashMap<>();
        Map<String, CredentialVerifier> verifiers = new Object2ObjectHashMap<>();
        try {
            for (Map.Entry<String, Plan.Store> e : plan.stores().entrySet()) {
                String name = e.getKey();
                IdentityStoreProvider provider = providers.get(e.getValue().type());
                if (provider == null) {
                    throw new ConfigException("auth.store." + name + ".type: no identity store of type "
                            + e.getValue().type() + " (known: " + providers.keySet() + ")");
                }
                try {
                    stores.put(
                            name,
                            provider.create(new StoreContext(
                                    name, e.getValue().settings(), workers, item -> replyProblem(dictionary, item))));
                } catch (IllegalArgumentException ex) {
                    throw new ConfigException(ex.getMessage(), ex);
                }
            }
            for (Map.Entry<String, Plan.Verifier> e : plan.verifiers().entrySet()) {
                String name = e.getKey();
                CredentialVerifierProvider provider =
                        verifierProviders.get(e.getValue().type());
                if (provider == null) {
                    throw new ConfigException("auth.verifier." + name + ".type: no credential verifier of type "
                            + e.getValue().type() + " (known: " + verifierProviders.keySet() + ")");
                }
                try {
                    verifiers.put(
                            name,
                            provider.create(new StoreContext(name, e.getValue().settings(), workers)));
                } catch (IllegalArgumentException ex) {
                    throw new ConfigException(ex.getMessage(), ex);
                }
            }
        } catch (RuntimeException e) {
            stores.values().forEach(IdentityStore::close);
            verifiers.values().forEach(CredentialVerifier::close);
            throw e;
        }
        Map<String, Boolean> chap = new Object2ObjectHashMap<>();
        Map<String, Boolean> mschap = new Object2ObjectHashMap<>();
        Map<String, String> storeVerifiers = new Object2ObjectHashMap<>();
        plan.stores().forEach((name, store) -> {
            chap.put(name, store.chap());
            mschap.put(name, store.mschap());
            if (store.verifier() != null) {
                storeVerifiers.put(name, store.verifier());
            }
        });
        return new AuthStores(
                stores,
                List.copyOf(plan.stores().keySet()),
                plan.perNas(),
                chap,
                config.duration("auth.cache.ttl", Duration.ofSeconds(5)),
                config.integer("auth.cache.max", 100_000),
                bcryptMaxCost(config),
                dictionary == null ? Map.of() : replyVendors(config, dictionary),
                mschap,
                verifiers,
                storeVerifiers,
                EapConfig.from(config),
                plugins);
    }

    /** Why {@code item} cannot be sent in a reply, or {@code null}. */
    static String replyProblem(Dictionary dictionary, AttributeItem item) {
        if (dictionary == null) {
            return null;
        }
        AttributeDef def = dictionary.find(item.attribute());
        if (def == null) {
            return "reply item " + item.attribute() + " is not in the dictionary";
        }
        try {
            AttributeText.encode(def, item.value());
            return null;
        } catch (IllegalArgumentException e) {
            return "reply item " + item.attribute() + ": " + e.getMessage();
        }
    }

    private static Map<String, IntHashSet> replyVendors(Config config, Dictionary dictionary) {
        Map<String, IntHashSet> result = new Object2ObjectHashMap<>();
        for (String nas : config.names("nas")) {
            String key = "nas." + nas + ".reply.vendors";
            List<String> names = config.list(key, List.of());
            IntHashSet ids = new IntHashSet();
            if (names.isEmpty()) {
                String vendor =
                        config.string("nas." + nas + ".vendor", "default").toLowerCase(Locale.ROOT);
                VendorDef def = dictionary.vendor(vendor);
                if (def == null) {
                    continue; // "default" or a profile without dictionary vendor: every item is sent
                }
                ids.add(def.id());
                RELATED.getOrDefault(vendor, List.of()).forEach(ids::add);
            } else {
                if (names.stream().anyMatch(n -> n.equalsIgnoreCase("all"))) {
                    continue;
                }
                for (String name : names) {
                    VendorDef def = dictionary.vendor(name);
                    if (def == null && !name.equalsIgnoreCase("none")) {
                        throw new ConfigException(
                                key + ": unknown vendor " + name + " (a dictionary VENDOR name, all or" + " none)");
                    }
                    if (def != null) {
                        ids.add(def.id());
                    }
                }
            }
            result.put(nas, ids);
        }
        return result;
    }

    private static int bcryptMaxCost(Config config) {
        return config.integer("auth.bcrypt.max.cost", 14, BCrypt.MIN_COST, BCrypt.MAX_COST);
    }

    /** The stores asked for a request from NAS entry {@code nas}, in order. */
    List<String> storesFor(String nas) {
        return perNas.getOrDefault(nas, order);
    }

    /** The class loader of the jars in {@code auth.plugins.dir}, or this one's without such a directory. */
    private static ClassLoader plugins(Config config) {
        Path dir = Path.of(config.string("auth.plugins.dir", "/opt/radiusward/plugins"));
        if (!Files.isDirectory(dir)) {
            return AuthStores.class.getClassLoader();
        }
        List<URL> jars = new ArrayList<>();
        try (Stream<Path> files = Files.list(dir)) {
            for (Path jar : files.filter(f -> f.toString().endsWith(".jar")).toList()) {
                jars.add(jar.toUri().toURL());
            }
        } catch (IOException e) {
            throw new ConfigException("auth.plugins.dir: cannot read " + dir, e);
        }
        return new URLClassLoader(jars.toArray(URL[]::new), AuthStores.class.getClassLoader());
    }

    /** Adds the providers given in code; a type that is also a plug-in's is refused rather than one silently winning. */
    private static <P> void inCode(
            Map<String, P> providers, List<P> given, java.util.function.Function<P, String> type, String kind) {
        for (P p : given) {
            String name = type.apply(p);
            if (providers.containsKey(name)) {
                throw new ConfigException("the " + kind + " type " + name + " given in code is also a plug-in's type");
            }
            providers.put(name, p);
        }
    }

    /** Providers by type: the class path first, then the plug-in jars. */
    private static <P> Map<String, P> providers(Class<P> type, ClassLoader plugins) {
        Map<String, P> providers = new Object2ObjectHashMap<>();
        for (P p : ServiceLoader.load(type, plugins)) {
            String name = p instanceof IdentityStoreProvider s ? s.type() : ((CredentialVerifierProvider) p).type();
            providers.putIfAbsent(name, p);
        }
        return providers;
    }

    @Override
    public void close() {
        stores.values().forEach(IdentityStore::close);
        verifiers.values().forEach(CredentialVerifier::close);
    }
}
