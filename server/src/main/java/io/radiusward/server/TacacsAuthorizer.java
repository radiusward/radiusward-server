/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.auth.StoreUnavailableException;
import io.radiusward.auth.UserRecord;
import io.radiusward.tacacs.codec.Arguments;
import io.radiusward.tacacs.codec.AuthorRequest;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsEncoder;
import io.radiusward.tacacs.codec.TacacsPacket;
import io.radiusward.tacacs.codec.TacacsStatus;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.agrona.DirectBuffer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Decides TACACS+ authorization requests taken from {@link TacacsAuthorizations#work} (ADR 0070): the user's groups
 * from the identity stores, the {@link TacacsRules}' decision, and the RESPONSE written into the slot, in clear (the
 * agent obfuscates it for plain TACACS+). Several workers share the queue; a store that cannot answer gets the device
 * an ERROR, so it goes on to its next method. On a worker thread: it may wait for a directory, and it allocates (the
 * user's name, groups and command as strings), like the RADIUS rules and stores do.
 */
final class TacacsAuthorizer extends SlotWorker {

    private static final Logger LOG = LogManager.getLogger(TacacsAuthorizer.class);
    private static final byte[] NOT_AUTHORIZED = "not authorized".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] UNAVAILABLE = "identity stores unavailable".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SERVICE = "service".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CMD = "cmd".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CMD_ARG = "cmd-arg".getBytes(StandardCharsets.US_ASCII);

    /** A user's groups as the identity stores asked for a device's requests know them. */
    @FunctionalInterface
    interface Groups {
        List<String> of(String device, String user) throws StoreUnavailableException;

        /**
         * The store, in the device's order, that knows the user: for the dry run, which says so when none does;
         * empty without stores to ask.
         */
        default Optional<String> knownIn(String device, String user) throws StoreUnavailableException {
            return Optional.empty();
        }

        Groups NONE = (device, user) -> List.of();
    }

    /** The groups of the first store, in the device's order, that knows the user (ADR 0021); none: no groups. */
    static Groups of(StoreAccessHandler handler) {
        return new Groups() {
            @Override
            public List<String> of(String device, String user) throws StoreUnavailableException {
                Optional<UserRecord> found = first(device, user);
                return found.isEmpty()
                        ? List.of()
                        : found.get().groups().stream()
                                .map(UserRecord.Group::name)
                                .toList();
            }

            @Override
            public Optional<String> knownIn(String device, String user) throws StoreUnavailableException {
                AuthStores stores = handler.stores();
                for (String name : stores.storesFor(device)) {
                    if (stores.stores().get(name).lookup(user).isPresent()) {
                        return Optional.of(name);
                    }
                }
                return Optional.empty();
            }

            private Optional<UserRecord> first(String device, String user) throws StoreUnavailableException {
                AuthStores stores = handler.stores();
                for (String name : stores.storesFor(device)) {
                    Optional<UserRecord> found = stores.stores().get(name).lookup(user);
                    if (found.isPresent()) {
                        return found;
                    }
                }
                return Optional.empty();
            }
        };
    }

    private final TacacsAuthorizations slots;
    private final TacacsRulesFile rules;
    private final Groups groups;
    /** The devices by index, as reloaded (S4b). */
    private final java.util.function.IntFunction<String> devices;

    private final TacacsPacket header = new TacacsPacket();
    private final AuthorRequest request = new AuthorRequest();
    private final TacacsEncoder encoder = new TacacsEncoder();

    /**
     * @param devices the devices' NAS entry names by index
     * @param virtualServers the devices' virtual servers by index, for the authentication log
     */
    TacacsAuthorizer(
            int index,
            TacacsAuthorizations slots,
            TacacsRulesFile rules,
            Groups groups,
            java.util.function.IntFunction<String> devices,
            java.util.function.IntFunction<String> virtualServers) {
        super(index, slots.work, slots.done, slots.replyLength);
        this.slots = slots;
        this.rules = rules;
        this.groups = groups;
        this.devices = devices;
        this.virtualServers = virtualServers;
    }

    private final java.util.function.IntFunction<String> virtualServers;

    /** A rule or a store failed in a way it should not: ERROR, so the device goes on to its next method. */
    @Override
    int failed(int slot, RuntimeException e) {
        if (logFailure()) {
            LOG.warn("TACACS+ authorization failed ({} times on worker {}): {}", failures(), index, e.toString());
        }
        return error(slot, UNAVAILABLE);
    }

    @Override
    int decide(int slot) {
        int offset = slots.requestOffset(slot);
        if (header.wrapRequest(slots.requests, offset, slots.requestLength[slot], Integer.MAX_VALUE) != TacacsStatus.OK
                || request.wrap(slots.requests, header.bodyOffset(), header.bodyLength()) != TacacsStatus.OK) {
            return error(slot, UNAVAILABLE); // checked by the agent already
        }
        DirectBuffer b = slots.requests;
        String user = text(b, request.userOffset(), request.userLength());
        String device = devices.apply(slots.device[slot]);
        if (device == null) {
            return error(slot, UNAVAILABLE); // its device was removed by a reload while the request waited
        }
        String service = null;
        String cmd = null;
        List<String> cmdArgs = new ArrayList<>();
        Arguments args = request.arguments();
        for (int i = 0; i < args.count(); i++) {
            String value = text(b, args.valueOffset(i), args.valueLength(i));
            if (args.nameIs(i, SERVICE)) {
                service = value;
            } else if (args.nameIs(i, CMD)) {
                cmd = value;
            } else if (args.nameIs(i, CMD_ARG)) {
                cmdArgs.add(value);
            }
        }
        String remote = text(b, request.remoteAddressOffset(), request.remoteAddressLength());
        Tracer tracer = slots.tracer();
        String shownCmd = cmd;
        String shownService = service;
        int privilege = request.privilegeLevel();
        Tracer.Trace trace = tracer == null
                ? null
                : tracer.startTacacs(
                        user,
                        device,
                        remote,
                        virtualServers.apply(slots.device[slot]),
                        () -> "TACACS+ authorization of "
                                + (shownCmd == null || shownCmd.isEmpty()
                                        ? "a shell"
                                        : TacacsRules.withoutSecrets(TacacsRules.commandLine(shownCmd, cmdArgs)))
                                + (shownService == null ? "" : ", service " + shownService)
                                + ", privilege " + privilege
                                + (remote.isEmpty() ? "" : ", from " + remote));
        List<String> userGroups;
        try {
            userGroups = groups.of(device, user);
        } catch (StoreUnavailableException e) {
            if (trace != null) {
                trace.because("identity stores unavailable (" + e.getMessage() + "): ERROR, so the device goes on to"
                        + " its next authorization method");
                tracer.finishTacacs(trace, false, true);
            }
            return error(slot, UNAVAILABLE);
        }
        TacacsRules.Decision d = rules.current().decide(user, userGroups, device, service, cmd, cmdArgs);
        if (trace != null) {
            trace.note("group membership of " + user + ": "
                    + (userGroups.isEmpty() ? "none (in no store, or no groups)" : String.join(", ", userGroups)));
            explain(trace, d, user, device);
            tracer.finishTacacs(trace, d.permitted(), false);
        }
        AuthLog log = slots.authLog();
        if (log != null) {
            String what = cmd == null || cmd.isEmpty()
                    ? "shell"
                    : TacacsRules.withoutSecrets(TacacsRules.commandLine(cmd, cmdArgs)); // the log keeps no secrets
            log.record(new AuthLog.Entry(
                    java.time.Instant.now(),
                    virtualServers.apply(slots.device[slot]), // the device's, not default's
                    device,
                    user,
                    text(b, request.remoteAddressOffset(), request.remoteAddressLength()),
                    d.permitted(),
                    "TACACS+ authorization of " + what + ": " + d.reason(),
                    AuthLog.TACACS,
                    what));
        }
        byte[][] grants = new byte[d.arguments().size()][];
        for (int i = 0; i < grants.length; i++) {
            grants[i] = d.arguments().get(i).getBytes(StandardCharsets.US_ASCII);
        }
        encoder.header(header.minorVersion(), header.sequenceNumber() + 1, slots.flags[slot], header.sessionId());
        return encoder.authorResponse(
                slots.replyViews[slot],
                0,
                d.permitted() ? Tacacs.AUTHOR_STATUS_PASS_ADD : Tacacs.AUTHOR_STATUS_FAIL,
                grants,
                grants.length,
                d.permitted() ? null : NOT_AUTHORIZED,
                null);
    }

    /** The rules' decision as steps, as {@code POST /tacacs/check} tells it: the rule, the command set, the pattern. */
    static void explain(Tracer.Trace trace, TacacsRules.Decision d, String user, String device) {
        if (d.line() == 0) {
            trace.because("rule: none of the TACACS+ rules matches " + user + " on " + device);
            return;
        }
        trace.note("rule at line " + d.line() + " of the TACACS+ rules matches " + user + " on " + device);
        if (d.permitted()) {
            trace.note(
                    d.pattern() != null
                            ? "rule permits it: command set " + d.commandSet() + ", pattern " + d.pattern()
                            : "rule permits it: " + d.reason()
                                    + (d.arguments().isEmpty() ? "" : ", granting " + String.join(" ", d.arguments())));
        } else {
            trace.because(d.pattern() != null ? d.reason() + ", pattern " + d.pattern() : d.reason());
        }
    }

    /** An ERROR RESPONSE: the device goes on to its next authorization method (RFC 8907 §4.4). */
    private int error(int slot, byte[] message) {
        encoder.header(header.minorVersion(), header.sequenceNumber() + 1, slots.flags[slot], header.sessionId());
        return encoder.authorResponse(slots.replyViews[slot], 0, Tacacs.AUTHOR_STATUS_ERROR, null, 0, message, null);
    }

    private static String text(DirectBuffer b, int offset, int length) {
        return b.getStringWithoutLengthUtf8(offset, length);
    }

    @Override
    public String roleName() {
        return "tacacs-authorizer-" + index;
    }
}
