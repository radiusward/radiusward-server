/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.EditableStore.StoredGroup;
import io.radiusward.auth.EditableStore.StoredUser;
import io.radiusward.common.management.JsonWriter;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** The users API's forms and views (ADR 0083) without HTTP: the limits and corner cases of each field. */
class UserFormsTest {

    /** The dictionary a RADIUS server checks reply items against: the bundled ones, its own attributes with them. */
    private static final io.radiusward.radius.dictionary.Dictionary SERVERS =
            io.radiusward.radius.dictionary.DictionaryLoader.builder()
                    .addBundledFreeRadius(io.radiusward.radius.dictionary.ParseMode.LENIENT)
                    .load();

    private static Map<String, Object> body(String... pairs) {
        Map<String, Object> body = new HashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            body.put(pairs[i], pairs[i + 1]);
        }
        return body;
    }

    private static List<String> problems(ThrowingRunnable r) {
        try {
            r.run();
        } catch (ConfigWrites.Refused e) {
            assertThat(e.status).isEqualTo(422);
            return e.problems.stream().map(p -> p.field() + ": " + p.message()).toList();
        } catch (Exception e) {
            throw new AssertionError(e);
        }
        throw new AssertionError("not refused");
    }

    @FunctionalInterface
    interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static UserForm.Written user(Map<String, Object> body) throws ConfigWrites.Refused {
        return UserForm.of(body, "j.meyer", null, true, SERVERS);
    }

    @Test
    void aUsersFieldsHaveTheirLimitsAndEveryProblemComesAtOnce() {
        String groups = IntStream.rangeClosed(1, 21).mapToObj(i -> "g" + i).collect(Collectors.joining(","));
        String replies = IntStream.rangeClosed(1, 51)
                .mapToObj(i -> "Reply-Message += \"line " + i + "\"")
                .collect(Collectors.joining("\n"));
        assertThat(problems(() -> user(body(
                        "fullName",
                        "x".repeat(201),
                        "groups",
                        groups,
                        "password",
                        "p".repeat(129),
                        "replies",
                        replies))))
                .containsExactly(
                        "fullName: at most 200 characters, on one line",
                        "groups: at most 20 groups",
                        "password: at most 128 characters, without control characters",
                        "replies: at most 50 reply items");
        assertThat(problems(() -> user(body(
                        "groups", "staff, staff, bad group",
                        "password", "Pass-Word-1",
                        "replies", "Session-Timeout == 3600\nNT-Password := x\nLogin-Time := Al\nNo-Such-Attr = 1"))))
                .containsExactly(
                        "groups: staff twice",
                        "groups: bad group: letters, digits and . _ -, at most 64",
                        "replies: Session-Timeout ==: a reply item takes =, := or +=",
                        // the server's dictionary has no NT-Password or Login-Time: that is checked first
                        "replies: NT-Password: not an attribute of the dictionary",
                        "replies: Login-Time: not an attribute of the dictionary",
                        "replies: No-Such-Attr: not an attribute of the dictionary");
        assertThat(problems(() -> user(
                        body("logsInWith", "mac", "simultaneousUse", "0", "poolName", "VPN", "loginTime", "never"))))
                .as("a MAC login needs a MAC address as its name; the limits checked as for a group")
                .containsExactly(
                        "name: a MAC address, in any notation: aa:bb:cc:dd:ee:ff, AA-BB-CC-DD-EE-FF, aabb.ccdd.eeff or"
                                + " aabbccddeeff",
                        "loginTime: days and hours such as Wk0800-1800,Sa0900-1300",
                        "simultaneousUse: 1 to 999 devices at once",
                        "poolName: a pool's name, such as vpn");
    }

    @Test
    void aChangeKeepsTheChecksWrittenByHandAndThePasswordItHas() throws Exception {
        StoredUser before = new StoredUser(
                "j.meyer",
                "",
                List.of(),
                List.of(
                        new AttributeItem("Cleartext-Password", ":=", "old"),
                        new AttributeItem("NAS-IP-Address", "==", "10.0.0.1"),
                        new AttributeItem("Login-Time", ":=", "Al")),
                List.of(),
                null,
                null,
                null,
                3);
        UserForm.Written w = UserForm.of(body("loginTime", "Wk0800-1800"), "j.meyer", before, false, SERVERS);
        assertThat(w.keepPassword()).isTrue();
        assertThat(w.generated()).isNull();
        assertThat(w.user().checks())
                .extracting(AttributeItem::attribute, AttributeItem::value)
                .as("the one written by hand stays, the one the API writes is replaced, the password is not written")
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple("NAS-IP-Address", "10.0.0.1"),
                        org.assertj.core.groups.Tuple.tuple("Login-Time", "Wk0800-1800"));
    }

    @Test
    void aGroupsVlanIsOneToFourThousandNinetyFourAndItsFieldsKeepTheirItems() throws Exception {
        for (String bad : List.of("0", "4095", "01", "vlan")) {
            assertThat(problems(() -> GroupForm.of(body("vlan", bad), "vpn", null, true, SERVERS)))
                    .as(bad)
                    .containsExactly("vlan: a VLAN from 1 to 4094");
        }
        StoredGroup g =
                GroupForm.of(body("vlan", "4094", "onlyWhen", "NAS-Port-Type == Virtual"), "vpn", null, true, SERVERS);
        assertThat(g.replies())
                .extracting(AttributeItem::attribute)
                .containsExactly("Tunnel-Type", "Tunnel-Medium-Type", "Tunnel-Private-Group-Id");
        assertThat(problems(() -> GroupForm.of(
                        body(
                                "replies",
                                "Tunnel-Private-Group-Id := 5\nSimultaneous-Use := 2",
                                "onlyWhen",
                                "NAS-Port-Type := x"),
                        "vpn",
                        null,
                        true,
                        SERVERS)))
                .containsExactly(
                        "onlyWhen: NAS-Port-Type :=: a condition compares, with == != < > <= >= =~ or !~",
                        "replies: Tunnel-Private-Group-Id: set by the VLAN and session time fields",
                        "replies: Simultaneous-Use: not an attribute of the dictionary");
        StoredGroup before = new StoredGroup(
                "vpn", List.of(new AttributeItem("Huntgroup-Name", ":=", "edge")), List.of(), 2, null, 4);
        assertThat(GroupForm.of(body(), "vpn", before, false, SERVERS).checks())
                .as("a check item the fields do not write stays")
                .extracting(AttributeItem::attribute)
                .containsExactly("Huntgroup-Name");
    }

    @Test
    void aUserIsShownWithItsPasswordsKindAndAHandWrittenExpirationAsADay() {
        assertThat(UserJson.passwordKind(List.of(
                        new AttributeItem("Cleartext-Password", ":=", "x"),
                        new AttributeItem("NT-Password", ":=", "y"))))
                .as("NT before cleartext, whatever their order")
                .isEqualTo("nt");
        assertThat(UserJson.passwordKind(List.of(new AttributeItem("SSHA2-512-Password", ":=", "x"))))
                .isEqualTo("other");
        assertThat(UserJson.passwordKind(List.of(new AttributeItem("Crypt-Password", ":=", "$1$md5"))))
                .as("not bcrypt")
                .isEqualTo("other");
        StoredUser u = new StoredUser(
                "legacy",
                "",
                List.of(),
                List.of(
                        new AttributeItem("Expiration", ":=", "Jan 31 2027"),
                        new AttributeItem("Auth-Type", ":=", "Reject")),
                List.of(new AttributeItem("Reply-Message", "=", "say \"hi\" \\ bye")),
                null,
                null,
                null,
                0);
        JsonWriter json = new JsonWriter();
        UserJson.user(json, u);
        assertThat(json.finish())
                .contains("\"expiration\":\"2027-01-31\"")
                .contains("\"disabled\":true")
                .contains("\"logsInWith\":\"certificate\"")
                .contains("Reply-Message = \\\"say \\\\\\\"hi\\\\\\\" \\\\\\\\ bye\\\"");
    }
}
