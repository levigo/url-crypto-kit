package com.neverpile.urlcrypto.springsecurity;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.web.util.UriUtils.decode;

import java.net.URI;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.junit.jupiter.SpringExtension;

import com.neverpile.urlcrypto.InvalidSignatureException;
import com.neverpile.urlcrypto.impl.SharedSecretCryptoKit;

import io.restassured.RestAssured;

/**
 * Tampered pre-signed URLs and encrypted URLs must be rejected uniformly, without revealing why.
 */
@ExtendWith(SpringExtension.class)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {"neverpile.url-crypto.shared-secret.enabled=true",
        "neverpile.url-crypto.max-pre-signed-validity=PT24H", "neverpile.url-crypto.shared-secret.secret-key=foobar"
    })
public class TamperingTest {
  @LocalServerPort
  int port;

  @Autowired
  SharedSecretCryptoKit kit;

  @BeforeEach
  public void setup() {
    RestAssured.port = port;
    SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken("user", "n/a",
        List.of(new SimpleGrantedAuthority("ROLE_USER"))));
  }

  @Test
  public void testThat_everyCredentialByteFlipYieldsSameStatus() throws Exception {
    Map<String, String> query = parseQuery(
        URI.create(kit.generatePreSignedUrl(Duration.ofHours(1), "http://localhost:" + port + "/foo")));
    assertThat(RestAssured.given().params(query).when().get("/foo").statusCode()).isEqualTo(200);
    byte[] cred = Base64.getDecoder().decode(query.get("X-NPE-PSU-Credential"));

    TreeSet<String> statuses = new TreeSet<>();
    for (int pos = 0; pos < cred.length; pos++) {
      for (int delta = 1; delta < 256; delta += 17) {
        byte[] tampered = cred.clone();
        tampered[pos] ^= (byte) delta;
        Map<String, String> q = new LinkedHashMap<>(query);
        q.put("X-NPE-PSU-Credential", Base64.getEncoder().encodeToString(tampered));
        var r = RestAssured.given().params(q).when().get("/foo");
        statuses.add(r.statusCode() + "|" + r.header("WWW-Authenticate") + "|" + r.body().asString().length());
      }
    }

    assertThat(statuses).hasSize(1);
  }

  @Test
  public void testThat_everyCredentialByteFlipFailsTheSameWay() throws Exception {
    Map<String, String> query = parseQuery(URI.create(kit.generatePreSignedUrl(Duration.ofHours(1), "http://localhost/foo")));
    byte[] cred = Base64.getDecoder().decode(query.get("X-NPE-PSU-Credential"));

    TreeSet<String> failures = new TreeSet<>();
    for (int pos = 0; pos < cred.length; pos++) {
      for (int delta = 1; delta < 256; delta++) {
        byte[] tampered = cred.clone();
        tampered[pos] ^= (byte) delta;
        Map<String, String> q = new LinkedHashMap<>(query);
        q.put("X-NPE-PSU-Credential", Base64.getEncoder().encodeToString(tampered));
        try {
          kit.getPreSignedRequest(request(q));
          failures.add("none");
        } catch (RuntimeException e) {
          failures.add(e.getClass().getName());
        }
      }
    }

    assertThat(failures).containsExactly(InvalidSignatureException.class.getName());
  }

  @Test
  public void testThat_malformedParametersYield401() {
    List<Map<String, String>> variants = List.of( //
        Map.of("X-NPE-PSU-Signature", "00"), //
        Map.of("X-NPE-PSU-Signature", "00", "X-NPE-PSU-Expires", "garbage", "X-NPE-PSU-Credential", "AAAA"), //
        Map.of("X-NPE-PSU-Signature", "00", "X-NPE-PSU-Expires", "20991231000000", "X-NPE-PSU-Credential", "!!!"), //
        Map.of("X-NPE-PSU-Signature", "00", "X-NPE-PSU-Expires", "20991231000000", "X-NPE-PSU-Credential", ""), //
        Map.of("X-NPE-PSU-Signature", "00", "X-NPE-PSU-Expires", "20991231000000", "X-NPE-PSU-Credential",
            Base64.getEncoder().encodeToString(new byte[48])));

    for (Map<String, String> q : variants) {
      assertThat(RestAssured.given().params(q).when().get("/foo").statusCode()).as(q.toString()).isEqualTo(401);
    }
  }

  @Test
  public void testThat_invalidSignatureIsRejectedBeforeDecryption() throws Exception {
    Map<String, String> query = parseQuery(URI.create(kit.generatePreSignedUrl(Duration.ofHours(1), "http://localhost/foo")));
    query.put("X-NPE-PSU-Signature", "00".repeat(32));

    assertThatThrownBy(() -> kit.getPreSignedRequest(request(query))).isInstanceOf(InvalidSignatureException.class);
  }

  @Test
  public void testThat_tamperedEncryptedUrlIsRejected() throws Exception {
    String token = kit.encryptUrl(Duration.ofHours(1), "https://foo.bar/baz");
    byte[] raw = Base64.getDecoder().decode(token);

    for (int pos = 0; pos < raw.length; pos++) {
      byte[] tampered = raw.clone();
      tampered[pos] ^= 0x01;
      String t = Base64.getEncoder().encodeToString(tampered);
      assertThatThrownBy(() -> kit.decryptUrl(t)).as("byte " + pos).isInstanceOf(GeneralSecurityException.class);
    }
  }

  @Test
  public void testThat_malformedEncryptedUrlIsRejected() {
    for (String t : List.of("", "!!!", "AAAA", Base64.getEncoder().encodeToString(new byte[64]))) {
      assertThatThrownBy(() -> kit.decryptUrl(t)).as(t).isInstanceOf(GeneralSecurityException.class);
    }
  }

  @Test
  public void testThat_oversizedPlaintextIsRefused() {
    String huge = "a".repeat(2 * 1024 * 1024);
    assertThatThrownBy(() -> kit.encryptUrl(Duration.ofHours(1), huge)).isInstanceOf(IllegalArgumentException.class);
  }

  private static MockHttpServletRequest request(final Map<String, String> params) {
    MockHttpServletRequest r = new MockHttpServletRequest("GET", "/foo");
    r.setParameters(params);
    return r;
  }

  private Map<String, String> parseQuery(final URI uri) {
    final Map<String, String> result = new LinkedHashMap<>();
    for (String pair : uri.getRawQuery().split("&")) {
      String[] kv = pair.split("=", 2);
      result.put(decode(kv[0], UTF_8), decode(kv[1], UTF_8));
    }
    return result;
  }
}
