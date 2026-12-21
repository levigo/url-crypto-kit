package com.neverpile.urlcrypto.springsecurity;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.CoreMatchers.containsString;
import static org.hamcrest.CoreMatchers.equalTo;
import static org.hamcrest.CoreMatchers.not;
import static org.springframework.web.util.UriUtils.decode;

import java.net.URI;
import java.time.Duration;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.stream.Stream;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.authentication.RememberMeAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.security.crypto.codec.Hex;
import org.springframework.test.context.junit.jupiter.SpringExtension;

import com.neverpile.urlcrypto.impl.SharedSecretCryptoKit;

import io.restassured.RestAssured;

@ExtendWith(SpringExtension.class)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {"neverpile.url-crypto.shared-secret.enabled=true",
        "neverpile.url-crypto.max-pre-signed-validity=PT24H", "neverpile.url-crypto.shared-secret.secret-key=foobar",
        "neverpile.url-crypto.psu-enabled-path-patterns=/public-files/**"
    })
public class PreSignedUrlTest {
  @LocalServerPort
  int port;

  @Autowired
  SharedSecretCryptoKit kit;

  @BeforeEach
  public void setupRestAssured() {
    RestAssured.port = port;
  }

  @Test
  public void testThat_dummyResourceRequiresAuthentication() {
    // @formatter:off
    RestAssured
      .when()
        .get("/foo")
      .then()
        .statusCode(HttpStatus.UNAUTHORIZED.value());
    // @formatter:on
  }

  @Test
  public void testThat_dummyResourceCanBeAccessedWithAuthentication() {
    // @formatter:off
    RestAssured
      .given()
        .auth().preemptive().basic("user", "password")
      .when()
        .get("/foo")
      .then()
        .statusCode(200)
        .body(equalTo("foo"));
    // @formatter:on
  }

  @Test
  public void testThat_PSUCanBeGeneratedWithAuthentication() {
    ZonedDateTime startOfRequest = ZonedDateTime.now(ZoneOffset.UTC);

    URI psu = createPSU("/foo", "PT24H");

    assertThat(psu) //
        .hasPath("/foo") //
        .hasParameter("X-NPE-PSU-Expires") //
        .hasParameter("X-NPE-PSU-Signature") //
        .hasParameter("X-NPE-PSU-Credential") //
    ;

    Map<String, String> queryParams = parseQuery(psu);

    // validate expiry time
    assertThat(kit.parseExpiryTime(queryParams.get("X-NPE-PSU-Expires"))) //
        .isAfter(startOfRequest.plusDays(1).minusMinutes(1)) //
        .isBefore(startOfRequest.plusDays(1).plusMinutes(1));
  }

  @Test
  public void testThat_PSUValidityHonorsMaxValue() {
    ZonedDateTime startOfRequest = ZonedDateTime.now(ZoneOffset.UTC);

    // we request two days but expect to be given only 24h
    URI psu = createPSU("/foo", "PT48H");

    assertThat(psu) //
        .hasParameter("X-NPE-PSU-Expires") //
    ;

    Map<String, String> queryParams = parseQuery(psu);

    // validate expiry time (must be ~24H)
    assertThat(kit.parseExpiryTime(queryParams.get("X-NPE-PSU-Expires"))) //
        .isAfter(startOfRequest.plusDays(1).minusMinutes(1)) //
        .isBefore(startOfRequest.plusDays(1).plusMinutes(1));
  }

  @Test
  public void testThat_PSUCanBeUsedToAccessResource() {
    URI psu = createPSU("/foo", "PT24H");

    // @formatter:off
    RestAssured
      .given()
        .params(parseQuery(psu))
      .when()
        .get(psu.getPath())
      .then()
        .statusCode(200)
        .body(equalTo("foo"));
    // @formatter:on
  }

  @Test
  public void testThat_PSUTransportsCredentials() {
    URI psu = createPSU("/bar", "PT24H");

    // @formatter:off
    RestAssured
      .given()
        .params(parseQuery(psu))
      .when()
        .get(psu.getPath())
      .then()
        .statusCode(200)
        .body(containsString("user/"))
        .body(containsString("ROLE_BAR"))
        .body(containsString("ROLE_FOO"))
        .body(containsString("ROLE_USER"));
    // @formatter:on
  }

  @Test
  public void testThat_modifyingSignatureBreaksPSU() {
    URI uri = createPSU("/foo", "PT24H");

    Map<String, String> query = parseQuery(uri);

    byte[] sig = Hex.decode(query.get("X-NPE-PSU-Signature"));
    sig[0] ^= (byte) 0xcc;
    query.put("X-NPE-PSU-Signature", new String(Hex.encode(sig)));

    // @formatter:off
    RestAssured
      .given()
        .params(query)
      .when()
        .get("/foo")
      .then()
        .statusCode(401);
    // @formatter:on
  }

  @Test
  public void testThat_modifyingCredentialsBreaksPSU() {
    URI uri = createPSU("/foo", "PT24H");

    Map<String, String> query = parseQuery(uri);

    byte[] cred = Base64.getDecoder().decode(query.get("X-NPE-PSU-Credential"));
    cred[0] ^= (byte) 0xcc;
    query.put("X-NPE-PSU-Credential", Base64.getEncoder().encodeToString(cred));

    // @formatter:off
    RestAssured
      .given()
        .params(query)
      .when()
        .get("/foo")
      .then()
        .statusCode(401);
    // @formatter:on
  }

  @Test
  public void testThat_modifyingPathBreaksPSU() {
    URI uri = createPSU("/foo", "PT24H");

    // @formatter:off
    RestAssured
      .given()
        .params(parseQuery(uri))
      .when()
        .get("/bar")
      .then()
        .statusCode(401);
    // @formatter:on
  }

  @Test
  public void testThat_modifyingExpiryTimeBreaksPSU() {
    URI uri = createPSU("/foo", "PT24H");

    Map<String, String> query = parseQuery(uri);

    ZonedDateTime expiry = kit.parseExpiryTime(query.get("X-NPE-PSU-Expires"));
    expiry = expiry.plusDays(1);
    query.put("X-NPE-PSU-Signature", kit.encodeExpiryTime(expiry));

    // @formatter:off
    RestAssured
      .given()
        .params(query)
      .when()
        .get("/foo")
      .then()
        .statusCode(401);
    // @formatter:on
  }

  @Test
  public void testThat_PSUExpiresAfterExpiryTime() throws Exception {
    URI uri = createPSU("/foo", "PT2S");

    // @formatter:off
    RestAssured
      .given()
        .params(parseQuery(uri))
      .when()
        .get("/foo")
      .then()
        .statusCode(200);
    // @formatter:on

    // wait for expiry
    Thread.sleep(3000);

    // @formatter:off
    RestAssured
      .given()
        .params(parseQuery(uri))
      .when()
        .get("/foo")
      .then()
        .statusCode(401);
    // @formatter:on
  }

  private URI createPSU(final String path, final String expiry) {
    // @formatter:off
    String psu = RestAssured
      .given()
        .auth().preemptive().basic("user", "password")
        .param("X-NPE-PSU-Duration", expiry)
      .when()
        .get(path)
      .then()
        .statusCode(200)
        .body(not(equalTo("foo")))
        .extract().asString();
    // @formatter:on

    return URI.create(psu.trim());
  }

  private Map<String, String> parseQuery(final URI uri) {
    final Map<String, String> result = new LinkedHashMap<>();

    for (String pair : uri.getQuery().split("&")) {
      String[] keyValue = pair.split("=", 2);
      final String key = decode(keyValue[0], UTF_8);
      if (keyValue.length > 1) {
        result.put(key, decode(keyValue[1], UTF_8));
      }
    }

    return result;
  }

  @Test
  public void testThat_PSUCannotBeGeneratedWithoutAuthentication() {
    // @formatter:off
    RestAssured
      .given()
        .param("X-NPE-PSU-Duration", "PT24H")
      .when()
        .get("/foo")
      .then()
        .statusCode(HttpStatus.UNAUTHORIZED.value());
    // @formatter:on
  }

  @Test
  public void testThat_PSUCannotBeGeneratedForMethodsWithoutAnnotation() {
    // @formatter:off
    RestAssured
      .given()
        .param("X-NPE-PSU-Duration", "PT24H")
        .auth().preemptive().basic("user", "password")
      .when()
        .get("/baz")
      .then()
        .statusCode(HttpStatus.UNAUTHORIZED.value());
    // @formatter:on
  }

  @Test
  public void testThat_PSUCannotBeGeneratedAnonymouslyOnPublicEndpoint() {
    // baseline: /public is open to everyone, so the request below reaches the PSU interceptor
    // @formatter:off
    RestAssured
      .when()
        .get("/public")
      .then()
        .statusCode(200)
        .body(equalTo("public"));

    RestAssured
      .given()
        .param("X-NPE-PSU-Duration", "PT24H")
      .when()
        .get("/public")
      .then()
        .statusCode(HttpStatus.UNAUTHORIZED.value())
        .body(not(containsString("X-NPE-PSU-Signature")));
    // @formatter:on
  }

  @Test
  public void testThat_PSUCannotBeGeneratedAnonymouslyOnPublicStaticPath() {
    // baseline: the static file is open to everyone and listed in psu-enabled-path-patterns
    // @formatter:off
    RestAssured
      .when()
        .get("/public-files/hello.txt")
      .then()
        .statusCode(200)
        .body(containsString("hello"));

    RestAssured
      .given()
        .param("X-NPE-PSU-Duration", "PT24H")
      .when()
        .get("/public-files/hello.txt")
      .then()
        .statusCode(HttpStatus.UNAUTHORIZED.value())
        .body(not(containsString("X-NPE-PSU-Signature")));
    // @formatter:on
  }

  @Test
  public void testThat_PSUCanBeGeneratedOnPublicEndpointWithAuthentication() {
    URI psu = createPSU("/public", "PT24H");

    // @formatter:off
    RestAssured
      .given()
        .params(parseQuery(psu))
      .when()
        .get(psu.getPath())
      .then()
        .statusCode(200)
        .body(equalTo("public"));
    // @formatter:on
  }

  @Test
  public void testThat_PSUCanBeGeneratedOnPublicStaticPathWithAuthentication() {
    URI psu = createPSU("/public-files/hello.txt", "PT24H");

    // @formatter:off
    RestAssured
      .given()
        .params(parseQuery(psu))
      .when()
        .get(psu.getPath())
      .then()
        .statusCode(200)
        .body(containsString("hello"));
    // @formatter:on
  }

  static Stream<Authentication> mayNotCreatePSU() {
    return Stream.of( //
        null, //
        new AnonymousAuthenticationToken("key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")), //
        UsernamePasswordAuthenticationToken.unauthenticated("user", "password"), //
        // authenticated, but shaped like the anonymous user: such a PSU would be rejected on use
        UsernamePasswordAuthenticationToken.authenticated("user", null, AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")), //
        UsernamePasswordAuthenticationToken.authenticated("anonymousUser", null, AuthorityUtils.createAuthorityList("ROLE_USER")));
  }

  @ParameterizedTest
  @MethodSource("mayNotCreatePSU")
  public void testThat_kitRefusesToGeneratePSUWithoutAuthenticatedUser(final Authentication authentication) {
    SecurityContextHolder.getContext().setAuthentication(authentication);
    try {
      assertThatThrownBy(() -> kit.generatePreSignedUrl(Duration.ofHours(1), "http://localhost:" + port + "/foo")) //
          .isInstanceOf(InsufficientAuthenticationException.class);
    } finally {
      SecurityContextHolder.clearContext();
    }
  }

  @Test
  public void testThat_kitGeneratesPSUForRememberMeUser() throws Exception {
    SecurityContextHolder.getContext().setAuthentication(
        new RememberMeAuthenticationToken("key", "user", AuthorityUtils.createAuthorityList("ROLE_USER")));
    try {
      assertThat(kit.generatePreSignedUrl(Duration.ofHours(1), "http://localhost:" + port + "/foo")) //
          .contains("X-NPE-PSU-Signature");
    } finally {
      SecurityContextHolder.clearContext();
    }
  }

  /**
   * PSUs issued for anonymous users by versions without the check: authentic, so only the explicit
   * rejection stops them. Credentials are given as "name|authority|...".
   */
  @ParameterizedTest
  @ValueSource(strings = {"anonymousUser|ROLE_ANONYMOUS", "anonymousUser|ROLE_GUEST",
      "anonymousUser|ROLE_ANONYMOUS|ROLE_EXTRA", "guest|ROLE_ANONYMOUS"})
  public void testThat_legacyPSUForAnonymousUserIsRejected(final String credential) {
    // @formatter:off
    RestAssured
      .given()
        .params(legacyPSU(credential))
      .when()
        .get("/foo")
      .then()
        .statusCode(401);
    // @formatter:on
  }

  @ParameterizedTest
  @ValueSource(strings = {"user|ROLE_USER", "user|ROLE_USER|ROLE_ANONYMOUS"})
  public void testThat_legacyPSUForRealUserIsAccepted(final String credential) {
    // baseline for the test above: the same way of building a PSU works for real users
    // @formatter:off
    RestAssured
      .given()
        .params(legacyPSU(credential))
      .when()
        .get("/foo")
      .then()
        .statusCode(200);
    // @formatter:on
  }

  /**
   * Build a PSU for /foo the way generatePreSignedUrl() does, but without its checks, using the
   * kit's own encryption and signature.
   */
  private Map<String, String> legacyPSU(final String credential) {
    String expires = kit.encodeExpiryTime(ZonedDateTime.now(ZoneOffset.UTC).plusHours(1));
    String encrypted = ReflectionTestUtils.invokeMethod(kit, "encrypt", credential.replace('|', '\n') + "\n");
    String signature = ReflectionTestUtils.invokeMethod(kit, "buildSignature",
        (Object) new String[]{"http://localhost:" + port + "/foo", expires, encrypted});

    Map<String, String> query = new LinkedHashMap<>();
    query.put("X-NPE-PSU-Expires", expires);
    query.put("X-NPE-PSU-Credential", encrypted);
    query.put("X-NPE-PSU-Signature", signature);
    return query;
  }
}
