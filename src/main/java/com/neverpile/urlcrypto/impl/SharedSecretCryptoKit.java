package com.neverpile.urlcrypto.impl;

import static java.nio.charset.StandardCharsets.*;
import static java.time.ZonedDateTime.*;
import static java.util.stream.Collectors.*;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.io.ByteArrayOutputStream;
import java.time.format.DateTimeParseException;
import java.util.zip.DataFormatException;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

import jakarta.annotation.PostConstruct;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import jakarta.servlet.http.HttpServletRequest;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.codec.Hex;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriUtils;

import com.neverpile.urlcrypto.ExpiredException;
import com.neverpile.urlcrypto.InvalidSignatureException;
import com.neverpile.urlcrypto.PreSignedRequest;
import com.neverpile.urlcrypto.UrlCryptoKit;
import com.neverpile.urlcrypto.config.UrlCryptoConfiguration;

/**
 * The PreSignedUrlCryptoKit handles the cryptographical part of pre-signed-URL generation and
 * verification.
 */
public class SharedSecretCryptoKit implements UrlCryptoKit {
  private static final Logger log = LoggerFactory.getLogger(SharedSecretCryptoKit.class);

  private static final String ENCRYPTION_TRANSFORM = "AES/GCM/NoPadding";
  private static final String AESALGO = "AES";
  private static final String HMACALGO = "HmacSHA256";

  /** Ciphertext format version, authenticated as associated data. Tokens of other versions are rejected. */
  private static final byte FORMAT_VERSION = 2;
  /** GCM nonce size; 96 bits is the size recommended by NIST SP 800-38D. */
  private static final int IV_SIZE = 12;
  /** GCM authentication tag size. */
  private static final int TAG_BITS = 128;
  /** Size of each derived key: AES-256 and a 256-bit HMAC-SHA256 key. */
  private static final int KEY_SIZE = 32;

  /** Default principal name of Spring Security's anonymous user. */
  static final String ANONYMOUS_PRINCIPAL = "anonymousUser";

  /** Default authority of Spring Security's anonymous user. */
  static final String ANONYMOUS_AUTHORITY = "ROLE_ANONYMOUS";

  /** Upper bound for plaintext size, before compression and after decompression. */
  static final int MAX_PLAINTEXT_SIZE = 1024 * 1024;

  private final DateTimeFormatter pattern = DateTimeFormatter.ofPattern(DATE_PATTERN).withZone(ZoneOffset.UTC);

  private final SecureRandom random = new SecureRandom();

  private final AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();

  @Autowired
  private UrlCryptoConfiguration configuration;

  /** AES key for the credential and for encrypted URLs. */
  private byte[] encryptionKey;
  /** HMAC key for pre-signed URL signatures. Never used for encryption. */
  private byte[] macKey;

  @PostConstruct
  public void init() throws NoSuchAlgorithmException {
    String secretKey;
    if (null == configuration.getSharedSecret().getSecretKey()
        || configuration.getSharedSecret().getSecretKey().equals("")) {
      secretKey = UUID.randomUUID().toString();

      // Don't log the key itself: anyone who can read the log could forge pre-signed URLs.
      log.warn("The secret key hasn't been configured - using a randomly generated key. "
          + "Pre-Signed-URLs will not remain valid across server restarts");
    } else
      secretKey = configuration.getSharedSecret().getSecretKey();

    // Derive independent keys for encryption and HMAC from the configured secret. Using one key for
    // both purposes, as versions before 2.5.0 did, is poor practice. The "v2" labels tie the keys to
    // the current token format: a future format can derive fresh keys by changing the label.
    byte[] ikm = secretKey.getBytes(StandardCharsets.UTF_8);
    try {
      encryptionKey = hkdf(ikm, "url-crypto-kit v2 encryption");
      macKey = hkdf(ikm, "url-crypto-kit v2 mac");
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("Can't derive keys", e);
    }
  }

  /**
   * HKDF-SHA256 (RFC 5869) with an all-zero salt, producing {@link #KEY_SIZE} bytes. Implemented by
   * hand because the JDK's KDF API (javax.crypto.KDF) is final only since Java 25, while the library targets Java 17.
   *
   * @param ikm input keying material: the configured secret
   * @param info context label; different labels yield independent keys
   * @return the derived key
   * @throws GeneralSecurityException if HmacSHA256 is unavailable
   */
  private static byte[] hkdf(final byte[] ikm, final String info) throws GeneralSecurityException {
    Mac mac = Mac.getInstance(HMACALGO);

    // Extract: PRK = HMAC(salt, IKM). RFC 5869 allows an all-zero salt of hash length.
    mac.init(new SecretKeySpec(new byte[32], HMACALGO));
    byte[] prk = mac.doFinal(ikm);

    // Expand: T(1) = HMAC(PRK, info || 0x01). One block of 32 bytes is all we need.
    mac.init(new SecretKeySpec(prk, HMACALGO));
    mac.update(info.getBytes(StandardCharsets.UTF_8));
    mac.update((byte) 1);
    return Arrays.copyOf(mac.doFinal(), KEY_SIZE);
  }

  /**
   * @param parts The Pre Signed URL(PSU) signature has the following chronology: path, expiresAt,
   *          encodedAuthentication
   * @return returns a hashed signature
   * @throws GeneralSecurityException Generates a Signature with Message Authentication Code (HMAC)
   *           using the SHA256 hash function.
   */
  private String buildSignature(final String... parts) throws GeneralSecurityException {
    Mac hmac = Mac.getInstance(HMACALGO);
    Key secretKey = new SecretKeySpec(macKey, HMACALGO);
    hmac.init(secretKey);

    return new String(Hex.encode(hmac.doFinal(String.join("", parts).getBytes(StandardCharsets.UTF_8))));
  }

  /**
   * Compress and encrypt a String using AES-GCM. The result is
   * <code>base64(version || iv || ciphertext || tag)</code>.
   *
   * @param plaintext the plaintext to encrypt
   * @return the ciphertext
   * @throws GeneralSecurityException on any crypto-related failure
   */
  private String encrypt(final String plaintext) throws GeneralSecurityException {
    // Enforce the same limit decrypt() applies, so that every token we issue can be decrypted again.
    byte[] plaintextBytes = plaintext.getBytes(StandardCharsets.UTF_8);
    if (plaintextBytes.length > MAX_PLAINTEXT_SIZE)
      throw new IllegalArgumentException("Plaintext exceeds " + MAX_PLAINTEXT_SIZE + " bytes");

    // Fresh random nonce per message. GCM breaks completely if a nonce is reused under the same key;
    // with 96 random bits, a collision is negligible for any realistic number of tokens.
    byte[] iv = new byte[IV_SIZE];
    random.nextBytes(iv);

    // Encrypt. The version byte is authenticated as AAD, so it can't be altered either.
    Cipher cipher = Cipher.getInstance(ENCRYPTION_TRANSFORM);
    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encryptionKey, AESALGO), new GCMParameterSpec(TAG_BITS, iv));
    cipher.updateAAD(new byte[]{FORMAT_VERSION});
    byte[] encrypted = cipher.doFinal(compress(plaintextBytes));

    // Combine version, IV and ciphertext (the tag is appended to the ciphertext by GCM).
    byte[] result = new byte[1 + IV_SIZE + encrypted.length];
    result[0] = FORMAT_VERSION;
    System.arraycopy(iv, 0, result, 1, IV_SIZE);
    System.arraycopy(encrypted, 0, result, 1 + IV_SIZE, encrypted.length);

    return Base64.getEncoder().encodeToString(result);
  }

  /**
   * Deflate the given data. Loops until done, so the output may exceed any fixed-size buffer.
   */
  private static byte[] compress(final byte[] data) {
    Deflater compressor = new Deflater();
    compressor.setInput(data);
    compressor.finish();

    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buffer = new byte[4096];
    while (!compressor.finished())
      out.write(buffer, 0, compressor.deflate(buffer));
    compressor.end();

    return out.toByteArray();
  }

  /**
   * Decrypt and decompress a ciphertext produced by {@link #encrypt(String)}. Every malformed,
   * tampered or foreign ciphertext fails with the same exception type.
   *
   * @param ciphertext the ciphertext
   * @return the plaintext
   * @throws GeneralSecurityException if the ciphertext is malformed or not authentic
   */
  private String decrypt(final String ciphertext) throws GeneralSecurityException {
    try {
      // Reject what can't be a current-format token: too short for version, IV and tag, or a
      // different version (e.g. a CBC token issued before 2.5.0).
      byte[] raw = Base64.getDecoder().decode(ciphertext);
      if (raw.length < 1 + IV_SIZE + TAG_BITS / 8 || raw[0] != FORMAT_VERSION)
        throw new GeneralSecurityException("Invalid ciphertext");

      // Decrypt and verify the tag. doFinal() throws AEADBadTagException for any modification
      // and releases no plaintext in that case, so nothing below ever sees unauthenticated data.
      Cipher cipher = Cipher.getInstance(ENCRYPTION_TRANSFORM);
      cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(encryptionKey, AESALGO),
          new GCMParameterSpec(TAG_BITS, raw, 1, IV_SIZE));
      cipher.updateAAD(raw, 0, 1);
      byte[] decrypted = cipher.doFinal(raw, 1 + IV_SIZE, raw.length - 1 - IV_SIZE);

      return new String(decompress(decrypted), StandardCharsets.UTF_8);
    } catch (GeneralSecurityException e) {
      throw e;
    } catch (RuntimeException | DataFormatException e) {
      // Malformed Base64, bad lengths etc. must not escape as a different exception type: callers
      // map exception types to responses, and different responses per failure act as an oracle.
      throw new GeneralSecurityException("Invalid ciphertext", e);
    }
  }

  /**
   * Inflate the given data, stopping at {@link #MAX_PLAINTEXT_SIZE}. Data is authenticated before
   * it gets here; the cap is defence in depth against a decompression bomb.
   *
   * @param data the deflated data
   * @return the inflated data
   * @throws DataFormatException if the data is corrupt, truncated or inflates beyond the cap
   */
  private static byte[] decompress(final byte[] data) throws DataFormatException {
    Inflater inflater = new Inflater();
    try {
      inflater.setInput(data);

      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buffer = new byte[4096];
      while (!inflater.finished()) {
        int n = inflater.inflate(buffer);
        // No progress and more input or a dictionary needed: the stream ends prematurely. Without
        // this check, the loop would spin forever.
        if (n == 0 && (inflater.needsInput() || inflater.needsDictionary()))
          throw new DataFormatException("Truncated data");
        out.write(buffer, 0, n);
        if (out.size() > MAX_PLAINTEXT_SIZE)
          throw new DataFormatException("Decompressed data exceeds " + MAX_PLAINTEXT_SIZE + " bytes");
      }

      return out.toByteArray();
    } finally {
      inflater.end();
    }
  }

  // Visible for testing
  public ZonedDateTime parseExpiryTime(final String parameter) {
    return ZonedDateTime.parse(parameter, pattern);
  }

  // Visible for testing
  public String encodeExpiryTime(final ZonedDateTime expiry) {
    return pattern.format(expiry);
  }

  /*
   * (non-Javadoc)
   *
   * @see com.neverpile.psu.PreSignedUrlCryptoKit#generatePreSignedUrl(java.time.Duration,
   * java.lang.String)
   */
  public String generatePreSignedUrl(final Duration validityDuration, final String requestedUrl)
      throws GeneralSecurityException {
    // Calculate expiry time
    ZonedDateTime expiryTime = from(validityDuration.addTo(now(ZoneOffset.UTC)));
    String expiresAt = encodeExpiryTime(expiryTime);

    // Only a real, authenticated user may create a PSU. On a permitAll endpoint Spring Security puts
    // an AnonymousAuthenticationToken into the context. Without this check anyone could create a PSU
    // there, and the PSU would later be treated as an authenticated user.
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    if (!trustResolver.isAuthenticated(authentication)
        || looksAnonymous(authentication.getName(), authentication.getAuthorities()))
      throw new InsufficientAuthenticationException("A pre-signed URL can only be created by an authenticated user");

    // Encrypt Authorities
    String encodedAuthorization = encrypt(serializePrincipalAndRoles(authentication));

    // Build Signature
    String signature = buildSignature(requestedUrl, expiresAt, encodedAuthorization);

    // Encode pre-signed Url
    Map<String, String> params = new HashMap<>();
    params.put(SharedSecretCryptoKit.CREDENTIAL, encodedAuthorization);
    params.put(SharedSecretCryptoKit.EXPIRES, expiresAt);
    params.put(SharedSecretCryptoKit.SIGNATURE, signature);

    // FIXME: this doesn't support URLs with existing query parameters. Is this a problem?
    return params.keySet().stream() //
        .map(key -> key + "=" + UriUtils.encode(params.get(key), UTF_8)) //
        .collect(joining("&", requestedUrl + "?", ""));
  }

  private String serializePrincipalAndRoles(final Authentication authentication) {
    StringBuilder builder = new StringBuilder();
    builder.append(authentication.getName()).append("\n");
    authentication.getAuthorities().forEach(a -> builder.append(a).append("\n"));
    return builder.toString();
  }

  /*
   * (non-Javadoc)
   *
   * @see com.neverpile.psu.PreSignedUrlCryptoKit#getPreSignedRequest(jakarta.servlet.http.
   * HttpServletRequest)
   */
  public PreSignedRequest getPreSignedRequest(final HttpServletRequest request) {
    String path = request.getRequestURL().toString();
    String expires = request.getParameter(UrlCryptoKit.EXPIRES);
    String encryptedCredentials = request.getParameter(UrlCryptoKit.CREDENTIAL);

    // Every failure in here throws the same exception with the same message. A request that fails
    // in a distinguishable way (different status code, exception or message) gives an attacker an
    // oracle; versions before 2.5.0 had exactly that (GHSA-f49w-jq3p-j238).
    try {
      if (null == expires || null == encryptedCredentials)
        throw new InvalidSignatureException("The provided signature is invalid");

      // Verify the signature over path, expiry and encrypted credentials BEFORE decrypting
      // anything: unauthenticated input must never reach the cipher or the inflater.
      String signature = buildSignature(path, expires, encryptedCredentials);
      if (!signatureMatches(signature, request.getParameter(UrlCryptoKit.SIGNATURE)))
        throw new InvalidSignatureException("The provided signature is invalid");

      // Authentic from here on. The expiry itself is checked in validatePreSignedRequest().
      ZonedDateTime expiryTime = parseExpiryTime(expires);

      // Decrypt authorities: the first line is the username, every further line a granted authority.
      String[] authentication = decrypt(encryptedCredentials).split("\n");

      String username = authentication[0];
      List<GrantedAuthority> authorities = new ArrayList<>(authentication.length - 1);
      for (int i = 1; i < authentication.length; i++) {
        authorities.add(new SimpleGrantedAuthority(authentication[i]));
      }

      // Reject PSUs created for Spring Security's anonymous user. Versions without the check in
      // generatePreSignedUrl() issued such PSUs; this stops them from working before they expire.
      if (looksAnonymous(username, authorities))
        throw new InvalidSignatureException("The provided signature is invalid");

      return new PreSignedRequest(expiryTime, username, signature, authorities);
    } catch (GeneralSecurityException | DateTimeParseException e) {
      throw new InvalidSignatureException("The provided signature is invalid", e);
    }
  }

  /**
   * Whether the given user looks like Spring Security's anonymous user in its default
   * configuration: principal name {@value #ANONYMOUS_PRINCIPAL}, or {@value #ANONYMOUS_AUTHORITY}
   * as the only authority. The same rule applies when a PSU is created and when it is used, so a
   * PSU is never issued that would be rejected later. Applications that configured another
   * anonymous principal name and other anonymous authorities aren't recognised here; they must
   * rotate the secret key to invalidate PSUs that older versions issued for anonymous users.
   */
  static boolean looksAnonymous(final String username, final Collection<? extends GrantedAuthority> authorities) {
    return ANONYMOUS_PRINCIPAL.equals(username)
        || (authorities.size() == 1 && ANONYMOUS_AUTHORITY.equals(authorities.iterator().next().getAuthority()));
  }

  /**
   * Compare signatures in constant time, so response timing doesn't reveal how many leading
   * characters of a forged signature are correct.
   */
  private static boolean signatureMatches(final String expected, final String provided) {
    return null != provided
        && MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), provided.getBytes(StandardCharsets.UTF_8));
  }

  /*
   * (non-Javadoc)
   *
   * @see com.neverpile.psu.PreSignedUrlCryptoKit#validatePreSignedRequest(com.neverpile.psu.
   * PreSignedRequest, jakarta.servlet.http.HttpServletRequest)
   */
  @Override
  public void validatePreSignedRequest(final PreSignedRequest preSignedRequest, final HttpServletRequest request) {
    if (preSignedRequest.getExpiryTime().isBefore(ZonedDateTime.now())) {
      throw new ExpiredException("The pre-signed URL has expired");
    }

    if (!signatureMatches(preSignedRequest.getSignature(), request.getParameter(UrlCryptoKit.SIGNATURE))) {
      throw new InvalidSignatureException("The provided signature is invalid");
    }
  }

  /*
   * (non-Javadoc)
   *
   * @see com.neverpile.urlcrypto.UrlCryptoKit#isPreSigned(jakarta.servlet.http.HttpServletRequest)
   */
  @Override
  public boolean isPreSigned(final HttpServletRequest request) {
    return request.getParameter(UrlCryptoKit.SIGNATURE) != null;
  }

  /* (non-Javadoc)
   * @see com.neverpile.urlcrypto.UrlCryptoKit#encryptUrl(java.time.Duration, java.lang.String)
   */
  @Override
  public String encryptUrl(final Duration validityDuration, final String url) throws GeneralSecurityException {
    // Calculate expiry time
    String expiresAt;
    if (null != validityDuration) {
      ZonedDateTime expireTime = from(validityDuration.addTo(now(ZoneOffset.UTC)));
      expiresAt = encodeExpiryTime(expireTime);
    } else {
      expiresAt = "";
    }

    return encrypt(expiresAt + "|" + url);
  }

  /* (non-Javadoc)
   * @see com.neverpile.urlcrypto.UrlCryptoKit#decryptUrl(java.lang.String)
   */
  @Override
  public String decryptUrl(final String encrypted) throws GeneralSecurityException {
    return decryptUrl(encrypted, Duration.ofMillis(0));
  }

  /* (non-Javadoc)
   * @see com.neverpile.urlcrypto.UrlCryptoKit#decryptUrl(java.lang.String, Duration)
   */
  @Override
  public String decryptUrl(final String encrypted, Duration gracePeriod) throws GeneralSecurityException {
    String plaintext = decrypt(encrypted);

    String[] parts = plaintext.split("\\|", 2);
    if (parts.length != 2) {
      throw new IllegalArgumentException("Invalid encrypted URL");
    }

    String expiresAt = parts[0];
    if (!expiresAt.isEmpty()) {
      ZonedDateTime expiryTime = parseExpiryTime(expiresAt);

      if (expiryTime.plus(gracePeriod).isBefore(ZonedDateTime.now()))
        throw new ExpiredException("The encrypted URL has expired");
    }

    return parts[1];
  }
}
