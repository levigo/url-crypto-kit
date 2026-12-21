package com.neverpile.urlcrypto.springsecurity;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.method.HandlerMethod;

import com.neverpile.urlcrypto.UrlCryptoKit;
import com.neverpile.urlcrypto.config.UrlCryptoConfiguration;

/**
 * The interceptor must refuse anonymous users itself, so that custom {@link UrlCryptoKit}
 * implementations can't issue PSUs for them.
 */
public class GeneratePreSignedUrlInterceptorTest {
  @AfterEach
  public void clearContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void testThat_anonymousUserCannotGeneratePSUEvenWithCustomKit() throws Exception {
    UrlCryptoKit customKit = mock(UrlCryptoKit.class);
    GeneratePreSignedUrlInterceptor interceptor = new GeneratePreSignedUrlInterceptor();
    ReflectionTestUtils.setField(interceptor, "crypto", customKit);
    ReflectionTestUtils.setField(interceptor, "config", new UrlCryptoConfiguration());

    SecurityContextHolder.getContext().setAuthentication(new AnonymousAuthenticationToken("key", "anonymousUser",
        AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));

    MockHttpServletRequest request = new MockHttpServletRequest("GET", "/public");
    request.setParameter(UrlCryptoKit.DURATION, "PT1H");
    HandlerMethod handler = new HandlerMethod(new DummyResource(), "publicResource");

    assertThatThrownBy(() -> interceptor.preHandle(request, new MockHttpServletResponse(), handler)) //
        .isInstanceOf(InsufficientAuthenticationException.class);
    verifyNoInteractions(customKit);
  }
}
