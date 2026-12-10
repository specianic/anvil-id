package dev.anvilid.example;

import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;

/**
 * The one page of the example. Spring Security's default configuration requires a signed-in user
 * for every request and sends anonymous users to AnvilID (oauth2Login), so this handler only runs
 * after the authorization code flow has completed and the ID token has been validated.
 */
@RestController
public class HomeController {

    @GetMapping(value = "/", produces = MediaType.TEXT_HTML_VALUE)
    public String home(@AuthenticationPrincipal OidcUser user) {
        String who = user.getEmail() != null ? user.getEmail() : user.getSubject();
        return """
                <!doctype html>
                <html lang="en">
                <head><meta charset="utf-8"><title>AnvilID Spring Boot example</title></head>
                <body>
                  <h1>AnvilID Spring Boot example</h1>
                  <p>Signed in as <strong>%s</strong></p>
                  <p>Subject: <code>%s</code></p>
                  <p><a href="/logout">Sign out</a></p>
                </body>
                </html>
                """.formatted(HtmlUtils.htmlEscape(who), HtmlUtils.htmlEscape(user.getSubject()));
    }
}
