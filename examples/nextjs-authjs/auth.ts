// Auth.js (next-auth v5) configured with AnvilID as a generic OpenID Connect provider.
// type "oidc" makes Auth.js read the discovery document from `issuer` and use the
// authorization code flow with PKCE (S256). The issuer must be exactly AnvilID's public URL.
//
// AnvilID's ID token identifies the user (sub) but does not carry the profile and email claims
// when an access token is issued, so `idToken: false` tells Auth.js to read them from the
// UserInfo endpoint. Auth.js still validates the ID token and checks that UserInfo's sub matches.
import NextAuth from "next-auth";

export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [
    {
      id: "anvilid",
      name: "AnvilID",
      type: "oidc",
      issuer: process.env.AUTH_ANVILID_ISSUER,
      clientId: process.env.AUTH_ANVILID_ID,
      clientSecret: process.env.AUTH_ANVILID_SECRET,
      idToken: false,
    },
  ],
});
