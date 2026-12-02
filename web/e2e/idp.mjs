// A small but real OpenID Connect provider (node-oidc-provider) for browser tests: authorization
// code + PKCE, signed RS256 JWT access tokens with our API audience, email and role claims.
// Sign-in uses the provider's built-in dev pages: any password is accepted for a known user.
import Provider from "oidc-provider";

const PORT = Number(process.env.IDP_PORT ?? 4010);
const ISSUER = `http://localhost:${PORT}`;
const APP = process.env.APP_URL ?? "http://localhost:3100";

export const USERS = {
  "emma@acme.test": { name: "Emma Employee" },
  "eli@acme.test": { name: "Eli Employee" },
  "boss@acme.test": { name: "Bea Boss" },
  "paula@acme.test": { name: "Paula Pager" },
  "xena@acme.test": { name: "Xena Xss" },
  "admin@acme.test": { name: "Ada Admin" },
  "gus@globex.test": { name: "Gus Globex" },
  "admin@rotato.test": { name: "Rosa Rotato" },
  "agent@it.example": { name: "Sam Staff", roles: ["it-staff"] },
  "agent2@it.example": { name: "Sue Staff", roles: ["it-staff"] },
  "owner@esyshapes.test": { name: "Olive Owner", roles: ["platform-owner"] },
  "unknown@nowhere.test": { name: "Nobody Known" },
};

const provider = new Provider(ISSUER, {
  clients: [{
    client_id: "it-web",
    client_secret: "e2e-client-secret",
    redirect_uris: [`${APP}/auth/callback`],
    post_logout_redirect_uris: [`${APP}/login?signedout=1`],
    grant_types: ["authorization_code"],
    response_types: ["code"],
    token_endpoint_auth_method: "client_secret_post",
  }],
  scopes: ["openid", "profile", "email"],
  claims: { openid: ["sub"], profile: ["name"], email: ["email", "email_verified"] },
  pkce: { required: () => true },
  cookies: { keys: ["e2e-cookie-key-1", "e2e-cookie-key-2"] },
  features: {
    devInteractions: { enabled: true },
    rpInitiatedLogout: { enabled: true },
    resourceIndicators: {
      enabled: true,
      defaultResource: () => "https://api.it.example",
      useGrantedResource: () => true,
      getResourceServerInfo: () => ({
        scope: "openid profile email",
        audience: "it-api",
        accessTokenFormat: "jwt",
        accessTokenTTL: 600,
        jwt: { sign: { alg: "RS256" } },
      }),
    },
  },
  findAccount: async (_ctx, id) => ({
    accountId: id,
    async claims() {
      const u = USERS[id] ?? { name: id };
      return { sub: id, email: id, email_verified: true, name: u.name };
    },
  }),
  extraTokenClaims: async (_ctx, token) => {
    const id = token.accountId;
    const u = USERS[id] ?? { name: id };
    return {
      email: id,
      email_verified: true,
      name: u.name,
      auth_time: Math.floor(Date.now() / 1000), // each token is issued right after a sign-in here
      realm_access: { roles: u.roles ?? [] },
    };
  },
  ttl: { AccessToken: 600, AuthorizationCode: 60, Session: 3600, Grant: 3600, Interaction: 600, IdToken: 600 },
});

provider.listen(PORT, () => console.log(`test IdP listening on ${ISSUER}`));
