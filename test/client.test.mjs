import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import crypto from "node:crypto";
import { TrustPortIdentityClient, generatePKCE, generateState, generateNonce } from "../dist/index.js";

function b64u(buf) {
  return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function signRS256(privateKey, kid, payload) {
  const h = b64u(JSON.stringify({ alg: "RS256", typ: "JWT", kid }));
  const b = b64u(JSON.stringify(payload));
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(`${h}.${b}`);
  const sig = signer.sign(privateKey);
  return `${h}.${b}.${b64u(sig)}`;
}

test("TrustPortIdentityClient OIDC flow and RS256 verification", async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = publicKey.export({ format: "jwk" });
  const kid = "node-test-kid";

  let baseUrl = "";
  const server = http.createServer((req, res) => {
    res.setHeader("Content-Type", "application/json");
    if (req.url === "/.well-known/openid-configuration") {
      res.end(
        JSON.stringify({
          issuer: baseUrl,
          authorization_endpoint: `${baseUrl}/oauth/authorize`,
          token_endpoint: `${baseUrl}/oauth/token`,
          userinfo_endpoint: `${baseUrl}/oidc/userinfo`,
          jwks_uri: `${baseUrl}/.well-known/jwks.json`,
          end_session_endpoint: `${baseUrl}/oidc/logout`,
        }),
      );
      return;
    }
    if (req.url === "/.well-known/jwks.json") {
      res.end(JSON.stringify({ keys: [{ ...jwk, kid, use: "sig", alg: "RS256" }] }));
      return;
    }
    if (req.url === "/oauth/token" && req.method === "POST") {
      const now = Math.floor(Date.now() / 1000);
      res.end(
        JSON.stringify({
          access_token: signRS256(privateKey, kid, { sub: "u1", iss: baseUrl, tid: "t1", iat: now, exp: now + 900 }),
          id_token: signRS256(privateKey, kid, {
            sub: "u1",
            iss: baseUrl,
            aud: "civehub-app",
            tid: "t1",
            email: "ada@civehub.com",
            nonce: "n-1",
            iat: now,
            exp: now + 900,
          }),
          token_type: "Bearer",
          expires_in: 900,
        }),
      );
      return;
    }
    if (req.url === "/oidc/userinfo") {
      res.end(JSON.stringify({ sub: "u1", email: "ada@civehub.com", name: "Ada Obi", tid: "t1" }));
      return;
    }
    res.statusCode = 404;
    res.end("{}");
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const client = new TrustPortIdentityClient({
      issuer: baseUrl,
      clientId: "civehub-app",
      clientSecret: "test_mock_secret",
      redirectUri: "https://my.civehub.com/sso/trustport/callback",
    });

    const pkce = await generatePKCE();
    assert.equal(pkce.method, "S256");
    const state = generateState();
    const nonce = generateNonce();
    assert.ok(state.length > 10 && nonce.length > 10);

    const authUrl = client.buildAuthorizationUrl({ state, nonce: "n-1", codeChallenge: pkce.codeChallenge });
    assert.ok(authUrl.includes("code_challenge_method=S256"));

    const code = client.verifyCallbackParams(new URLSearchParams({ code: "c1", state, iss: baseUrl }), state);
    assert.equal(code, "c1");

    const tok = await client.exchangeCode({ code, codeVerifier: pkce.codeVerifier });
    const claims = await client.verifyIdToken(tok.id_token, "n-1");
    assert.equal(claims.email, "ada@civehub.com");
    assert.equal(claims.tid, "t1");

    const info = await client.getUserInfo(tok.access_token);
    assert.equal(info.name, "Ada Obi");
  } finally {
    server.close();
  }
});
