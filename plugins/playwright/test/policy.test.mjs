import assert from "node:assert/strict";
import test from "node:test";
import {
  DEFAULT_MAX_IMAGE_BYTES,
  checkImageBudget,
  isForbiddenHost,
  isLoopbackHost,
  redactSensitiveText,
  sanitizeNetworkURL,
  validateCDPEndpoint,
  validateCDPPageURL,
  validateCredentialRef,
  validateTargetURL,
} from "../policy.mjs";

test("permanently blocks gemini.google.com, OAuth redirect, trailing-dot, IPv6/IMDS/NAT64/hex/decimal/metadata hosts", () => {
  const blocked = [
    "https://gemini.google.com/app/abc",
    "https://gemini.google.com./app/abc",
    "https://sub.gemini.google.com/",
    "https://bard.google.com/",
    "https://oauth-redirect.googleusercontent.com/r",
    "https://oauth-redirect-foo.googleusercontent.com/r",
    "http://metadata/computeMetadata/v1/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://169.254.169.254/latest/meta-data/",
    "http://169.254.169.254./latest/meta-data/",
    "http://100.100.100.200/latest/meta-data/",
    "http://168.63.129.16/machine/",
    "http://169.254.170.2/v2/credentials",
    "http://0/",
    "http://0.0.0.0:8080/",
    "http://0.1.2.3/",
    "http://0xa9fea9fe/latest/meta-data/",
    "http://0251.0376.0251.0376/latest/meta-data/",
    "http://169.254.43518/latest/meta-data/",
    "http://2852039166/latest/meta-data/",
    "http://[::]/",
    "http://[::169.254.169.254]/latest/meta-data/",
    "http://[::a9fe:a9fe]/latest/meta-data/",
    "http://[::ffff:169.254.169.254]/latest/meta-data/",
    "http://[::ffff:a9fe:a9fe]/latest/meta-data/",
    "http://[::ffff:0.0.0.0]/",
    "http://[::ffff:100.100.100.200]/",
    "http://[64:ff9b::169.254.169.254]/",
    "http://[64:ff9b::a9fe:a9fe]/",
    "http://[64:ff9b::1.2.3.4]/",
    "http://[fc00::1]/",
    "http://[fd00:ec2::254]/latest/meta-data/",
    "http://[fe80::1]/",
    "http://100.64.250.5/",
    "http://[2002:a9fe:a9fe::]/",
    "http://[2001:0000::1]/",
    "http://[64:ff9b:1::1]/",
    "http://[fec0::1]/",
    "http://[::ffff:0:169.254.169.254]/",
    "http://foo.metadata.goog/",
    "http://224.0.0.1/",
    "http://240.0.0.1/",
    "http://[ff02::1]/",
  ];
  const permissive = {
    allowed_origins: [
      "https://gemini.google.com",
      "http://metadata",
      "http://169.254.169.254",
      "http://100.100.100.200",
      "http://168.63.129.16",
      "http://0.0.0.0:*",
      "http://[::]:*",
      "http://[64:ff9b::1.2.3.4]",
      "http://[fd00:ec2::254]",
    ],
  };
  for (const url of blocked) {
    const res = validateTargetURL(url, permissive);
    assert.equal(res.ok, false, `expected blocked: ${url}`);
  }
  const directBlocked = [
    "gemini.google.com",
    "gemini.google.com.",
    "metadata",
    "0",
    "0xa9fea9fe",
    "2852039166",
    "0251.0376.0251.0376",
    "169.254.43518",
    "100.100.100.200",
    "168.63.129.16",
    "::",
    "::169.254.169.254",
    "::a9fe:a9fe",
    "::ffff:a9fe:a9fe",
    "64:ff9b::a9fe:a9fe",
    "fc00::1",
    "fd00:ec2::254",
    "fe80::1",
    "fe80::1%eth0",
  ];
  for (const host of directBlocked) {
    assert.equal(isForbiddenHost(host), true, `expected forbidden host: ${host}`);
  }
  assert.equal(isForbiddenHost("localhost"), false);
  assert.equal(isForbiddenHost("127.0.0.2"), false);
  assert.equal(isForbiddenHost("::1"), false);
  assert.equal(isForbiddenHost("::ffff:127.0.0.1"), false);
});

test("allows loopback origins by default (incl. ::1 and 127.0.0.0/8) and rejects unallowlisted hosts, schemes, and malformed wildcard ports", () => {
  assert.equal(validateTargetURL("http://127.0.0.1:3000/login").ok, true);
  assert.equal(validateTargetURL("http://localhost:5173/").ok, true);
  assert.equal(validateTargetURL("http://[::1]:3000/app").ok, true);
  assert.equal(isLoopbackHost("::1"), true);
  assert.equal(isLoopbackHost("127.0.0.2"), true);
  assert.equal(validateTargetURL("https://example.com/").ok, false);
  assert.equal(validateTargetURL("file:///etc/passwd").ok, false);
  assert.equal(validateTargetURL("javascript:alert(1)").ok, false);
  assert.equal(validateTargetURL("https://staging.example.com/app", { allowed_origins: ["https://staging.example.com"] }).ok, true);

  for (const badPattern of [
    "http://staging.example.com:80:*",
    "https://staging.example.com:443:*",
    "https://staging.example.com:8443:*",
    "http://[::1]:80:*",
    "https://staging.example.com/:*",
    "https://user@staging.example.com:*",
  ]) {
    assert.equal(
      validateTargetURL("https://staging.example.com:9000/app", { allowed_origins: [badPattern] }).ok,
      false,
      `expected malformed pattern rejected: ${badPattern}`,
    );
    assert.equal(
      validateTargetURL("http://staging.example.com:9000/app", { allowed_origins: [badPattern] }).ok,
      false,
      `expected malformed pattern rejected: ${badPattern}`,
    );
  }
});

test("redacts tokens, headers, JSON secrets, query params, and raw/encoded/base64 injected secrets", () => {
  const secret = "MyDemo Pass!99";
  const secretUrl = encodeURIComponent(secret);
  const secretPlus = secretUrl.replace(/%20/g, "+");
  const secretB64 = Buffer.from(secret, "utf8").toString("base64");
  // Build synthetic token literals dynamically to avoid triggering static secret scanners.
  const ghClassic = ["ghp", "1234567890abcdefghij1234567890123456"].join("_");
  const ghFine = ["github", "pat", "1234567890abcdefghij123456"].join("_");
  const graftPlugin = ["gplg1", "abcdefghijklmnopqrstuv"].join("_");
  const awsKey = `AKIA${"0123456789ABCDEF"}`;
  const googleKey = `AIza${"A".repeat(35)}`;
  const skKey = `sk-${"proj1234567890abcdefghij"}`;
  const slackKey = `xoxb-${"1234567890-1234567890-abcdef"}`;

  const sample = [
    "Authorization: Bearer abc.def.ghi",
    "Authorization: Basic dXNlcjpwYXNz",
    "Cookie: session=topsecretcookie; theme=dark",
    "Set-Cookie: sid=anothercookie; HttpOnly; Secure",
    "X-API-Key: my-header-key-999",
    '{"password":"json-pw-val","token":"json-tok-val","secret":"json-sec-val","api_key":"json-key-val"}',
    "url=http://localhost/?access_token=xyz&refresh_token=rft&client_secret=cls&code=oauthcode&sid=sval&sig=sigval&x-amz-signature=amzsig&password=secret",
    ghClassic,
    ghFine,
    graftPlugin,
    awsKey,
    googleKey,
    skKey,
    slackKey,
    `raw=${secret}`,
    `url=${secretUrl}`,
    `plus=${secretPlus}`,
    `b64=${secretB64}`,
  ].join("\n");

  const out = redactSensitiveText(sample, [secret]);
  for (const leaked of [
    "abc.def.ghi",
    "dXNlcjpwYXNz",
    "topsecretcookie",
    "anothercookie",
    "my-header-key-999",
    "json-pw-val",
    "json-tok-val",
    "json-sec-val",
    "json-key-val",
    "=xyz",
    "=rft",
    "=cls",
    "=oauthcode",
    "=sval",
    "=sigval",
    "=amzsig",
    "=secret",
    ghClassic,
    ghFine,
    graftPlugin,
    awsKey,
    googleKey,
    skKey,
    slackKey,
    secret,
    secretUrl,
    secretPlus,
    secretB64,
  ]) {
    assert.equal(out.includes(leaked), false, `expected redacted: ${leaked}`);
  }
});

test("enforces screenshot image size budget under 2 MiB wire limit", () => {
  assert.equal(checkImageBudget(512 * 1024).ok, true);
  assert.equal(checkImageBudget(DEFAULT_MAX_IMAGE_BYTES + 1).ok, false);
  assert.equal(checkImageBudget(3 * 1024 * 1024, 5 * 1024 * 1024).ok, false);
  assert.equal(checkImageBudget(0).ok, false);
});

test("rejects embedded URL credentials and unsafe credential_ref names", () => {
  assert.equal(validateTargetURL("http://user:pass@127.0.0.1:3000/").ok, false);
  assert.equal(validateCredentialRef("GRAFT_PLAYWRIGHT_CRED_DEMO_PASS").ok, true);
  assert.equal(validateCredentialRef("APP_LOGIN_PASS", { allowed_credential_refs: ["APP_LOGIN_PASS"] }).ok, true);
  assert.equal(validateCredentialRef("GRAFT_TEST_DEMO_PASS").ok, false);
  assert.equal(validateCredentialRef("GRAFT_AGENT_TOKEN").ok, false);
  assert.equal(validateCredentialRef("GITHUB_TOKEN").ok, false);
  assert.equal(validateCredentialRef("PATH").ok, false);
  assert.equal(validateCredentialRef("GRAFT_PLUGIN_CONFIG").ok, false);
  assert.equal(validateCredentialRef("lowercase_var").ok, false);
});

test("validateCDPEndpoint enforces strict http loopback origins with explicit ports", () => {
  assert.equal(validateCDPEndpoint("http://127.0.0.1:9222").ok, true);
  assert.equal(validateCDPEndpoint("http://localhost:9222/").ok, true);
  assert.equal(validateCDPEndpoint("http://[::1]:9222").ok, true);

  for (const bad of [
    "",
    "https://127.0.0.1:9222",
    "ws://127.0.0.1:9222/devtools/browser/1",
    "http://127.0.0.1",
    "http://127.0.0.1:9222/json/version",
    "http://user:pass@127.0.0.1:9222",
    "http://0.0.0.0:9222",
    "http://10.0.0.5:9222",
    "http://100.64.250.2:9222",
    "http://169.254.169.254:9222",
    "http://example.com:9222",
  ]) {
    assert.equal(validateCDPEndpoint(bad).ok, false, `expected rejected cdp_endpoint: ${bad}`);
  }
});

test("validateCDPPageURL enforces blocklist and opt-in file:// gating, and sanitizeNetworkURL scrubs secrets", () => {
  assert.equal(validateCDPPageURL("http://127.0.0.1:5173/?page=studio").ok, true);
  assert.equal(validateCDPPageURL("https://gemini.google.com/app", { allowed_origins: ["https://gemini.google.com"] }).ok, false);
  assert.equal(validateCDPPageURL("file:///app/dist/index.html").ok, false);
  assert.equal(validateCDPPageURL("file:///app/dist/index.html", { allow_cdp_file_urls: true }).ok, true);
  assert.equal(validateCDPPageURL("file:///app/../etc/passwd", { allow_cdp_file_urls: true }).ok, false);

  const clean = sanitizeNetworkURL("http://user:pw@127.0.0.1:8086/api?token=secret123&mode=1");
  assert.equal(clean.includes("user"), false);
  assert.equal(clean.includes("secret123"), false);
  assert.match(clean, /mode=1/);
});
