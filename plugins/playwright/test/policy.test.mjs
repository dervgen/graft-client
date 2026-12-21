import assert from "node:assert/strict";
import test from "node:test";
import {
  DEFAULT_MAX_IMAGE_BYTES,
  checkImageBudget,
  isForbiddenHost,
  redactSensitiveText,
  validateCredentialRef,
  validateTargetURL,
} from "../policy.mjs";

test("permanently blocks gemini.google.com, OAuth redirect, trailing-dot, IPv4-mapped IPv6, and cloud metadata hosts", () => {
  const blocked = [
    "https://gemini.google.com/app/abc",
    "https://gemini.google.com./app/abc",
    "https://sub.gemini.google.com/",
    "https://bard.google.com/",
    "https://oauth-redirect.googleusercontent.com/r",
    "http://169.254.169.254/latest/meta-data/",
    "http://169.254.169.254./latest/meta-data/",
    "http://[::ffff:169.254.169.254]/latest/meta-data/",
    "http://2852039166/latest/meta-data/",
    "http://169.254.170.2/v2/credentials",
    "http://[fe80::1]/",
    "http://0.0.0.0:8080/",
    "http://metadata.google.internal/computeMetadata/v1/",
  ];
  for (const url of blocked) {
    const res = validateTargetURL(url, { allowed_origins: ["https://gemini.google.com", "http://169.254.169.254", "http://0.0.0.0:*"] });
    assert.equal(res.ok, false, `expected blocked: ${url}`);
  }
  assert.equal(isForbiddenHost("gemini.google.com"), true);
  assert.equal(isForbiddenHost("gemini.google.com."), true);
  assert.equal(isForbiddenHost("::ffff:a9fe:a9fe"), true);
  assert.equal(isForbiddenHost("localhost"), false);
});

test("allows loopback origins by default and rejects unallowlisted hosts and schemes", () => {
  assert.equal(validateTargetURL("http://127.0.0.1:3000/login").ok, true);
  assert.equal(validateTargetURL("http://localhost:5173/").ok, true);
  assert.equal(validateTargetURL("https://example.com/").ok, false);
  assert.equal(validateTargetURL("file:///etc/passwd").ok, false);
  assert.equal(validateTargetURL("javascript:alert(1)").ok, false);
  assert.equal(validateTargetURL("https://staging.example.com/app", { allowed_origins: ["https://staging.example.com"] }).ok, true);
});

test("redacts tokens, passwords, and injected credential_ref values in text", () => {
  const out = redactSensitiveText(
    "Authorization: Bearer abc.def.ghi url=http://localhost/?access_token=xyz&password=secret ghp_1234567890abcdefghij1234567890123456 locator.fill(MyDemoPass!99)",
    ["MyDemoPass!99"],
  );
  assert.equal(out.includes("abc.def.ghi"), false);
  assert.equal(out.includes("=xyz"), false);
  assert.equal(out.includes("=secret"), false);
  assert.equal(out.includes("ghp_1234567890"), false);
  assert.equal(out.includes("MyDemoPass!99"), false);
});

test("enforces screenshot image size budget under 2 MiB wire limit", () => {
  assert.equal(checkImageBudget(512 * 1024).ok, true);
  assert.equal(checkImageBudget(DEFAULT_MAX_IMAGE_BYTES + 1).ok, false);
  assert.equal(checkImageBudget(3 * 1024 * 1024, 5 * 1024 * 1024).ok, false);
  assert.equal(checkImageBudget(0).ok, false);
});

test("rejects embedded URL credentials and unsafe credential_ref names", () => {
  assert.equal(validateTargetURL("http://user:pass@127.0.0.1:3000/").ok, false);
  assert.equal(validateCredentialRef("GRAFT_TEST_DEMO_PASS").ok, true);
  assert.equal(validateCredentialRef("PATH").ok, false);
  assert.equal(validateCredentialRef("GRAFT_PLUGIN_CONFIG").ok, false);
  assert.equal(validateCredentialRef("lowercase_var").ok, false);
});
