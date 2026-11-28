import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
  TrustPortDirectoryClient,
  fromCiveHubDirectory,
  fromGoogleWorkspaceUsers,
  parseSafeCSV,
} from "../dist/directory.js";

test("parseSafeCSV, connectors, and safe preview/apply", async () => {
  const csv = "email,alternative_email,display_name,department\nada@mgxresearch.com,ada@gmail.com,=Ada Obi,Engineering\n";
  const csvRecords = parseSafeCSV(csv, { companyDomain: "mgxresearch.com", companyName: "MGX" });
  assert.equal(csvRecords.length, 1);
  assert.equal(csvRecords[0].first_name, "Ada");
  assert.equal(csvRecords[0].attributes.alternative_email, "ada@gmail.com");

  const civeRecords = fromCiveHubDirectory(
    [{ id: "1", email: "emekaorjiani@mgxresearch.com", alternative_email: "icrationscompany@gmail.com", display_name: "Chukwuemeka Orjiani" }],
    { companyName: "MGX" },
  );
  assert.equal(civeRecords[0].attributes.alternative_email, "icrationscompany@gmail.com");

  const googleRecords = fromGoogleWorkspaceUsers(
    [{ id: "g1", primaryEmail: "bob@mgxresearch.com", recoveryEmail: "bob@gmail.com", name: { fullName: "Bob Smith" } }],
    { companyName: "MGX" },
  );
  assert.equal(googleRecords[0].first_name, "Bob");
  assert.equal(googleRecords[0].attributes.alternative_email, "bob@gmail.com");

  const srv = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const body = JSON.parse(raw || "{}");
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          run_id: "r1",
          applied: body.mode === "apply",
          plan_hash: "ph-1",
          summary: { total: 1, create: 1, update: 0, link: 0, unchanged: 0, disable: 0, review: 0, skip: 0 },
          items: [],
        }),
      );
    });
  });

  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  try {
    const client = new TrustPortDirectoryClient({ baseUrl: `http://127.0.0.1:${port}`, bearerToken: "test_mock_token" });
    const res = await client.previewAndApplySafe(civeRecords, { source: "civehub-mgx" });
    assert.equal(res.applied, true);
    assert.equal(res.plan_hash, "ph-1");
  } finally {
    srv.close();
  }
});
