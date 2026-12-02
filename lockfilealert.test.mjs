import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { main } from "./lockfilealert.mjs";

const counts = (overrides = {}) => ({
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
    total: 0,
    known_exploited: 0,
    ...overrides,
});

const match = {
    id: 7,
    status: "fix_available",
    vulnerability: {
        id: "GHSA-63hm-g96r-2m2q",
        cve_ids: ["CVE-2024-52301"],
        severity: "high",
        known_exploited: true,
    },
    package: {
        name: "laravel/framework",
        installed_version: "11.31.0",
        fixed_version: "11.31.1",
        update_type: "patch",
    },
};

/**
 * A fake API: routes are "METHOD path" => (url, init) => [status, body].
 */
function run(argv, routes, { env = {}, cwd = process.cwd() } = {}) {
    const requests = [];
    let out = "";
    let err = "";

    const fetch = async (url, init) => {
        requests.push({
            method: init.method,
            url: new URL(url),
            headers: init.headers,
            body: init.body,
        });
        const key = `${init.method} ${new URL(url).pathname}`;
        const handler = routes[key];

        if (!handler) {
            return new Response(JSON.stringify({ message: "Not Found" }), {
                status: 404,
            });
        }

        const [status, body] = handler(new URL(url), init);

        return new Response(JSON.stringify(body), { status });
    };

    return main(argv, {
        env: { LOCKFILEALERT_TOKEN: "secret", ...env },
        cwd,
        fetch,
        stdout: (text) => (out += text),
        stderr: (text) => (err += text),
    }).then((code) => ({ code, out, err, requests }));
}

async function directory(files) {
    const dir = await mkdtemp(join(tmpdir(), "lockfilealert-cli-"));

    for (const [name, contents] of Object.entries(files)) {
        await mkdir(join(dir, name, ".."), { recursive: true });
        await writeFile(join(dir, name), contents);
    }

    return dir;
}

const uploadSummary = (overrides = {}) => ({
    snapshot_id: 1,
    application_id: 42,
    name: "composer.lock",
    format: "composer.lock",
    components: 3,
    vulnerabilities: counts(),
    fail_on: null,
    passed: true,
    url: "https://example.test/applications/42",
    ...overrides,
});

test("uploads every lockfile in the directory to the application of the token", async () => {
    const cwd = await directory({
        "composer.lock": '{"content-hash": "x", "packages": []}',
        "package-lock.json": '{"lockfileVersion": 3}',
        "README.md": "# not a lockfile",
    });

    const { code, out, requests } = await run(
        ["upload", "--fail-on", "critical"],
        {
            "GET /api/v1/token": () => [200, { id: 42, kind: "application" }],
            "POST /api/v1/applications/42/lockfile": () => [
                200,
                uploadSummary(),
            ],
        },
        { cwd },
    );

    assert.equal(code, 0);
    assert.deepEqual(
        requests.map((request) => `${request.method} ${request.url.pathname}`),
        [
            "GET /api/v1/token",
            "POST /api/v1/applications/42/lockfile",
            "POST /api/v1/applications/42/lockfile",
        ],
    );
    assert.equal(requests[1].headers.Authorization, "Bearer secret");
    assert.equal(requests[1].url.searchParams.get("fail_on"), "critical");
    assert.equal(requests[1].url.searchParams.has("name"), false);
    assert.match(String(requests[1].body), /content-hash/);
    assert.match(out, /composer\.lock: 3 packages \(composer\.lock\)\n/);
    assert.match(out, /Application: no open vulnerabilities/);
    assert.match(out, /Passed: nothing open at critical or higher/);
});

test("judges the application after the last upload, when every file is up to date", async () => {
    const cwd = await directory({
        "composer.lock": '{"content-hash": "x", "packages": []}',
        "package-lock.json": '{"lockfileVersion": 3}',
    });
    // The old package-lock.json still counts after the composer.lock upload.
    const responses = [
        [
            409,
            uploadSummary({
                vulnerabilities: counts({ high: 27, total: 27 }),
                passed: false,
            }),
        ],
        [200, uploadSummary({ name: "package-lock.json" })],
    ];

    const { code, out } = await run(
        ["upload", "--fail-on", "high", "--application", "42"],
        {
            "POST /api/v1/applications/42/lockfile": () => responses.shift(),
        },
        { cwd },
    );

    assert.equal(code, 0);
    assert.doesNotMatch(out, /27/);
    assert.match(out, /Application: no open vulnerabilities/);
    assert.match(out, /Passed: nothing open at high or higher/);
});

test("exits with 1 when fail_on is reached, and sends SBOMs to the SBOM endpoint", async () => {
    const cwd = await directory({
        "build/sbom.json": '{"bomFormat": "CycloneDX", "specVersion": "1.6"}',
    });

    const { code, out, requests } = await run(
        [
            "upload",
            "build/sbom.json",
            "--fail-on",
            "high",
            "--application",
            "42",
        ],
        {
            "POST /api/v1/applications/42/sbom": () => [
                409,
                uploadSummary({
                    vulnerabilities: counts({
                        high: 2,
                        total: 2,
                        known_exploited: 1,
                    }),
                    passed: false,
                }),
            ],
        },
        { cwd },
    );

    assert.equal(code, 1);
    assert.equal(requests.length, 1);
    assert.equal(requests[0].url.origin, "https://lockfilealert.com");
    // Files in a subdirectory are named by their path.
    assert.equal(requests[0].url.searchParams.get("name"), "build/sbom.json");
    assert.match(out, /2 open vulnerabilities \(2 high, 1 known exploited\)/);
    assert.match(out, /Failed: open vulnerabilities at high or higher/);
});

test("check lists the open matches at the threshold", async () => {
    const { code, out, requests } = await run(
        ["check", "--fail-on", "high"],
        {
            "GET /api/v1/applications/42": () => [
                409,
                {
                    name: "Webshop",
                    url: "https://example.test/applications/42",
                    vulnerabilities: counts({
                        high: 1,
                        total: 1,
                        known_exploited: 1,
                    }),
                    lifecycle: [
                        {
                            name: "PHP",
                            cycle: "8.1",
                            status: "end_of_life",
                            eol_date: "2025-12-31",
                        },
                    ],
                    passed: false,
                },
            ],
            "GET /api/v1/applications/42/matches": () => [
                200,
                {
                    data: [match],
                    meta: { total: 1, current_page: 1, last_page: 1 },
                },
            ],
        },
        { env: { LOCKFILEALERT_APPLICATION: "42" } },
    );

    assert.equal(code, 1);
    assert.equal(requests[0].url.searchParams.get("fail_on"), "high");
    assert.equal(requests[1].url.searchParams.get("min_severity"), "high");
    assert.match(out, /Webshop: 1 open vulnerability/);
    assert.match(
        out,
        /HIGH KEV {2}CVE-2024-52301 {2}laravel\/framework 11\.31\.0 {2}fixed in 11\.31\.1/,
    );
    assert.match(out, /End of life: PHP 8\.1/);
});

test("matches follows the pages", async () => {
    const { code, out, requests } = await run(
        ["matches", "--status", "all", "--application", "42", "--json"],
        {
            "GET /api/v1/applications/42/matches": (url) => [
                200,
                {
                    data: [
                        { ...match, id: Number(url.searchParams.get("page")) },
                    ],
                    meta: {
                        current_page: Number(url.searchParams.get("page")),
                        last_page: 2,
                    },
                },
            ],
        },
    );

    assert.equal(code, 0);
    assert.equal(requests[0].url.searchParams.get("status"), "all");
    assert.equal(requests[0].url.searchParams.has("known_exploited"), false);
    assert.deepEqual(
        JSON.parse(out).map((item) => item.id),
        [1, 2],
    );
});

test("vex writes the document to a file", async () => {
    const cwd = await directory({});

    const { code } = await run(
        ["vex", "--application", "42", "-o", "vex.json"],
        {
            "GET /api/v1/applications/42/vex": () => [
                200,
                { bomFormat: "CycloneDX" },
            ],
        },
        { cwd },
    );

    assert.equal(code, 0);
    assert.equal(
        JSON.parse(await readFile(join(cwd, "vex.json"), "utf8")).bomFormat,
        "CycloneDX",
    );
});

test("reports errors with exit code 2", async () => {
    const noToken = await run(
        ["check"],
        {},
        { env: { LOCKFILEALERT_TOKEN: "" } },
    );
    assert.equal(noToken.code, 2);
    assert.match(noToken.err, /No token/);

    const badSeverity = await run(["check", "--fail-on", "severe"], {});
    assert.equal(badSeverity.code, 2);
    assert.match(
        badSeverity.err,
        /--fail-on must be one of critical, high, medium, low/,
    );

    const forbidden = await run(["check", "--application", "42"], {
        "GET /api/v1/applications/42": () => [
            403,
            { message: "Your plan does not include the API. Upgrade to Pro." },
        ],
    });
    assert.equal(forbidden.code, 2);
    assert.match(forbidden.err, /403: Your plan does not include the API/);

    const empty = await run(
        ["upload", "--application", "42"],
        {},
        { cwd: await directory({}) },
    );
    assert.equal(empty.code, 2);
    assert.match(empty.err, /No lockfile found/);
});

test("targets a server by ID and refuses an application and a server together", async () => {
    const server = await run(["check", "--server", "7", "--json"], {
        "GET /api/v1/servers/7": () => [
            200,
            { id: 7, kind: "server", vulnerabilities: counts() },
        ],
    });
    assert.equal(server.code, 0);
    assert.equal(
        server.requests[0].url.href,
        "https://lockfilealert.com/api/v1/servers/7",
    );

    const both = await run(
        ["check", "--application", "1", "--server", "7"],
        {},
    );
    assert.equal(both.code, 2);
    assert.match(both.err, /either an application or a server/);
});

test("prints help and version", async () => {
    assert.match((await run([], {})).out, /Usage:/);
    assert.match((await run(["--version"], {})).out, /^\d+\.\d+\.\d+\n$/);
});
