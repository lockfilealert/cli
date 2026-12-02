#!/usr/bin/env node
// LockFileAlert CLI: upload lockfiles and SBOMs, and check an application from CI.
// One file, no dependencies, Node.js 18 or newer.
// Docs: https://lockfilealert.com/docs/cli

import { realpathSync } from "node:fs";
import { readFile, readdir, writeFile } from "node:fs/promises";
import { basename, dirname, relative, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

export const VERSION = "1.0.2";
const URL_BASE = "https://lockfilealert.com/api/v1/";

const SEVERITIES = ["critical", "high", "medium", "low"];
const LOCKFILES = [
    "composer.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "Gemfile.lock",
    "Cargo.lock",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "requirements.txt",
    "go.mod",
    "pubspec.lock",
    "mix.lock",
];

const EXIT_OK = 0;
const EXIT_FAILED_CHECK = 1;
const EXIT_ERROR = 2;

const HELP = `LockFileAlert CLI ${VERSION}

Usage:
  lockfilealert upload [file...] [--fail-on <severity>] [--name <name>] [--sbom]
      Upload lockfiles or SBOMs and wait for the scan. Without files, every
      supported lockfile in the current directory is uploaded.

  lockfilealert check [--fail-on <severity>]
      Show the open vulnerabilities of the application without uploading.

  lockfilealert matches [--status <status>] [--min-severity <severity>] [--known-exploited]
      List matches: open ones by default, or --status all, resolved, not_affected, ...

  lockfilealert vex [--output <file>]
      Write the CycloneDX VEX document to stdout or a file.

Options:
  --token <token>      API token of the application or server (or LOCKFILEALERT_TOKEN)
  --application <id>   Application ID (or LOCKFILEALERT_APPLICATION)
  --server <id>        Server ID (or LOCKFILEALERT_SERVER)
                       Without either, the application or server of the token is used
  --fail-on <sev>      Exit with code 1 when an open vulnerability of critical, high, medium or low or higher exists
  --json               Print the API response as JSON
  -h, --help           Show this help
  -v, --version        Show the version

Exit codes: 0 passed, 1 --fail-on reached, 2 error.
`;

class CliError extends Error {}

/**
 * Run the CLI; returns the exit code. `io` is injectable for tests.
 */
export async function main(argv, io = {}) {
    const env = io.env ?? process.env;
    const stdout = io.stdout ?? ((text) => process.stdout.write(text));
    const stderr = io.stderr ?? ((text) => process.stderr.write(text));
    const cwd = io.cwd ?? process.cwd();
    const fetchImpl = io.fetch ?? globalThis.fetch;

    let parsed;

    try {
        parsed = parseArgs({
            args: argv,
            allowPositionals: true,
            options: {
                token: { type: "string" },
                application: { type: "string" },
                server: { type: "string" },
                "fail-on": { type: "string" },
                name: { type: "string" },
                sbom: { type: "boolean" },
                status: { type: "string" },
                "min-severity": { type: "string" },
                "known-exploited": { type: "boolean" },
                output: { type: "string", short: "o" },
                json: { type: "boolean" },
                help: { type: "boolean", short: "h" },
                version: { type: "boolean", short: "v" },
            },
        });
    } catch (error) {
        stderr(`${error.message}\n\n${HELP}`);

        return EXIT_ERROR;
    }

    const { values: options, positionals } = parsed;
    const [command, ...args] = positionals;

    if (options.version) {
        stdout(`${VERSION}\n`);

        return EXIT_OK;
    }

    if (options.help || command === undefined || command === "help") {
        stdout(HELP);

        return EXIT_OK;
    }

    try {
        const failOn = options["fail-on"]?.toLowerCase();

        if (failOn !== undefined && !SEVERITIES.includes(failOn)) {
            throw new CliError(
                `--fail-on must be one of ${SEVERITIES.join(", ")}.`,
            );
        }

        const api = client({
            token: options.token ?? env.LOCKFILEALERT_TOKEN,
            fetchImpl,
        });
        const target = targetPath(options, env, api);
        const context = {
            api,
            target,
            options,
            failOn,
            args,
            cwd,
            stdout,
            stderr,
        };

        switch (command) {
            case "upload":
                return await upload(context);
            case "check":
                return await check(context);
            case "matches":
                return await matches(context);
            case "vex":
                return await vex(context);
            default:
                throw new CliError(
                    `Unknown command "${command}". Run lockfilealert --help.`,
                );
        }
    } catch (error) {
        if (error instanceof CliError) {
            stderr(`lockfilealert: ${error.message}\n`);

            return EXIT_ERROR;
        }

        throw error;
    }
}

/**
 * Returns a function resolving the API path of the application or server:
 * "applications/12" or "servers/7". Without an ID, the token decides.
 */
function targetPath(options, env, api) {
    const application = options.application ?? env.LOCKFILEALERT_APPLICATION;
    const server = options.server ?? env.LOCKFILEALERT_SERVER;

    if (application && server) {
        throw new CliError("Pass either an application or a server, not both.");
    }

    let path;

    return async () => {
        if (path === undefined) {
            if (application) {
                path = `applications/${encodeURIComponent(application)}`;
            } else if (server) {
                path = `servers/${encodeURIComponent(server)}`;
            } else {
                const { body } = await api.get("token");

                path = `${body.kind}s/${encodeURIComponent(body.id)}`;
            }
        }

        return path;
    };
}

function client({ token, fetchImpl }) {
    if (!token) {
        throw new CliError(
            "No token. Set LOCKFILEALERT_TOKEN or pass --token; create one on the application page.",
        );
    }

    const request = async (method, path, { query = {}, body } = {}) => {
        const target = new URL(path, URL_BASE);

        for (const [key, value] of Object.entries(query)) {
            if (value !== undefined && value !== null && value !== false) {
                target.searchParams.set(key, value === true ? "1" : value);
            }
        }

        let response;

        try {
            response = await fetchImpl(target, {
                method,
                headers: {
                    Authorization: `Bearer ${token}`,
                    Accept: "application/json",
                    "User-Agent": `lockfilealert-cli/${VERSION}`,
                    ...(body !== undefined
                        ? { "Content-Type": "application/octet-stream" }
                        : {}),
                },
                body,
            });
        } catch (error) {
            throw new CliError(
                `Could not reach ${target.origin}: ${error.cause?.message ?? error.message}`,
            );
        }

        const text = await response.text();
        let json = null;

        try {
            json = text === "" ? null : JSON.parse(text);
        } catch {
            // Not JSON (a proxy error page, for example); reported below.
        }

        // 409 means "scanned, but fail_on was reached": a result, not an error.
        if (!response.ok && response.status !== 409) {
            const message =
                json?.message ?? (text.slice(0, 200) || response.statusText);
            const errors = json?.errors
                ? `\n${Object.values(json.errors).flat().join("\n")}`
                : "";

            throw new CliError(`${response.status}: ${message}${errors}`);
        }

        if (json === null) {
            throw new CliError(
                `Unexpected response from ${target.origin} (${response.status}).`,
            );
        }

        return { status: response.status, body: json };
    };

    return {
        get: (path, query) => request("GET", path, { query }),
        post: (path, query, body) => request("POST", path, { query, body }),
    };
}

async function upload({ api, target, options, failOn, args, cwd, stdout }) {
    const files = args.length > 0 ? args : await findLockfiles(cwd);

    if (files.length === 0) {
        throw new CliError(
            `No lockfile found in ${cwd}. Pass the files to upload: lockfilealert upload composer.lock`,
        );
    }

    if (options.name !== undefined && files.length > 1) {
        throw new CliError(
            "--name works with one file at a time; upload the files separately.",
        );
    }

    const endpoint = await target();
    const results = [];
    let status;

    for (const file of files) {
        const path = resolve(cwd, file);
        let contents;

        try {
            contents = await readFile(path);
        } catch (error) {
            throw new CliError(
                `Cannot read ${file}: ${error.code ?? error.message}`,
            );
        }

        const isSbom = options.sbom || looksLikeSbom(contents);
        const response = await api.post(
            `${endpoint}/${isSbom ? "sbom" : "lockfile"}`,
            { fail_on: failOn, name: options.name ?? inventoryName(cwd, path) },
            contents,
        );

        status = response.status;
        results.push(response.body);

        if (!options.json) {
            stdout(
                `${relative(cwd, path) || basename(path)}: ${response.body.components} packages (${response.body.format})\n`,
            );
        }
    }

    // The counts cover the whole application, so only the last response has every file
    // up to date; earlier ones still count what the other files had before this run.
    const last = results[results.length - 1];
    const passed = status !== 409;

    if (options.json) {
        stdout(
            `${JSON.stringify(results.length === 1 ? results[0] : results, null, 2)}\n`,
        );
    } else {
        stdout(`Application: ${summary(last.vulnerabilities)}\n`);
        stdout(verdict(passed, failOn, last.url));
    }

    return passed ? EXIT_OK : EXIT_FAILED_CHECK;
}

async function check({ api, target, options, failOn, stdout }) {
    const endpoint = await target();
    const { status, body } = await api.get(endpoint, { fail_on: failOn });
    const passed = status !== 409;

    if (options.json) {
        stdout(`${JSON.stringify(body, null, 2)}\n`);

        return passed ? EXIT_OK : EXIT_FAILED_CHECK;
    }

    stdout(`${body.name}: ${summary(body.vulnerabilities)}\n`);

    if (body.vulnerabilities.total > 0) {
        const list = await api.get(`${endpoint}/matches`, {
            min_severity: failOn,
            per_page: 100,
        });

        stdout(table(list.body.data));

        if (list.body.meta.total > list.body.data.length) {
            stdout(
                `... and ${list.body.meta.total - list.body.data.length} more\n`,
            );
        }
    }

    for (const item of body.lifecycle ?? []) {
        if (item.status === "end_of_life") {
            stdout(
                `End of life: ${item.name} ${item.cycle} gets no security fixes since ${item.eol_date}\n`,
            );
        }
    }

    stdout(verdict(passed, failOn, body.url));

    return passed ? EXIT_OK : EXIT_FAILED_CHECK;
}

async function matches({ api, target, options, stdout }) {
    const endpoint = await target();
    const minSeverity = options["min-severity"]?.toLowerCase();
    const collected = [];

    for (let page = 1; ; page++) {
        const { body } = await api.get(`${endpoint}/matches`, {
            status: options.status,
            min_severity: minSeverity,
            known_exploited: options["known-exploited"] ?? false,
            per_page: 100,
            page,
        });

        collected.push(...body.data);

        if (body.meta.current_page >= body.meta.last_page) {
            break;
        }
    }

    stdout(
        options.json
            ? `${JSON.stringify(collected, null, 2)}\n`
            : collected.length === 0
              ? "No matches.\n"
              : table(collected),
    );

    return EXIT_OK;
}

async function vex({ api, target, options, stdout, cwd }) {
    const endpoint = await target();
    const { body } = await api.get(`${endpoint}/vex`);
    const json = `${JSON.stringify(body, null, 2)}\n`;

    if (options.output) {
        await writeFile(resolve(cwd, options.output), json);
        stdout(`Wrote ${options.output}\n`);
    } else {
        stdout(json);
    }

    return EXIT_OK;
}

async function findLockfiles(cwd) {
    const entries = new Set(await readdir(cwd));

    return LOCKFILES.filter((name) => entries.has(name));
}

/**
 * Files in the working directory keep the default name (the file type), so CLI
 * and curl uploads replace each other; files in a subdirectory are named by path,
 * so frontend/package-lock.json and backend/package-lock.json are kept apart.
 */
function inventoryName(cwd, path) {
    const directory = relative(cwd, dirname(path));

    return directory === "" || directory.startsWith("..")
        ? undefined
        : relative(cwd, path).split("\\").join("/").slice(0, 100);
}

function looksLikeSbom(contents) {
    const head = contents.subarray(0, 4096).toString("utf8");

    return /"bomFormat"\s*:\s*"CycloneDX"|"spdxVersion"\s*:|^SPDXVersion:|<bom[\s>]/m.test(
        head,
    );
}

function summary(counts) {
    if (counts.total === 0) {
        return "no open vulnerabilities";
    }

    const parts = SEVERITIES.filter((severity) => counts[severity] > 0).map(
        (severity) => `${counts[severity]} ${severity}`,
    );

    if (counts.known_exploited > 0) {
        parts.push(`${counts.known_exploited} known exploited`);
    }

    return `${counts.total} open ${counts.total === 1 ? "vulnerability" : "vulnerabilities"} (${parts.join(", ")})`;
}

function verdict(passed, failOn, url) {
    const result =
        failOn === undefined
            ? ""
            : passed
              ? `Passed: nothing open at ${failOn} or higher.\n`
              : `Failed: open vulnerabilities at ${failOn} or higher.\n`;

    return `${result}Details: ${url}\n`;
}

function table(rows) {
    const lines = rows.map((match) => [
        match.vulnerability.severity.toUpperCase() +
            (match.vulnerability.known_exploited ? " KEV" : ""),
        match.vulnerability.cve_ids[0] ?? match.vulnerability.id,
        `${match.package.name} ${match.package.installed_version}`,
        match.package.fixed_version
            ? `fixed in ${match.package.fixed_version}${match.package.update_type === "major" ? " (major)" : ""}`
            : match.status.replaceAll("_", " "),
    ]);
    const widths = [0, 1, 2].map((column) =>
        Math.max(...lines.map((line) => line[column].length)),
    );

    return lines
        .map(
            (line) =>
                `${line
                    .map((cell, column) =>
                        column < 3 ? cell.padEnd(widths[column]) : cell,
                    )
                    .join("  ")}\n`,
        )
        .join("");
}

function invokedDirectly() {
    try {
        // Through npm's bin symlink argv[1] is the link, so compare real paths.
        return (
            process.argv[1] !== undefined &&
            realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
        );
    } catch {
        return false;
    }
}

if (invokedDirectly()) {
    main(process.argv.slice(2)).then(
        (code) => {
            process.exitCode = code;
        },
        (error) => {
            process.stderr.write(`lockfilealert: ${error.stack ?? error}\n`);
            process.exitCode = EXIT_ERROR;
        },
    );
}
