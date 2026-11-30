# LockFileAlert CLI

Upload lockfiles and SBOMs to [LockFileAlert](https://lockfilealert.com) and fail a CI build when an open vulnerability reaches a severity. One file, no dependencies, Node.js 18 or newer.

```bash
export LOCKFILEALERT_TOKEN=...   # application token, from the application's page

npx --yes lockfilealert@1 upload --fail-on critical   # every lockfile in the current directory
npx --yes lockfilealert@1 check --fail-on high         # status without uploading
npx --yes lockfilealert@1 matches --min-severity high  # open matches
npx --yes lockfilealert@1 vex --output vex.cdx.json    # CycloneDX VEX
```

On GitHub Actions, use [`lockfilealert/action`](https://github.com/lockfilealert/action). For servers, use the [server agent](https://lockfilealert.com/docs/server-agent) instead.

Exit codes: `0` passed, `1` `--fail-on` reached, `2` error.

Documentation: https://lockfilealert.com/docs/cli

## License

MIT
