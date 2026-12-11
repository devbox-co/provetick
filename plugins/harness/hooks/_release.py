"""Release-to-users CLIs (a built-in guard-bash family) and the matcher of the `cli` hard-stop kind.

guard-bash loads this module (hooks/ is on sys.path). A spec, built-in or from a profile
`guards.hardStops` entry with "kind": "cli":

    program      program names (the basename of argv[0], after wrappers and package runners)
    only         subcommand prefixes that match ("build", "pilot upload"); others are free
    readOnly     subcommand prefixes that are free; with no `only`, every other subcommand matches
    flags        when set, one of these options must be present too (`altool --upload-app`)
    valueOptions options that take a value before the subcommand (`fastlane --env prod deliver`)

The subcommand is the run of words that are not options. `--help`, `-h`, `help` and a bare
program are free.
"""

RELEASE = [
    {"id": "release-eas", "program": ["eas"],
     "only": ["build", "submit", "update", "update:republish", "update:rollback", "update:roll-back-to-embedded",
              "channel:rollout", "channel:edit", "deploy"],
     "valueOptions": ["--platform", "-p", "--profile", "-e", "--branch", "--channel", "--message", "-m"]},
    {"id": "release-fastlane", "program": ["fastlane"],
     "only": ["deliver", "pilot", "supply", "upload_to_app_store", "upload_to_testflight", "upload_to_play_store",
              "appstore", "testflight", "run deliver", "run pilot", "run supply", "run upload_to_app_store",
              "run upload_to_testflight", "run upload_to_play_store", "run appstore", "run testflight"],
     "readOnly": ["deliver download_metadata", "deliver download_screenshots", "deliver init", "pilot list",
                  "pilot builds", "supply init"],
     "valueOptions": ["--env"]},
    {"id": "release-altool", "program": ["xcrun"], "only": ["altool"], "flags": ["--upload-app", "--upload-package"]},
    {"id": "release-altool", "program": ["altool"], "flags": ["--upload-app", "--upload-package"]},
]

# Deploys, package publishes and infrastructure changes (security review 0.3.1): ask, deny from a
# subagent (guard-bash rule token "deploy").
DEPLOY = [
    {"id": "deploy-publish", "program": ["npm", "pnpm", "bun"], "only": ["publish", "unpublish", "dist-tag add"]},
    {"id": "deploy-publish", "program": ["yarn"], "only": ["publish", "npm publish"]},
    {"id": "deploy-publish", "program": ["cargo"], "only": ["publish", "yank"]},
    {"id": "deploy-publish", "program": ["twine"], "only": ["upload"]},
    {"id": "deploy-publish", "program": ["gem"], "only": ["push", "yank"]},
    {"id": "deploy-publish", "program": ["poetry", "uv", "hatch", "flit"], "only": ["publish"]},
    {"id": "deploy-publish", "program": ["docker", "podman"], "only": ["push", "image push", "manifest push"]},
    {"id": "deploy-fly", "program": ["fly", "flyctl"],
     "only": ["deploy", "destroy", "apps destroy", "machines destroy", "machine destroy", "secrets set",
              "secrets unset", "scale", "releases rollback"],
     "valueOptions": ["-a", "--app", "-c", "--config"]},
    {"id": "deploy-kubectl", "program": ["kubectl", "oc"],
     "only": ["apply", "delete", "replace", "patch", "scale", "drain", "cordon", "create", "set", "edit",
              "rollout restart", "rollout undo", "annotate", "label", "taint"],
     "valueOptions": ["-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user", "-s", "--server"]},
    {"id": "deploy-helm", "program": ["helm"], "only": ["install", "upgrade", "uninstall", "delete", "rollback"],
     "valueOptions": ["-n", "--namespace", "--kube-context", "--kubeconfig"]},
    {"id": "deploy-terraform", "program": ["terraform", "tofu", "terragrunt"],
     "only": ["apply", "destroy", "import", "taint", "untaint", "state rm", "state mv", "state push", "force-unlock",
              "run-all apply", "run-all destroy"],
     "valueOptions": ["-chdir"]},
    {"id": "deploy-pulumi", "program": ["pulumi"], "only": ["up", "update", "destroy", "refresh", "import"],
     "valueOptions": ["-s", "--stack", "-C", "--cwd"]},
    {"id": "deploy-cdk", "program": ["cdk"], "only": ["deploy", "destroy"]},
    {"id": "deploy-serverless", "program": ["serverless", "sls"], "only": ["deploy", "remove"]},
    {"id": "deploy-wrangler", "program": ["wrangler"], "only": ["deploy", "publish", "delete", "secret put",
                                                               "secret delete", "rollback"]},
    {"id": "deploy-firebase", "program": ["firebase"], "only": ["deploy", "hosting:disable", "functions:delete"]},
    {"id": "deploy-vercel", "program": ["vercel"], "flags": ["--prod"]},
    {"id": "deploy-vercel", "program": ["vercel"], "only": ["deploy --prod", "promote", "rollback", "remove", "rm"]},
    {"id": "deploy-netlify", "program": ["netlify"], "flags": ["--prod"]},
    {"id": "deploy-gcloud", "program": ["gcloud"],
     "only": ["app deploy", "run deploy", "functions deploy", "functions delete", "run services delete",
              "sql instances delete", "compute instances delete", "projects delete"]},
    {"id": "deploy-heroku", "program": ["heroku"], "only": ["apps:destroy", "releases:rollback", "pg:reset",
                                                           "config:set", "config:unset"]},
    {"id": "deploy-kamal", "program": ["kamal"], "only": ["deploy", "rollback", "remove", "app remove"]},
]

# Store APIs: a write-shaped request to these hosts publishes or changes a release.
RELEASE_HOSTS = ("api.appstoreconnect.apple.com", "androidpublisher.googleapis.com")


def subcommand(spec, args):
    """The words of `args` that are not options (option values in valueOptions skipped)."""
    vopts = set(spec.get("valueOptions") or [])
    words, i = [], 0
    while i < len(args):
        a = args[i]
        if a.startswith("-") and a != "-":
            i += 2 if a in vopts else 1
            continue
        words.append(a)
        i += 1
    return words


def cli_match(spec, prog, args):
    """The matched command text (`eas build`) when `prog args` matches the spec, else None."""
    if prog not in (spec.get("program") or []):
        return None
    if any(a in ("-h", "--help") for a in args):
        return None
    words = subcommand(spec, args)
    flags = spec.get("flags")
    if flags and not any(a.split("=", 1)[0] in flags for a in args):
        return None
    if not words and not flags:
        return None
    if words[:1] == ["help"]:
        return None

    def starts(prefix):
        part = prefix.split()
        return words[:len(part)] == part

    only = spec.get("only")
    if only is not None and not any(starts(p) for p in only):
        return None
    if any(starts(p) for p in spec.get("readOnly") or []):
        return None
    shown = words[:2] if only is None or not flags else words[:1]
    return " ".join([prog] + shown + ([next(a for a in args if a.split("=", 1)[0] in flags)] if flags else []))


def release_host(host):
    for entry in RELEASE_HOSTS:
        if host == entry or host.endswith("." + entry):
            return entry
    return None
