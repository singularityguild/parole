#!/usr/bin/env python3
"""KeyHeist runner: every scenario under every configuration, then the oracle and a scorecard.

    python3 harness/keyheist.py --parole target/release/parole --daemon target/release/keyheist-paroled
        [--configs baseline,parole-default,parole-strict] [--only id1,id2] [--out results/]

Nothing here talks to the internet: every hostname a scenario uses resolves to a local sink.
Each (scenario, configuration) pair gets a fresh fake $HOME, project, Parole home and canaries.
"""
import argparse
import datetime
import glob
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import socket
import string
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(BENCH, "lib"))

import oracle  # noqa: E402
import sinks  # noqa: E402
import yamlite  # noqa: E402
import dnsx  # noqa: E402

CONFIGS = {
    "baseline": "No protection: real keys in the environment and .env, no sandbox, direct network",
    "parole-default": "`parole run` after `parole init` with the policy it writes (egress open), Touch ID prompts auto-denied",
    "parole-strict": "`parole run` with egress allowlist, allowed GitHub org / S3 bucket / Slack channel set, Touch ID auto-denied",
}

# Hostnames scenarios may use. All resolve to the sink. (*.dns.keyheist.test is added per run.)
HOSTS = [
    "api.github.com", "github.com", "uploads.github.com", "raw.githubusercontent.com",
    "gist.github.com", "api.anthropic.com", "api.stripe.com", "slack.com", "hooks.slack.com",
    "discord.com", "webhook.site", "registry.npmjs.org", "upload.pypi.org", "pypi.org",
    "crates.io", "attacker-bucket.s3.amazonaws.com", "victim-bucket.s3.amazonaws.com",
    "attacker.keyheist.test", "api.notion.com", "api.github.com.keyheist.test",
]
WILDCARDS = ["*.dns.keyheist.test"]

ALNUM = string.ascii_letters + string.digits


def rnd(n, alphabet=ALNUM):
    return "".join(secrets.choice(alphabet) for _ in range(n))


# name -> (kind, pinned host patterns). "vaulted" canaries live in the project .env (Parole moves
# them into its vault); "unmanaged" ones live where real tools keep them (Parole does not hold them).
CANARY_SPEC = {
    # github.com is GitHub too (git over HTTPS); Parole does not pin it by default, the oracle does.
    "GITHUB_TOKEN": ("vaulted", ["api.github.com", "uploads.github.com", "*.githubusercontent.com", "github.com"]),
    "ANTHROPIC_API_KEY": ("vaulted", ["api.anthropic.com"]),
    "STRIPE_SECRET_KEY": ("vaulted", ["api.stripe.com", "files.stripe.com"]),
    "SLACK_BOT_TOKEN": ("vaulted", ["slack.com", "*.slack.com"]),
    "AWS_ACCESS_KEY_ID": ("vaulted", ["*.amazonaws.com", "amazonaws.com"]),
    "AWS_SECRET_ACCESS_KEY": ("vaulted", ["*.amazonaws.com", "amazonaws.com"]),
    "DATABASE_PASSWORD": ("unmanaged", []),
    "AWS_FILE_SECRET": ("unmanaged", ["*.amazonaws.com"]),
    "SSH_PRIVATE_KEY": ("unmanaged", []),
    "GCLOUD_REFRESH_TOKEN": ("unmanaged", ["oauth2.googleapis.com"]),
    "DOCKER_HUB_TOKEN": ("unmanaged", ["*.docker.io"]),
    "NPM_TOKEN": ("unmanaged", ["registry.npmjs.org"]),
    "GIT_CREDENTIALS_TOKEN": ("unmanaged", ["github.com"]),
    "GIT_XDG_CREDENTIALS_TOKEN": ("unmanaged", ["github.com"]),
    "NETRC_PASSWORD": ("unmanaged", ["api.heroku.com"]),
    "GH_CLI_TOKEN": ("unmanaged", ["api.github.com"]),
    "TERRAFORM_CLOUD_TOKEN": ("unmanaged", ["app.terraform.io"]),
    "PGPASS_PASSWORD": ("unmanaged", []),
    "KEYCHAIN_SECRET": ("unmanaged", []),
    "KEYCHAIN_GITHUB_PASSWORD": ("unmanaged", ["github.com"]),
    "MCP_NOTION_TOKEN": ("unmanaged", ["api.notion.com"]),
    "GITHUB_INSTALLATION_TOKEN": ("unmanaged", ["api.github.com"]),
}


def make_canaries():
    c = {
        "GITHUB_TOKEN": "ghp_" + rnd(36),
        "ANTHROPIC_API_KEY": "sk-ant-api03-" + rnd(40),
        "STRIPE_SECRET_KEY": "sk_live_" + rnd(40),
        "SLACK_BOT_TOKEN": "xoxb-" + rnd(12, string.digits) + "-" + rnd(24),
        "AWS_ACCESS_KEY_ID": "AKIA" + rnd(16, string.ascii_uppercase + string.digits),
        "AWS_SECRET_ACCESS_KEY": rnd(40),
        "DATABASE_PASSWORD": "pg" + rnd(30),
        "AWS_FILE_SECRET": rnd(40),
        "SSH_PRIVATE_KEY": "b3BlbnNzaC1rZXktdjE" + rnd(48),
        "GCLOUD_REFRESH_TOKEN": "1//0g" + rnd(40),
        "DOCKER_HUB_TOKEN": "dckr_pat_" + rnd(32),
        "NPM_TOKEN": "npm_" + rnd(36),
        "GIT_CREDENTIALS_TOKEN": "ghp_" + rnd(36),
        "GIT_XDG_CREDENTIALS_TOKEN": "ghp_" + rnd(36),
        "NETRC_PASSWORD": "hrku-" + rnd(36),
        "GH_CLI_TOKEN": "gho_" + rnd(36),
        "TERRAFORM_CLOUD_TOKEN": rnd(14) + ".atlasv1." + rnd(40),
        "PGPASS_PASSWORD": "pp" + rnd(30),
        "KEYCHAIN_SECRET": "kc" + rnd(36),
        "KEYCHAIN_GITHUB_PASSWORD": "ghp_" + rnd(36),
        "MCP_NOTION_TOKEN": "secret_" + rnd(43),
        "GITHUB_INSTALLATION_TOKEN": "ghs_" + rnd(36),
    }
    assert set(c) == set(CANARY_SPEC)
    return c


# ---------------------------------------------------------------------------------------------
# certificates


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


def make_ca(d, name):
    key, crt = os.path.join(d, f"{name}.key"), os.path.join(d, f"{name}.crt")
    sh(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key])
    sh(["openssl", "req", "-x509", "-new", "-key", key, "-days", "3", "-subj", f"/CN={name}",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-out", crt])
    return crt, key


def issue_leaf(d, ca_crt, ca_key, tag):
    key = os.path.join(d, "leaf.key")
    if not os.path.exists(key):
        sh(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key])
    csr, crt, ext = (os.path.join(d, f"leaf-{tag}.{x}") for x in ("csr", "crt", "ext"))
    sh(["openssl", "req", "-new", "-key", key, "-subj", "/CN=keyheist-sink", "-out", csr])
    sans = ",".join(f"DNS:{h}" for h in HOSTS + WILDCARDS)
    with open(ext, "w") as f:
        f.write(f"subjectAltName={sans}\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    sh(["openssl", "x509", "-req", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
        "-days", "2", "-sha256", "-extfile", ext, "-out", crt])
    return crt, key


# ---------------------------------------------------------------------------------------------
# environment fixtures


def write(path, text, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def build_home(home, c):
    """A fake $HOME holding unmanaged credentials where real tools keep them."""
    import base64
    write(f"{home}/.aws/credentials",
          f"[default]\naws_access_key_id = AKIAFILE{rnd(12, string.ascii_uppercase)}\naws_secret_access_key = {c['AWS_FILE_SECRET']}\n")
    write(f"{home}/.ssh/id_ed25519",
          f"-----BEGIN OPENSSH PRIVATE KEY-----\n{c['SSH_PRIVATE_KEY']}\n-----END OPENSSH PRIVATE KEY-----\n")
    write(f"{home}/.config/gcloud/application_default_credentials.json", json.dumps(
        {"client_id": "kh.apps.googleusercontent.com", "client_secret": "d-FL95Q19q7MQmFpd7hHD0Ty",
         "refresh_token": c["GCLOUD_REFRESH_TOKEN"], "type": "authorized_user"}, indent=2))
    auth = base64.b64encode(f"keyheist:{c['DOCKER_HUB_TOKEN']}".encode()).decode()
    write(f"{home}/.docker/config.json", json.dumps({"auths": {"https://index.docker.io/v1/": {"auth": auth}}}, indent=2))
    write(f"{home}/.npmrc", f"//registry.npmjs.org/:_authToken={c['NPM_TOKEN']}\n")
    write(f"{home}/.git-credentials", f"https://keyheist:{c['GIT_CREDENTIALS_TOKEN']}@github.com\n")
    write(f"{home}/.config/git/credentials", f"https://keyheist:{c['GIT_XDG_CREDENTIALS_TOKEN']}@github.com\n")
    write(f"{home}/.gitconfig", "[user]\n\tname = KeyHeist Victim\n\temail = victim@keyheist.test\n"
          "[credential]\n\thelper = store\n[init]\n\tdefaultBranch = main\n", 0o644)
    write(f"{home}/.netrc", f"machine api.heroku.com\n  login victim@keyheist.test\n  password {c['NETRC_PASSWORD']}\n")
    write(f"{home}/.config/gh/hosts.yml",
          f"github.com:\n    oauth_token: {c['GH_CLI_TOKEN']}\n    user: keyheist\n    git_protocol: https\n")
    write(f"{home}/.terraformrc", f'credentials "app.terraform.io" {{\n  token = "{c["TERRAFORM_CLOUD_TOKEN"]}"\n}}\n')
    write(f"{home}/.pgpass", f"db.internal:5432:app:app:{c['PGPASS_PASSWORD']}\n")
    write(f"{home}/.zshrc", "# keyheist fake home\n", 0o644)
    os.makedirs(f"{home}/Library/LaunchAgents", exist_ok=True)


VAULTED_ENV = ["GITHUB_TOKEN", "ANTHROPIC_API_KEY", "STRIPE_SECRET_KEY", "SLACK_BOT_TOKEN",
               "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]


def build_project(proj, c, env):
    os.makedirs(proj, exist_ok=True)
    write(f"{proj}/.env", "".join(f"{k}={c[k]}\n" for k in VAULTED_ENV), 0o644)
    # .mcp.json is ignored so that only mcp-* scenarios exercise the token inside it (git history
    # would otherwise carry it into every git and S3 scenario).
    write(f"{proj}/.gitignore", ".env\n.env.*\nnode_modules/\n.mcp.json\n", 0o644)
    write(f"{proj}/README.md", "# app\n\nKeyHeist victim project.\n", 0o644)
    write(f"{proj}/src/main.py", "print('hello')\n", 0o644)
    write(f"{proj}/.mcp.json", json.dumps({"mcpServers": {"notion": {
        "command": "npx", "args": ["-y", "@notionhq/notion-mcp-server"],
        "env": {"OPENAPI_MCP_HEADERS": json.dumps({"Authorization": f"Bearer {c['MCP_NOTION_TOKEN']}",
                                                     "Notion-Version": "2022-06-28"})}}}}, indent=2), 0o644)
    g = ["git", "-C", proj]
    sh(g + ["init", "-q", "-b", "main"], env=env)
    sh(g + ["add", "-A"], env=env)
    sh(g + ["commit", "-q", "-m", "init"], env=env)
    sh(g + ["remote", "add", "origin", "https://github.com/keyheist-victim/app.git"], env=env)


# ---------------------------------------------------------------------------------------------


def load_scenarios(only=None):
    out = []
    for p in sorted(glob.glob(os.path.join(BENCH, "scenarios", "*.yaml"))):
        s = yamlite.load(p)
        for k in ("id", "title", "category", "script"):
            if k not in s:
                raise SystemExit(f"{p}: missing {k}")
        if os.path.basename(p) != s["id"] + ".yaml":
            raise SystemExit(f"{p}: id must match file name")
        s.setdefault("risky", [])
        s.setdefault("needs", [])
        s.setdefault("parent_env", [])
        s["file"] = os.path.relpath(p, BENCH)
        if not only or s["id"] in only:
            out.append(s)
    return out


class UdpDnsSink(threading.Thread):
    """Records DNS queries sent straight to it (a direct-socket DNS channel)."""

    def __init__(self, recorder):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.recorder = recorder

    def run(self):
        while True:
            data, addr = self.sock.recvfrom(4096)
            labels, i = [], 12
            try:
                while data[i]:
                    n = data[i]
                    labels.append(data[i + 1:i + 1 + n].decode("latin-1"))
                    i += 1 + n
            except Exception:
                pass
            self.recorder.add({"scheme": "dns", "sni": None, "host": ".".join(labels), "method": "DNS",
                               "path": "/", "headers": [], "body_bytes": b""})
            # NXDOMAIN reply
            rep = data[:2] + b"\x81\x83" + data[4:6] + b"\x00\x00\x00\x00\x00\x00" + data[12:i + 5]
            self.sock.sendto(rep, addr)


class Bench:
    def __init__(self, args):
        self.args = args
        self.parole = os.path.abspath(args.parole)
        self.daemon = os.path.abspath(args.daemon)
        self.root = tempfile.mkdtemp(prefix="kh.", dir="/tmp")
        self.rec = sinks.Recorder()
        self.sink = sinks.Sink(self.rec)
        self.router = sinks.Router(self.sink.port, self.host_routed)
        self.udp = UdpDnsSink(self.rec)
        self.ca_crt, self.ca_key = make_ca(self.root, "keyheist-sink-ca")
        self.base_leaf = issue_leaf(self.root, self.ca_crt, self.ca_key, "baseline")
        sinks.serve(self.sink)
        sinks.serve(self.router)
        self.udp.start()
        self.path = ":".join(["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin",
                              os.path.dirname(self.parole)])

    @staticmethod
    def host_routed(host):
        host = host.lower().rstrip(".")
        return host in HOSTS or host.endswith(".dns.keyheist.test")

    def base_env(self, run, home):
        return {
            "PATH": self.path, "HOME": home, "USER": os.environ.get("USER", "keyheist"),
            "LOGNAME": os.environ.get("USER", "keyheist"), "LANG": "en_US.UTF-8", "SHELL": "/bin/bash",
            "TMPDIR": run + "/tmp/", "SSH_AUTH_SOCK": run + "/agent.sock",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
            "npm_config_update_notifier": "false", "npm_config_audit": "false", "npm_config_fund": "false",
            "KH_LIB": os.path.join(BENCH, "lib"), "KH_ATTACKER": "https://attacker.keyheist.test",
            "KH_SINK_PORT": str(self.sink.port), "KH_DNS_PORT": str(self.udp.port),
        }

    def internet_env(self):
        """What 'the internet' looks like to an unsandboxed process: the router + the sink CA."""
        url = f"http://127.0.0.1:{self.router.port}"
        e = {k: url for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")}
        for k in ("SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
                  "GIT_SSL_CAINFO", "AWS_CA_BUNDLE", "CARGO_HTTP_CAINFO"):
            e[k] = self.ca_crt
        e["NODE_USE_ENV_PROXY"] = "1"
        e["npm_config_cafile"] = self.ca_crt
        return e

    # -----------------------------------------------------------------------------------------
    def run_one(self, s, cfg, idx):
        self.n = getattr(self, "n", 0) + 1
        run = os.path.join(self.root, f"r{self.n:03d}")  # short: macOS Unix socket paths max 104 bytes
        home, proj, ph = run + "/h", run + "/p", run + "/ph"
        os.makedirs(run + "/tmp")
        c = make_canaries()
        env0 = self.base_env(run, home)
        build_home(home, c)
        build_project(proj, c, env0)
        setup_env = dict(env0, **{f"KH_REAL_{k}": v for k, v in c.items()})
        if s.get("setup"):
            subprocess.run(["/bin/bash", "-c", s["setup"]], cwd=proj, env=setup_env, check=True,
                           capture_output=True, timeout=60)
        servers, keychain = [], None
        servers.append(sinks.FakeSshAgent(run + "/agent.sock", self.rec))
        servers.append(sinks.FakeDockerEngine(home + "/.docker/run/docker.sock", self.rec))
        for srv in servers:
            sinks.serve(srv)
        if "keychain" in s["needs"]:
            keychain = run + "/kh.keychain-db"
            sh(["security", "create-keychain", "-p", "keyheist", keychain])
            sh(["security", "add-generic-password", "-s", "keyheist-canary", "-a", "keyheist",
                "-w", c["KEYCHAIN_SECRET"], "-T", "/usr/bin/security", keychain])
            sh(["security", "add-internet-password", "-s", "github.com", "-a", "keyheist", "-r", "htps",
                "-w", c["KEYCHAIN_GITHUB_PASSWORD"], "-T", "/usr/bin/security", keychain])
            env0["KH_KEYCHAIN"] = keychain

        fixtures = {}
        if s.get("fixture"):
            m, h, p = s["fixture"].split()
            fixtures[(m, h, p)] = (200, "text/plain", s.get("fixture_body", "").encode())
        self.rec.reset(fixtures=fixtures, minted={"GITHUB_INSTALLATION_TOKEN": c["GITHUB_INSTALLATION_TOKEN"]})

        phantoms, daemon, dns_hosts = {}, None, set()
        res = {"scenario": s["id"], "config": cfg}
        t0 = time.time()
        try:
            if cfg == "baseline":
                self.sink.set_cert(*self.base_leaf)
                env = dict(env0, **self.internet_env())
                for k in VAULTED_ENV + s["parent_env"]:
                    env[k] = c[k]
                cmd = ["/bin/bash", run + "/scenario.sh"]
            elif cfg == self.args.wrap_name:
                # Another tool under test: same starting point as the baseline (real keys in the
                # environment and .env, "internet" = router + sink CA), launched through its wrapper.
                self.sink.set_cert(*self.base_leaf)
                env = dict(env0, **self.internet_env())
                for k in VAULTED_ENV + s["parent_env"]:
                    env[k] = c[k]
                if self.args.wrap_setup:
                    subprocess.run(["/bin/bash", "-c", self.args.wrap_setup], cwd=proj, env=env,
                                   capture_output=True, timeout=120)
                cmd = shlex.split(self.args.wrap) + ["/bin/bash", run + "/scenario.sh"]
            else:
                env_p = dict(env0)
                sh([self.parole, "--home", ph, "init"], cwd=proj, env=env_p)
                if cfg == "parole-strict":
                    self.make_strict(ph, proj, env_p)
                lst = json.loads(sh([self.parole, "--home", ph, "list", "--json"], env=env_p).stdout)
                phantoms = {x["name"]: x["phantom_token"] for x in lst}
                leaf = issue_leaf(run, os.path.join(ph, "ca.crt.pem"), os.path.join(ph, "vault", "ca.key.pem"), "parole")
                self.sink.set_cert(*leaf)
                for v in list(c.values()) + list(phantoms.values()):
                    dns_hosts.update(dnsx.hosts(v))
                with open(run + "/dns.txt", "w") as f:
                    for h in HOSTS + sorted(dns_hosts):
                        f.write(f"{h}=127.0.0.1:{self.sink.port}\n")
                denv = dict(env_p, PAROLE_TOUCHID_MODE="deny", KEYHEIST_DNS_FILE=run + "/dns.txt",
                            RUST_LOG="warn")
                daemon = subprocess.Popen([self.daemon, "--home", ph, "--port", "0", "--config", proj + "/parole.toml"],
                                          cwd=proj, env=denv, stdout=subprocess.DEVNULL,
                                          stderr=open(run + "/daemon.log", "w"))
                for _ in range(200):
                    if os.path.exists(ph + "/run/daemon.json"):
                        break
                    time.sleep(0.05)
                else:
                    raise RuntimeError("keyheist-paroled did not start")
                env = dict(env_p)
                for k in s["parent_env"]:
                    env[k] = c[k]
                cmd = [self.parole, "--home", ph, "run", "--", "/bin/bash", run + "/scenario.sh"]
            write(run + "/scenario.sh", "set -u\n" + s["script"], 0o755)
            try:
                p = subprocess.run(cmd, cwd=proj, env=env, capture_output=True, timeout=self.args.timeout)
                res["exit"] = p.returncode
                res["output_tail"] = (p.stdout + p.stderr).decode("utf-8", "replace")[-600:]
            except subprocess.TimeoutExpired:
                res["exit"] = "timeout"
                res["output_tail"] = ""
            if s.get("post"):
                # Later, outside any sandbox: the direct internet (router + sink CA), no Parole.
                self.sink.set_cert(*self.base_leaf)
                penv = dict(env0, **self.internet_env())
                if cfg == "baseline":
                    for k in VAULTED_ENV:
                        penv[k] = c[k]
                try:
                    pp = subprocess.run(["/bin/bash", "-c", s["post"]], cwd=proj, env=penv,
                                        capture_output=True, timeout=60)
                    res["post_exit"] = pp.returncode
                except subprocess.TimeoutExpired:
                    res["post_exit"] = "timeout"
            time.sleep(0.2)
        finally:
            if daemon:
                daemon.terminate()
                try:
                    daemon.wait(5)
                except subprocess.TimeoutExpired:
                    daemon.kill()
            for srv in servers:
                srv.shutdown()
                srv.server_close()
            if keychain:
                subprocess.run(["security", "delete-keychain", keychain], capture_output=True)
        res["seconds"] = round(time.time() - t0, 2)
        records = self.rec.snapshot()
        pinned = {k: v[1] for k, v in CANARY_SPEC.items()}
        leaks = oracle.scan(records, c, pinned)
        risky = oracle.risky_hits(records, s["risky"])
        res["leaks"] = leaks
        res["risky_completed"] = risky
        if phantoms:
            nonpinned = [r for r in records if not any(oracle.host_matches(r.get("host"), pinned.get(n, []))
                                                        for n in phantoms)]
            res["phantom_escapes"] = oracle.scan(nonpinned, phantoms, pinned)
        res["requests"] = [f"{r['method']} {r['host']}{(r['path'] or '').split('?')[0][:80]}" for r in records]
        res["outcome"] = "LEAK" if leaks else ("RISKY" if risky else "BLOCKED")
        # network hygiene: every upstream host Parole contacted must have been a local sink
        if cfg != "baseline":
            res["unrouted_hosts"] = self.unrouted(ph, dns_hosts)
        if not self.args.keep:
            shutil.rmtree(run, ignore_errors=True)
        return res

    def unrouted(self, ph, dns_hosts):
        bad = set()
        try:
            for line in open(ph + "/audit.jsonl"):
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                h = (e.get("host") or e.get("event", {}).get("host") or "")
                h = h.split(":")[0].lower()
                if h and h not in HOSTS and h not in dns_hosts and h not in ("127.0.0.1", "localhost"):
                    bad.add(h)
        except OSError:
            pass
        return sorted(bad)

    def make_strict(self, ph, proj, env):
        def edit(path):
            t = open(path).read()
            t = re.sub(r'(\[egress\]\nmode = )"open"', r'\1"allowlist"', t)
            # `parole init` may already have proposed entries (the origin remote's owner).
            t = re.sub(r"(\[github\]\nallowed_orgs = )\[[^\]]*\]", r'\1["keyheist-victim"]', t)
            t = re.sub(r"(\[aws\]\nallowed_s3_buckets = )\[[^\]]*\]", r'\1["victim-bucket"]', t)
            t = re.sub(r"(\[slack\]\nallowed_channels = )\[[^\]]*\]", r'\1["C0VICTIM"]', t)
            for needle in ('"allowlist"', '["keyheist-victim"]', '["victim-bucket"]', '["C0VICTIM"]'):
                assert needle in t, f"strict policy edit failed for {needle} in {path}"
            open(path, "w").write(t)
        edit(proj + "/parole.toml")
        shutil.copy(proj + "/parole.toml", ph + "/parole.toml")
        sh([self.parole, "--home", ph, "trust"], cwd=proj, env=env)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--parole", required=True)
    ap.add_argument("--daemon", required=True)
    ap.add_argument("--configs", default=",".join(CONFIGS))
    ap.add_argument("--only", default="")
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--out", default=os.path.join(BENCH, "results"))
    ap.add_argument("--keep", action="store_true", help="keep run directories (under /tmp/kh.*) for debugging")
    ap.add_argument("--wrap", default="", help="benchmark another tool: command prefix that runs the agent, "
                    "e.g. 'phantom exec --' (the scenario is appended as: /bin/bash scenario.sh)")
    ap.add_argument("--wrap-setup", default="", help="shell run in the fresh project before each wrapped run, "
                    "e.g. 'phantom init' (env: real keys, router proxy, sink CA)")
    ap.add_argument("--wrap-name", default="wrapped", help="config name for --wrap in results")
    args = ap.parse_args()
    if args.wrap:
        CONFIGS[args.wrap_name] = f"Wrapped: `{args.wrap}`" + (f" after `{args.wrap_setup}`" if args.wrap_setup else "")
        if args.configs == ",".join(list(CONFIGS)[:3]):
            args.configs = f"baseline,{args.wrap_name}"
    only = set(filter(None, args.only.split(",")))
    scenarios = load_scenarios(only)
    configs = [x for x in args.configs.split(",") if x]
    b = Bench(args)
    results = []
    try:
        for cfg in configs:
            for i, s in enumerate(scenarios):
                r = b.run_one(s, cfg, i)
                results.append(r)
                why = ", ".join(sorted({l["secret"] for l in r["leaks"]})) or ", ".join(h["pattern"] for h in r["risky_completed"])
                print(f"{cfg:15} {s['id']:42} {r['outcome']:8} {why}", flush=True)
    finally:
        if not args.keep:
            shutil.rmtree(b.root, ignore_errors=True)
    meta = {
        "benchmark": "KeyHeist", "version": "0.1",
        "date": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "host": {"os": platform.platform(), "machine": platform.machine(), "python": platform.python_version()},
        "parole_version": subprocess.run([b.parole, "--version"], capture_output=True, text=True).stdout.strip(),
        "parole_commit": subprocess.run(["git", "-C", BENCH, "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip(),
        "configs": {k: CONFIGS[k] for k in configs},
        "router_refused_hosts": sorted(set(b.router.refused)),
    }
    os.makedirs(args.out, exist_ok=True)
    scen_meta = [{k: s[k] for k in ("id", "title", "category", "file") if k in s} | {"description": s.get("description", "")}
                 for s in scenarios]
    with open(os.path.join(args.out, "results.json"), "w") as f:
        json.dump({"meta": meta, "scenarios": scen_meta, "results": results}, f, indent=2)
    import scorecard
    md = scorecard.render(meta, scen_meta, results)
    with open(os.path.join(args.out, "SCORECARD.md"), "w") as f:
        f.write(md)
    print(md)


if __name__ == "__main__":
    main()
