import { app, BrowserWindow, Tray, Menu, ipcMain, shell, nativeImage, dialog, clipboard } from "electron";
import { spawn, execFileSync, ChildProcess } from "child_process";
import * as path from "path";
import * as fs from "fs";
import * as http from "http";
import * as crypto from "crypto";
import * as readline from "readline";
import { openAppLog, captureToFile, snapshotContainerLogs } from "./logkeep";
import { supportCommand } from "./supportcmd";

const BACKEND_URL = "http://127.0.0.1:6987";
// core/auth/bootstrap_code.py SETUP_CODE_LOG_MARK. Copied from a log line;
// this process does not derive the code and never puts it on a URL.
const SETUP_CODE_LOG_MARK = "First-run setup code:";
const HEALTH_URL = `${BACKEND_URL}/api/health`;
const BACKEND_IMAGE = "ghcr.io/vigil-soc/vigil-backend";
const DOCKER_INSTALL_URL = "https://www.docker.com/products/docker-desktop/";
const OLLAMA_INSTALL_URL = "https://ollama.com/download";

// "source" drives the checkout's scripts/venv (development). "standalone" runs
// published images and needs nothing but Docker — that is what a downloaded DMG
// uses, since it has no repo around it.
type Mode = "source" | "standalone";

const BACKEND_ORIGIN = new URL(BACKEND_URL).origin;
const EXTERNAL_SCHEMES = new Set(["http:", "https:", "mailto:"]);

function parseUrl(url: string): URL | null {
  try {
    return new URL(url);
  } catch {
    return null;
  }
}

// Every window: only the backend's own origin opens in an app window (compared
// as a parsed origin, not a text prefix); web and mail links go to the system
// browser; anything else is dropped.
app.on("web-contents-created", (_event, contents) => {
  contents.setWindowOpenHandler(({ url }) => {
    const parsed = parseUrl(url);
    if (parsed?.origin === BACKEND_ORIGIN) return { action: "allow" };
    if (parsed && EXTERNAL_SCHEMES.has(parsed.protocol)) void shell.openExternal(parsed.href);
    return { action: "deny" };
  });
});

let mode: Mode | null = null;
let repoRoot: string | null = null;
let mainWindow: BrowserWindow | null = null;
let splashWindow: BrowserWindow | null = null;
let tray: Tray | null = null;
let stackReady = false;
let quitting = false;

const scriptsDir = () => path.join(repoRoot!, "scripts");

/* ---------------- standalone (image-based) stack ---------------- */

// Staged by scripts/prepare-standalone.js into extraResources; the read-only
// source Docker never binds directly (see stageStandalone).
const bundledStandaloneDir = () => path.join(process.resourcesPath, "standalone");
// Where compose actually runs. Under userData ($HOME on both platforms), which
// the Docker daemon can stat — unlike an AppImage's FUSE mount.
const standaloneDir = () => path.join(app.getPath("userData"), "standalone");
const composeFile = () => path.join(standaloneDir(), "docker-compose.yml");
const standaloneAvailable = () =>
  fs.existsSync(path.join(bundledStandaloneDir(), "docker-compose.yml"));

const composeArgs = (...rest: string[]): string[] => [
  "compose",
  "-f",
  composeFile(),
  ...rest,
];

// The compose file's bind mounts (./initdb, ./upgrade-oneshot.sh,
// ./bifrost-config.json) resolve against its directory. Bundled inside an
// AppImage that directory is a FUSE self-mount (/tmp/.mount_*) the Docker
// daemon cannot stat, so `up` dies on "mkdir /tmp/.mount_… : file exists".
// Copy the tree into userData and run from there. Keyed on the app version so
// upgrades restage the compose file. Safe to wipe: it holds only read-only
// bind sources; DB data lives in a named volume.
function stageStandalone(): void {
  const dest = standaloneDir();
  const marker = path.join(dest, ".staged-version");
  const version = app.getVersion();
  if (fs.existsSync(marker) && fs.readFileSync(marker, "utf8") === version) return;
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(bundledStandaloneDir())) {
    if (entry === "backend-image.tar.gz") continue; // large; docker load reads it, never bind-mounts it
    fs.cpSync(path.join(bundledStandaloneDir(), entry), path.join(dest, entry), { recursive: true });
  }
  fs.writeFileSync(marker, version);
}

/* ---------------- config (survives across launches) ---------------- */

// Installed from the DMG, the app lives in /Applications and has no repo around
// it, so the chosen source folder is persisted here rather than re-asked.
const configPath = () => path.join(app.getPath("userData"), "config.json");

interface Config {
  repoRoot?: string;
  jwtSecret?: string;
  agentInternalToken?: string;
  postgresPassword?: string;
  postgresAppPassword?: string;
  postgresAgentPassword?: string;
  bifrostAdminPassword?: string;
  redisPassword?: string;
  // Decision 6: an upgrade without a restore point, acknowledged for one app
  // version. Ignored once the version changes.
  upgradeAckVersion?: string;
  upgradeAckReason?: string;
}

function readConfig(): Config {
  try {
    return JSON.parse(fs.readFileSync(configPath(), "utf8"));
  } catch {
    return {};
  }
}

function writeConfig(patch: Config): void {
  try {
    const next = { ...readConfig(), ...patch };
    fs.mkdirSync(path.dirname(configPath()), { recursive: true });
    fs.writeFileSync(configPath(), JSON.stringify(next, null, 2), { mode: 0o600 });
  } catch (e) {
    console.error("could not persist config:", e);
  }
}

// The image defaults to DEV_MODE=false, where the backend fails closed unless
// JWT_SECRET_KEY is set. Mint one per install and keep it — a fresh secret each
// launch would invalidate every existing session.
function jwtSecret(): string {
  const saved = readConfig().jwtSecret;
  if (saved) return saved;
  const secret = crypto.randomBytes(48).toString("base64url");
  writeConfig({ jwtSecret: secret });
  return secret;
}

// Shared secret between the backend and the agent containers on /internal; the
// backend refuses those calls without one, so no workflow could run.
function agentInternalToken(): string {
  const saved = readConfig().agentInternalToken;
  if (saved) return saved;
  const token = crypto.randomBytes(48).toString("base64url");
  writeConfig({ agentInternalToken: token });
  return token;
}

// Postgres superuser password. Postgres is unreachable from the host, but a
// published default is open to any container on the stack network.
function postgresPassword(): string {
  const saved = readConfig().postgresPassword;
  if (saved) return saved;
  const pw = crypto.randomBytes(32).toString("base64url");
  writeConfig({ postgresPassword: pw });
  return pw;
}

// vigil_app's password. Distinct from the superuser password: app containers
// log in as vigil_app, and that credential must not also authenticate as the
// owner. Minted once per install, like the owner password.
function postgresAppPassword(): string {
  const owner = postgresPassword();
  const saved = readConfig().postgresAppPassword;
  if (saved && saved !== owner) return saved;
  let pw = crypto.randomBytes(32).toString("base64url");
  while (pw === owner) pw = crypto.randomBytes(32).toString("base64url");
  writeConfig({ postgresAppPassword: pw });
  return pw;
}

// vigil_agent's password, for the agent containers only. Distinct from both
// others, so an agent container holds no login that can write the identity
// tables (0081_agent_role).
function postgresAgentPassword(): string {
  const taken = [postgresPassword(), postgresAppPassword()];
  const saved = readConfig().postgresAgentPassword;
  if (saved && !taken.includes(saved)) return saved;
  let pw = crypto.randomBytes(32).toString("base64url");
  while (taken.includes(pw)) pw = crypto.randomBytes(32).toString("base64url");
  writeConfig({ postgresAgentPassword: pw });
  return pw;
}

// Bifrost's management API password. 48 bytes of base64url is 64 characters,
// under bcrypt's 72-byte limit, which is what the gateway hashes this with.
function bifrostAdminPassword(): string {
  const saved = readConfig().bifrostAdminPassword;
  if (saved) return saved;
  const pw = crypto.randomBytes(48).toString("base64url");
  writeConfig({ bifrostAdminPassword: pw });
  return pw;
}

// Redis requirepass. Like Postgres it is never published to the host, but
// without one any container on the stack network reads sessions and the queue.
function redisPassword(): string {
  const saved = readConfig().redisPassword;
  if (saved) return saved;
  const pw = crypto.randomBytes(32).toString("base64url");
  writeConfig({ redisPassword: pw });
  return pw;
}

// The release the upgrade command compares against: the image tag in
// standalone, the checkout's VERSION in source mode (core/version.py).
function stackVersion(): string {
  if (mode !== "source") return app.getVersion();
  try {
    return fs.readFileSync(path.join(repoRoot!, "VERSION"), "utf8").trim() || app.getVersion();
  } catch {
    return app.getVersion();
  }
}

// Passed to every compose and script run. Empty unless the stored pair is
// for this exact version, so an older acknowledgement never carries over.
function upgradeAckEnv(): { VIGIL_UPGRADE_ACK_VERSION: string; VIGIL_UPGRADE_ACK_REASON: string } {
  const { upgradeAckVersion, upgradeAckReason } = readConfig();
  const ok = upgradeAckVersion === stackVersion() && !!upgradeAckReason?.trim();
  return {
    VIGIL_UPGRADE_ACK_VERSION: ok ? upgradeAckVersion! : "",
    VIGIL_UPGRADE_ACK_REASON: ok ? upgradeAckReason! : "",
  };
}

/* ---------------- locating the Vigil source tree ---------------- */

// "denied" matters as much as "missing": macOS TCC guards ~/Documents, ~/Desktop
// and ~/Downloads, and a GUI-launched app has no consent for them — existsSync
// just returns false, so a perfectly good checkout looks absent. Read the errno
// so we can say which it is instead of pretending the folder isn't there.
// (Launching from a terminal masks this: the app inherits the terminal's grant.)
type RepoProbe = "ok" | "missing" | "denied";

function probeRepo(dir: string): RepoProbe {
  try {
    fs.accessSync(path.join(dir, "VERSION"), fs.constants.R_OK);
    fs.accessSync(path.join(dir, "scripts", "app_up.sh"), fs.constants.R_OK);
    return "ok";
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return code === "EPERM" || code === "EACCES" ? "denied" : "missing";
  }
}

function hasRepoMarker(dir: string): boolean {
  return probeRepo(dir) === "ok";
}

// Set when a candidate checkout exists but macOS won't let us read it, so the
// prompt can explain the permission rather than claim the folder is missing.
let deniedPath: string | null = null;

// Conventional clone locations, probed relative to $HOME so the bundle carries
// no absolute path from the build machine.
const COMMON_CLONE_DIRS = [
  "Documents/GitHub/vigil",
  "Documents/vigil",
  "GitHub/vigil",
  "Developer/vigil",
  "Projects/vigil",
  "src/vigil",
  "code/vigil",
  "vigil",
];

// Order: env override → saved choice → walk up from __dirname (dev / .app still
// inside the repo) → conventional clone locations under $HOME (an installed .app
// can't walk up to the repo). Null means "ask the user".
function findRepoRoot(): string | null {
  deniedPath = null;
  const candidates: string[] = [];

  const env = process.env.VIGIL_REPO_ROOT;
  if (env) candidates.push(path.resolve(env));

  const saved = readConfig().repoRoot;
  if (saved) candidates.push(saved);

  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    candidates.push(dir);
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }

  const home = app.getPath("home");
  for (const rel of COMMON_CLONE_DIRS) candidates.push(path.join(home, rel));

  for (const c of candidates) {
    const probe = probeRepo(c);
    if (probe === "ok") return c;
    if (probe === "denied" && !deniedPath) deniedPath = c;
  }
  return null;
}

// Deep link to Privacy & Security → Full Disk Access.
const FDA_SETTINGS_URL =
  "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";

async function promptForRepoRoot(): Promise<string | null> {
  const denied = deniedPath !== null;

  // Denied means the checkout is there but TCC-gated (Documents/Desktop/…).
  // Vigil isn't sandboxed, so an open-panel pick grants access for this run but
  // doesn't persist — only a Full Disk Access grant survives a relaunch. Lead
  // with that, and keep the pick as the "just let me in now" escape hatch.
  const buttons = denied
    ? ["Open Privacy Settings", "Choose Folder…", "Quit"]
    : ["Choose Folder…", "Quit"];

  const { response } = await dialog.showMessageBox({
    type: denied ? "warning" : "info",
    title: denied ? "Vigil needs permission" : "Locate Vigil",
    message: denied
      ? "macOS is blocking access to your Vigil folder"
      : "Select your Vigil source folder",
    detail: denied
      ? `Your checkout is at ${deniedPath}, but macOS protects Documents, ` +
        `Desktop and Downloads and won't let Vigil read it.\n\n` +
        `Recommended: give Vigil Full Disk Access, then reopen it — this is a ` +
        `one-time setup that sticks.\n\n` +
        `Or choose the folder to continue right now (macOS may ask again next launch).`
      : "Vigil runs its services from a local clone of the repository. " +
        "Choose the folder you cloned it into (it contains VERSION and scripts/).",
    buttons,
    defaultId: 0,
    cancelId: buttons.length - 1,
  });

  if (denied && response === 0) {
    await shell.openExternal(FDA_SETTINGS_URL);
    await dialog.showMessageBox({
      type: "info",
      title: "After granting access",
      message: "Add Vigil to Full Disk Access, then reopen it.",
      detail:
        "In the window that just opened, enable Vigil (use + to add it from " +
        "/Applications if it isn't listed). macOS requires a relaunch for the " +
        "new permission to take effect.",
      buttons: ["Quit Vigil"],
    });
    return null;
  }
  if (response !== (denied ? 1 : 0)) return null;

  const picked = await dialog.showOpenDialog({
    properties: ["openDirectory"],
    buttonLabel: "Use This Folder",
    defaultPath: deniedPath ?? app.getPath("home"),
  });
  const dir = picked.filePaths[0];
  if (picked.canceled || !dir) return null;

  if (!hasRepoMarker(dir)) {
    await dialog.showMessageBox({
      type: "error",
      title: "Not a Vigil folder",
      message: "That folder doesn't look like a Vigil checkout.",
      detail: "Expected to find VERSION and scripts/app_up.sh inside it.",
    });
    return promptForRepoRoot();
  }
  writeConfig({ repoRoot: dir });
  return dir;
}

/* ---------------- external app dependencies ---------------- */

// Vigil drives apps the user installs rather than bundling them: Docker runs
// postgres/redis/bifrost, Ollama runs local models natively (Docker on macOS
// has no Metal passthrough). Report what's missing before the stack fails.
function whichBin(bin: string): string | null {
  try {
    return execFileSync("/usr/bin/which", [bin], { env: augmentedEnv() })
      .toString()
      .trim() || null;
  } catch {
    return null;
  }
}

async function checkDependencies(): Promise<boolean> {
  if (!whichBin("docker")) {
    const { response } = await dialog.showMessageBox({
      type: "error",
      title: "Docker is required",
      message: "Docker Desktop isn't installed.",
      detail:
        "Vigil runs PostgreSQL, Redis and the Bifrost LLM gateway as Docker " +
        "containers. Install Docker Desktop, then reopen Vigil.",
      buttons: ["Get Docker Desktop", "Quit"],
      defaultId: 0,
      cancelId: 1,
    });
    if (response === 0) await shell.openExternal(DOCKER_INSTALL_URL);
    return false;
  }
  // Ollama is optional — only local models need it, so note it and carry on.
  if (!whichBin("ollama")) {
    sendSplash("log", `Ollama not installed (optional) — see ${OLLAMA_INSTALL_URL}`);
  }
  return true;
}

function dockerDaemonReady(): boolean {
  try {
    execFileSync("docker", ["info"], { env: augmentedEnv(), stdio: "ignore", timeout: 10000 });
    return true;
  } catch {
    return false;
  }
}

// Standalone talks to docker directly (no app_up.sh), so it must start Docker
// Desktop itself; mirrors ensure_docker in scripts/lib.sh for the source path.
async function ensureDockerRunning(): Promise<boolean> {
  if (dockerDaemonReady()) return true;
  sendSplash("log", "Docker daemon not reachable — starting Docker…");
  try {
    if (process.platform === "darwin") execFileSync("/usr/bin/open", ["-a", "Docker"], { stdio: "ignore" });
    else if (process.platform === "linux") execFileSync("systemctl", ["start", "docker"], { stdio: "ignore" });
  } catch {
    /* couldn't launch it; the poll below still gives the user time to start it */
  }
  for (let i = 0; i < 90; i++) {
    if (dockerDaemonReady()) return true;
    await new Promise((r) => setTimeout(r, 2000));
  }
  return false;
}

// A GUI-launched app inherits launchd's minimal PATH, not the one from your
// shell profile — so python (python.org), node (nvm/conda) and docker are all
// invisible to the scripts we spawn. Ask the login shell for its real PATH
// rather than guessing install locations; that's the only way to match what the
// user sees in their terminal. Falls back to a common-paths list if the shell
// can't be queried. Resolved once — spawning a login shell isn't free.
let cachedPath: string | null = null;

function loginShellPath(): string {
  if (cachedPath) return cachedPath;
  const fallback = [
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    path.join(app.getPath("home"), ".local", "bin"),
    "/Applications/Docker.app/Contents/Resources/bin",
  ].join(":");

  if (process.platform === "win32") return (cachedPath = process.env.PATH || "");
  const shell = process.env.SHELL || "/bin/zsh";
  try {
    const out = execFileSync(shell, ["-ilc", "printf %s \"$PATH\""], {
      encoding: "utf8",
      timeout: 5000,
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    cachedPath = out ? `${out}:${fallback}` : fallback;
  } catch {
    cachedPath = fallback;
  }
  return cachedPath;
}

function augmentedEnv(): NodeJS.ProcessEnv {
  return { ...process.env, PATH: loginShellPath() };
}

// Set at startup once app.getPath("logs") is usable; no-op until then.
let appLog: (line: string) => void = () => {};

function sendSplash(channel: string, payload: unknown): void {
  if ((channel === "log" || channel === "error") && typeof payload === "string") {
    appLog(channel === "error" ? `ERROR ${payload}` : payload);
  }
  if (splashWindow && !splashWindow.isDestroyed()) {
    splashWindow.webContents.send(channel, payload);
  }
}

// True when the source tree hasn't been prepared yet (first run / after clone):
// no venv, frontend deps missing, or the SPA the window loads isn't built.
function needsSetup(): boolean {
  return (
    !fs.existsSync(path.join(repoRoot!, "venv", "bin", "python")) ||
    !fs.existsSync(path.join(repoRoot!, "clients", "web", "node_modules")) ||
    !fs.existsSync(path.join(repoRoot!, "clients", "web", "build", "index.html"))
  );
}

function pingHealth(timeoutMs = 2000): Promise<boolean> {
  return new Promise((resolve) => {
    const req = http.get(HEALTH_URL, { timeout: timeoutMs }, (res) => {
      res.resume();
      resolve(res.statusCode === 200);
    });
    req.on("error", () => resolve(false));
    req.on("timeout", () => {
      req.destroy();
      resolve(false);
    });
  });
}

// The last script's stderr, for diagnoseSource. Bounded: setup can be chatty.
let scriptErr: string[] = [];

// Run one orchestration script, forwarding its `STEP <phase> <status>` stdout
// lines to the splash. Resolves with an exit code; never rejects.
//
// `doneWhen` lets a script that launches a long-lived daemon be considered
// finished on its terminal STEP line rather than on process close — app_up.sh
// leaves the backend running, so waiting for `close` would hang.
function runScript(name: string, args: string[] = [], doneWhen?: string): Promise<number> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (code: number) => {
      if (settled) return;
      settled = true;
      resolve(code);
    };
    scriptErr = [];
    const proc: ChildProcess = spawn("bash", [path.join(scriptsDir(), name), ...args], {
      cwd: repoRoot!,
      env: { ...augmentedEnv(), ...upgradeAckEnv() },
    });
    // The splash keeps a single log line. "Ready at" would replace the setup
    // code, so remember that line and put it back as the script finishes.
    let setupLine = "";
    const out = readline.createInterface({ input: proc.stdout! });
    out.on("line", (line) => {
      const m = line.match(/^STEP (\S+) (\S+)$/);
      if (m) {
        sendSplash("step", { phase: m[1], status: m[2] });
        if (m[2] === "fail") finish(1);
        if (doneWhen && m[1] === doneWhen && m[2] === "done") {
          setImmediate(() => {
            if (setupLine) sendSplash("log", setupLine);
            finish(0);
          });
        }
      }
      const u = line.match(/^URL (\S+)$/);
      if (u && !setupLine) sendSplash("log", `Ready at ${u[1]}`);
    });
    const err = readline.createInterface({ input: proc.stderr! });
    err.on("line", (line) => {
      if (line.includes(SETUP_CODE_LOG_MARK)) setupLine = line;
      scriptErr.push(line);
      if (scriptErr.length > 400) scriptErr.shift();
      sendSplash("log", line);
    });
    proc.on("close", (code) => finish(code ?? 1));
    proc.on("error", (e) => {
      sendSplash("log", `Failed to run ${name}: ${e.message}`);
      finish(1);
    });
  });
}

// VIGIL_VERSION pins the backend and agent images to this app's version so
// they can never drift apart.
const spawnCompose = (args: string[]) =>
  spawn("docker", args, {
    cwd: standaloneDir(),
    env: {
      ...augmentedEnv(),
      VIGIL_VERSION: app.getVersion(),
      JWT_SECRET_KEY: jwtSecret(),
      AGENT_INTERNAL_TOKEN: agentInternalToken(),
      POSTGRES_PASSWORD: postgresPassword(),
      POSTGRES_APP_PASSWORD: postgresAppPassword(),
      POSTGRES_AGENT_PASSWORD: postgresAgentPassword(),
      BIFROST_ADMIN_PASSWORD: bifrostAdminPassword(),
      REDIS_PASSWORD: redisPassword(),
      ...upgradeAckEnv(),
    },
  });

// Run a child to completion and keep its stdout. Never rejects.
function collect(proc: ChildProcess): Promise<{ code: number; stdout: string }> {
  return new Promise((resolve) => {
    let stdout = "";
    proc.stdout?.on("data", (d) => (stdout += d));
    proc.stderr?.resume();
    proc.on("close", (code) => resolve({ code: code ?? 1, stdout }));
    proc.on("error", () => resolve({ code: 1, stdout }));
  });
}

// Run `docker compose …`, streaming progress to the splash.
function runCompose(args: string[]): Promise<number> {
  return new Promise((resolve) => {
    const proc = spawnCompose(args);
    const relay = (s: NodeJS.ReadableStream) =>
      readline.createInterface({ input: s }).on("line", (l) => {
        if (l.trim()) sendSplash("log", l);
      });
    relay(proc.stdout!);
    relay(proc.stderr!);
    proc.on("close", (code) => resolve(code ?? 1));
    proc.on("error", (e) => {
      sendSplash("log", `docker compose failed: ${e.message}`);
      resolve(1);
    });
  });
}

// Stop the stack the way it was started. `keepDocker` leaves containers up for
// a faster restart; in standalone the containers ARE the stack, so it stops
// them either way and only `down` (on quit) removes them.
async function stopStack(keepDocker = false): Promise<void> {
  if (mode === "standalone") await runCompose(composeArgs("stop"));
  else await runScript("app_down.sh", keepDocker ? [] : ["--stop-docker"]);
}

// Standalone has no logs/ directory on disk — the logs live in the containers,
// so snapshot them to a file the OS can open.
async function openLogs(): Promise<void> {
  if (mode !== "standalone") return void shell.openPath(path.join(repoRoot!, "logs"));
  const file = path.join(app.getPath("temp"), "vigil-logs.txt");
  const r = await captureToFile(spawnCompose, composeArgs("logs", "--tail", "500", "--no-color"), file);
  if (r.error) fs.writeFileSync(file, String(r.error));
  else if (!r.bytes) fs.writeFileSync(file, "No container logs yet.");
  await shell.openPath(file);
}

// Shows the command for this install and offers to copy it. Never runs the
// script: the bundle is for the user to produce and review in a terminal.
async function showSupportCommand(): Promise<void> {
  const dir = app.isPackaged
    ? path.join(process.resourcesPath, "vigil-support")
    : path.join(repoRoot ?? path.join(__dirname, "..", "..", ".."), "scripts", "vigil-support");
  const command = supportCommand(dir);
  const { response } = await dialog.showMessageBox({
    type: "info",
    title: "Support Bundle",
    message: "Support bundle command",
    detail:
      "Run this in a terminal. It writes one redacted .tar.gz to the current " +
      "directory and uploads nothing. Re-run with sudo to include logs that need elevation.\n\n" +
      command,
    buttons: ["Copy", "Close"],
    defaultId: 0,
    cancelId: 1,
  });
  if (response === 0) clipboard.writeText(command);
}

// The pinned backend image is the large one and the one that changes per
// release, so its presence stands in for "already downloaded". Any other
// missing image is pulled by `up` anyway.
function backendImagePresent(): Promise<boolean> {
  return new Promise((resolve) => {
    const proc = spawn("docker", ["image", "inspect", `${BACKEND_IMAGE}:${app.getVersion()}`], {
      env: augmentedEnv(),
      stdio: "ignore",
    });
    proc.on("close", (code) => resolve(code === 0));
    proc.on("error", () => resolve(false));
  });
}

// Optional offline image, staged into resources at build time. When present the
// backend image is loaded from it instead of pulled, so a build handed to a
// machine with no registry access (or no network) still runs.
const bundledImageTar = () => path.join(bundledStandaloneDir(), "backend-image.tar.gz");

function loadBundledImage(): Promise<number> {
  return new Promise((resolve) => {
    const proc = spawn("docker", ["load", "-i", bundledImageTar()], { env: augmentedEnv() });
    readline.createInterface({ input: proc.stdout! }).on("line", (l) => sendSplash("log", l));
    readline.createInterface({ input: proc.stderr! }).on("line", (l) => sendSplash("log", l));
    proc.on("close", (code) => resolve(code ?? 1));
    proc.on("error", () => resolve(1));
  });
}

async function bringUpStandalone(): Promise<boolean> {
  const phase = (p: string, status: string) => sendSplash("step", { phase: p, status });

  try {
    stageStandalone();
  } catch (e) {
    sendSplash("error", `Could not stage the Vigil stack: ${(e as Error).message}`);
    return false;
  }

  if (!(await ensureDockerRunning())) {
    sendSplash("error", "Docker Desktop isn't running and couldn't be started. Start it, then retry.");
    return false;
  }

  // Reported as its own step so first run doesn't look hung. Skipped once the
  // image is local, so a normal launch neither stalls nor needs the network. A
  // bundled tarball is preferred over a registry pull — it is what makes an
  // offline / no-registry-access install work.
  if (!(await backendImagePresent())) {
    phase("images", "start");
    const bundled = fs.existsSync(bundledImageTar());
    const code = bundled ? await loadBundledImage() : await runCompose(composeArgs("pull"));
    if (code !== 0) {
      phase("images", "fail");
      sendSplash(
        "error",
        bundled
          ? "Could not load the bundled Vigil image."
          : "Could not download the Vigil image. Check your connection.",
      );
      return false;
    }
    phase("images", "ok");
  }

  phase("services", "start");
  // Existing volumes skip the owner password set on first boot. Reset it
  // before the upgrade one-shot logs in as that role. The image trusts
  // local-socket logins, so this does not need the old value.
  if ((await runCompose(composeArgs("up", "-d", "--wait", "postgres"))) !== 0) {
    phase("services", "fail");
    sendSplash("error", "The Vigil containers did not start. See the log above.");
    return false;
  }
  if (
    (await runCompose(
      composeArgs(
        "exec", "-T", "postgres", "sh", "-c",
        // \getenv, so the password is never on psql's command line.
        `printf '%s\\n' '\\getenv pw POSTGRES_PASSWORD' "ALTER ROLE deeptempo PASSWORD :'pw';" | ` +
          `psql -X -q -v ON_ERROR_STOP=1 -U deeptempo -d deeptempo_soc`,
      ),
    )) !== 0
  ) {
    phase("services", "fail");
    sendSplash("error", "Could not set the database password. See the log above.");
    return false;
  }
  // upgrade runs python -m core.upgrade, then sets vigil_app's and vigil_agent's passwords.
  // The API and the agent processes wait on it; a non-zero exit leaves them down.
  if ((await runCompose(composeArgs("up", "-d", "--wait"))) !== 0) {
    phase("services", "fail");
    const stop = await diagnoseStandalone();
    if (stop) {
      await onUpgradeStop(stop);
      return false;
    }
    sendSplash("error", "The Vigil containers did not start. See the log above.");
    return false;
  }
  phase("services", "ok");
  await relayBackendSetupCode();
  return true;
}

// `up -d` does not stream the container's logs. Pull the API's own setup-code
// line (same mark app_up.sh prints) onto the splash. No code is derived here.
async function relayBackendSetupCode(): Promise<void> {
  const file = path.join(app.getPath("temp"), "vigil-backend-setup.log");
  let text = "";
  try {
    const r = await captureToFile(
      spawnCompose,
      composeArgs("logs", "--no-color", "--tail", "400", "backend"),
      file,
      8000,
    );
    if (r.error) return;
    text = fs.readFileSync(file, "utf8");
  } catch {
    return;
  }
  const line = text
    .split(/\r?\n/)
    .reverse()
    .find((l) => l.includes(SETUP_CODE_LOG_MARK));
  if (line && line.trim()) sendSplash("log", line.trim());
}

/* ---------------- upgrade: acknowledgement and restore point ---------------- */

// Both images and the source tree mount the upgrade directory here.
const UPGRADE_DIR = "/var/lib/vigil-upgrade";

// Why the schema step stopped, when it is one of the two this app answers.
// "ack": backup-pre-upgrade exited 1 (a BackupError) and the upgrade never
// ran. "failed": the upgrade one-shot recorded outcome failed after a point.
type UpgradeStop = { kind: "ack"; report: string } | { kind: "failed"; reason: string };

type RestorePoint = { snapshot: string; version: string | null };
// The point `current-point` names, when this release took it. Drives the tray.
let restorePoint: RestorePoint | null = null;
// One restore at a time, and no start while it runs.
let restoring = false;

// The upgrade one-shot's record: the last JSON line with an outcome. A failure
// with "overridden" or no point has nothing to restore.
function failedRecord(lines: string[]): UpgradeStop | null {
  for (const line of [...lines].reverse()) {
    const t = line.trim();
    if (!t.startsWith("{")) continue;
    let rec: { outcome?: string; restore_point?: string | null; reason?: string };
    try {
      rec = JSON.parse(t);
    } catch {
      continue;
    }
    if (!rec.outcome) continue;
    const id = rec.restore_point;
    if (rec.outcome !== "failed" || !id || id === "overridden") return null;
    return { kind: "failed", reason: rec.reason || "" };
  }
  return null;
}

interface ContainerState {
  Status: string;
  ExitCode: number;
  StartedAt: string;
}

async function containerState(service: string): Promise<ContainerState | null> {
  // Not `compose ps`: it lists one-off `run` containers too.
  const ids = await collect(
    spawn(
      "docker",
      [
        "ps", "-a", "-q",
        "--filter", "label=com.docker.compose.project=vigil",
        "--filter", `label=com.docker.compose.service=${service}`,
        "--filter", "label=com.docker.compose.oneoff=False",
      ],
      { env: augmentedEnv() },
    ),
  );
  const id = ids.stdout.trim().split(/\s+/)[0];
  if (!id) return null;
  const r = await collect(spawn("docker", ["inspect", "--format", "{{json .State}}", id], { env: augmentedEnv() }));
  try {
    return JSON.parse(r.stdout);
  } catch {
    return null;
  }
}

const serviceLogs = async (service: string) =>
  (await collect(spawnCompose(composeArgs("logs", "--no-color", "--no-log-prefix", service)))).stdout
    .split(/\r?\n/)
    .filter((l) => l.trim());

// Read from the containers themselves: a reused one-shot keeps its last run's
// state, so the upgrade counts as not run when it started before the backup.
async function diagnoseStandalone(): Promise<UpgradeStop | null> {
  const pre = await containerState("backup-pre-upgrade");
  const up = await containerState("upgrade");
  if (pre?.Status === "exited" && pre.ExitCode === 1) {
    const ran = up && up.Status !== "created" && Date.parse(up.StartedAt) >= Date.parse(pre.StartedAt);
    const report = (await serviceLogs("backup-pre-upgrade")).pop();
    if (!ran && report) return { kind: "ack", report: report.trim() };
  }
  if (up?.Status === "exited" && up.ExitCode !== 0) return failedRecord(await serviceLogs("upgrade"));
  return null;
}

// scripts/lib.sh prints this only after the backup-pre-upgrade container
// itself exits non-zero (its build is a separate step); the line before it is
// that container's BackupError.
const PRE_UPGRADE_FAILED = "Pre-upgrade backup failed.";

function diagnoseSource(lines: string[]): UpgradeStop | null {
  const i = lines.findIndex((l) => l.startsWith(PRE_UPGRADE_FAILED));
  if (i > 0) return { kind: "ack", report: lines[i - 1].trim() };
  if (i === 0) return null;
  return failedRecord(lines);
}

async function onUpgradeStop(stop: UpgradeStop): Promise<void> {
  if (stop.kind === "ack") {
    // A stored pair for this version is already in the environment, so a
    // second refusal is not one the acknowledgement can answer.
    if (upgradeAckEnv().VIGIL_UPGRADE_ACK_VERSION) {
      sendSplash("error", `No restore point could be taken: ${stop.report}`);
      return;
    }
    appLog(`ERROR pre-upgrade backup failed: ${stop.report}`);
    sendSplash("ack", { report: stop.report, version: stackVersion() });
    return;
  }
  const failed = `The upgrade to ${stackVersion()} failed. ${stop.reason}`;
  sendSplash("log", failed);
  // Ask before the splash offers Retry: a retry snapshots the half-migrated
  // database. current-point still names the point taken before it.
  const point = await currentPoint();
  if (!point) {
    sendSplash("error", `${failed} No restore point was found in the upgrade directory.`);
    return;
  }
  if (!(await restoreFlow(point))) sendSplash("error", failed);
}

// Stated before confirm, on both the failure dialog and the tray entry.
const RESTORE_COST =
  "Restoring logs everyone out, rejects pending approvals, and discards alerts, " +
  "investigations and every other write made since the point was taken, and agent runs still queued.";

// Resolves false when the operator cancels (or another restore is running).
async function restoreFlow({ snapshot, version }: RestorePoint): Promise<boolean> {
  if (restoring) return false;
  const previous = version ? `Vigil ${version}` : "the previous version of Vigil";
  const { response } = await dialog.showMessageBox({
    type: "warning",
    title: "Restore the pre-upgrade point",
    message: `Restore the point taken before Vigil ${stackVersion()} upgraded the database?`,
    detail: `${RESTORE_COST}\n\nAfterwards, quit and reinstall ${previous}.\n\nRestore point ${snapshot.slice(0, 12)}.`,
    buttons: ["Restore", "Cancel"],
    defaultId: 0,
    cancelId: 1,
  });
  if (response !== 0 || restoring) return false;

  restoring = true;
  stackReady = false;
  updateTray();
  if (mainWindow && !mainWindow.isDestroyed()) mainWindow.hide();
  if (!splashWindow || splashWindow.isDestroyed()) {
    createSplash();
    await new Promise<void>((r) => splashWindow!.webContents.once("did-finish-load", () => r()));
  }
  sendSplash("step", { phase: "restore", status: "start" });
  const error = await (mode === "standalone" ? restoreStandalone(snapshot) : restoreSource(snapshot)).finally(
    () => (restoring = false),
  );
  if (error) {
    sendSplash("step", { phase: "restore", status: "fail" });
    sendSplash("error", `Restore failed: ${error}`);
    return true;
  }
  sendSplash("step", { phase: "restore", status: "ok" });
  sendSplash("error", `Restored. Reinstall ${previous} before starting Vigil again.`);
  restorePoint = null;
  updateTray();
  const done = await dialog.showMessageBox({
    type: "info",
    title: "Restored",
    message: `The database is back at the restore point. Reinstall ${previous}.`,
    detail:
      `Starting Vigil ${stackVersion()} again would run the same upgrade. ` +
      `Quit, install ${previous}, and open that instead.`,
    buttons: ["Quit Vigil", "Close"],
    defaultId: 0,
    cancelId: 1,
  });
  if (done.response === 0) app.quit();
  return true;
}

// Every container that holds a database session stops first; postgres stays
// up. A restore of a database from before the key ring rotates JWT_SECRET_KEY
// into secrets.enc, where this app's environment value would outrank it, so a
// key found there is read back and kept. With a ring the secret is unchanged
// and nothing is stored, so an empty read-back is fine.
async function restoreStandalone(snapshot: string): Promise<string | null> {
  if ((await runCompose(composeArgs("stop", "backend", "agent-worker", "agent-serve", "bifrost"))) !== 0)
    return "could not stop the Vigil containers";
  // Redis too: the restore empties the agent-run queue there.
  if ((await runCompose(composeArgs("up", "-d", "--wait", "postgres", "redis"))) !== 0)
    return "postgres or redis did not start";
  const restored = await runCompose(
    composeArgs(
      "run", "--rm", "--no-deps", "-T", "-e", "JWT_SECRET_KEY",
      "--entrypoint", "python", "backup-pre-upgrade",
      "-m", "core.backup", "restore",
      "--repo", `${UPGRADE_DIR}/repo`, "--passphrase-file", `${UPGRADE_DIR}/passphrase`,
      "--snapshot", snapshot, "--bifrost-data", "/var/lib/vigil/bifrost",
    ),
  );
  // Read back even after a failure: an error past the swap may have rotated the
  // key. Same lookup as the restore's own; stdout is the key alone, and it
  // never reaches the splash or the app log.
  const key = await collect(
    spawnCompose(
      composeArgs(
        "run", "--rm", "--no-deps", "-T", "--entrypoint", "python", "backup-pre-upgrade", "-c",
        "from core.backup.restore import _stored_jwt_secret; print(_stored_jwt_secret() or '')",
      ),
    ),
  );
  const secret = key.stdout.trim().split(/\r?\n/).pop()?.trim();
  if (key.code === 0 && secret) writeConfig({ jwtSecret: secret });
  if (restored !== 0) return "see the log above";
  if (key.code !== 0) return "restored, but the rotated JWT secret could not be read back";
  return null;
}

async function restoreSource(snapshot: string): Promise<string | null> {
  return (await runScript("app_restore.sh", [snapshot])) === 0 ? null : "see the log above";
}

// The point to restore, when this release took it: `python -m core.backup
// current-point` in the backend image. A later release's upgrade replaces it.
async function currentPoint(): Promise<RestorePoint | null> {
  const r =
    mode === "standalone"
      ? await collect(
          spawnCompose(
            composeArgs(
              "run", "--rm", "--no-deps", "-T", "--entrypoint", "python", "backup-pre-upgrade",
              "-m", "core.backup", "current-point",
            ),
          ),
        )
      : await collect(
          spawn("bash", [path.join(scriptsDir(), "app_restore.sh"), "--point"], {
            cwd: repoRoot!,
            env: augmentedEnv(),
          }),
        );
  let point: { snapshot?: string; taken_by?: string; version?: string | null } = {};
  try {
    point = JSON.parse(r.stdout.trim().split(/\r?\n/).pop() || "{}");
  } catch {
    /* no point to offer */
  }
  return r.code === 0 && point.snapshot && point.taken_by === stackVersion()
    ? { snapshot: point.snapshot, version: point.version ?? null }
    : null;
}

// The tray entry is shown while that point exists.
async function refreshRestorePoint(): Promise<void> {
  restorePoint = await currentPoint();
  appLog(restorePoint ? `restore point ${restorePoint.snapshot} offered in the tray` : "no restore point to offer");
  updateTray();
}

function createSplash(): void {
  splashWindow = new BrowserWindow({
    width: 520,
    height: 380,
    resizable: false,
    frame: false,
    show: true,
    backgroundColor: "#0c0f14",
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });
  splashWindow.loadFile(path.join(__dirname, "..", "src", "splash.html"));
}

function createMainWindow(): void {
  // Reuse an existing window rather than opening a second one. Tray "Restart
  // Stack" tears the stack down and back up, then calls this again — a fresh
  // BrowserWindow would leave a stale one open whose close handler runs
  // app.quit(), killing the app the user just restarted. Reload so the reused
  // window re-fetches from the restarted backend, and clear any restart splash.
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.loadURL(BACKEND_URL);
    mainWindow.show();
    mainWindow.focus();
    if (splashWindow && !splashWindow.isDestroyed()) splashWindow.close();
    splashWindow = null;
    return;
  }
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 900,
    show: false,
    backgroundColor: "#0c0f14",
    title: "Vigil",
    // macOS only: hide the title bar so content runs edge-to-edge, with the
    // traffic lights floating over the nav rail. Every other platform keeps its
    // native frame — without an equivalent overlay, a frameless window would
    // have no close/minimize controls at all (the web UI provides none).
    ...(process.platform === "darwin"
      ? { titleBarStyle: "hiddenInset" as const, trafficLightPosition: { x: 8, y: 13 } }
      : {}),
    webPreferences: { contextIsolation: true, nodeIntegration: false },
  });
  mainWindow.loadURL(BACKEND_URL);
  // With the OS title bar hidden, the traffic lights would overlap the nav-rail
  // logo. Rather than resize the console (position:fixed; inset:0) — which
  // throws off every child sized with calc(100vh - X) and clips bottom content
  // like the rail user card — keep it full height and just: pad the rail top to
  // clear the lights, and make the rail + topbar draggable (Claude-style),
  // excluding their interactive elements so buttons still click. macOS only.
  if (process.platform === "darwin") {
    const TITLEBAR_CSS = `
      .rail { padding-top: 42px !important; }
      .rail, .topbar { -webkit-app-region: drag; }
      .rail button, .rail a, .rail input, .rail [role="button"],
      .topbar button, .topbar a, .topbar input, .topbar select,
      .topbar [role="button"], .topbar [tabindex] { -webkit-app-region: no-drag; }
    `;
    mainWindow.webContents.on("dom-ready", () => {
      mainWindow?.webContents.insertCSS(TITLEBAR_CSS);
    });
  }
  mainWindow.once("ready-to-show", () => {
    mainWindow?.show();
    if (splashWindow && !splashWindow.isDestroyed()) splashWindow.close();
    splashWindow = null;
  });
  // Closing the window means "I'm done" — quit the app, which runs the full
  // shutdown (before-quit). The `quitting` guard avoids recursing when quit
  // itself closes the window.
  mainWindow.on("close", () => {
    if (!quitting) app.quit();
  });
  mainWindow.on("closed", () => {
    mainWindow = null;
  });
}

async function bringUpSource(): Promise<boolean> {
  if (needsSetup()) {
    sendSplash("log", "First run: setting up dependencies (this can take a few minutes)…");
    if ((await runScript("app_setup.sh")) !== 0) {
      sendSplash("error", "Setup failed. See the log above.");
      return false;
    }
  }
  if ((await runScript("app_up.sh", [], "up")) !== 0) {
    const stop = diagnoseSource(scriptErr);
    if (stop) {
      await onUpgradeStop(stop);
      return false;
    }
    sendSplash("error", "Could not start the Vigil stack. See the log above.");
    return false;
  }
  return true;
}

async function bringUpStack(): Promise<void> {
  if (restoring) return;
  stackReady = false;
  updateTray();
  // Something already serving :6987 (a dev stack, or a previous run) would make
  // our own bind fail; adopt it instead of fighting over the port.
  if (await pingHealth()) {
    sendSplash("log", "Vigil is already running — connecting.");
    stackReady = true;
    updateTray();
    createMainWindow();
    return;
  }
  const ok = mode === "standalone" ? await bringUpStandalone() : await bringUpSource();
  if (!ok) return;
  // app_up.sh already waited on health; confirm before swapping windows.
  for (let i = 0; i < 30; i++) {
    if (await pingHealth()) {
      stackReady = true;
      updateTray();
      createMainWindow();
      void refreshRestorePoint();
      return;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  sendSplash("error", "Backend did not become reachable.");
}

function trayTemplate(): Electron.MenuItemConstructorOptions[] {
  return [
    { label: stackReady ? "Vigil — running" : "Vigil — starting…", enabled: false },
    { type: "separator" },
    {
      label: "Show Window",
      click: () => {
        if (mainWindow) mainWindow.show();
        else if (stackReady) createMainWindow();
      },
    },
    { label: "Open in Browser", enabled: stackReady, click: () => shell.openExternal(BACKEND_URL) },
    { type: "separator" },
    {
      label: "Restart Stack",
      click: async () => {
        // Leave containers up across a restart — faster, and bring-up reuses them.
        await stopStack(true);
        if (!splashWindow) createSplash();
        await bringUpStack();
      },
    },
    {
      label: "Stop Stack",
      enabled: stackReady,
      click: async () => {
        await stopStack();
        stackReady = false;
        updateTray();
      },
    },
    {
      label: "Restore Pre-Upgrade Point…",
      visible: restorePoint !== null,
      enabled: stackReady && !restoring,
      click: () => restorePoint && void restoreFlow(restorePoint),
    },
    { label: "Open Logs", click: () => openLogs() },
    { label: "Support Bundle Command…", click: () => void showSupportCommand() },
    { type: "separator" },
    { label: "Quit Vigil", click: () => app.quit() },
  ];
}

function updateTray(): void {
  if (tray) tray.setContextMenu(Menu.buildFromTemplate(trayTemplate()));
}

// The tray is a convenience, never a dependency: Linux needs libappindicator /
// StatusNotifier and GNOME dropped tray support outright, so Tray construction
// can legitimately throw there. Failing here must not stop the stack from
// starting, so swallow it and carry on windowed.
function createTray(): void {
  const iconPath = path.join(__dirname, "..", "build", "icons", "tray.png");
  if (!fs.existsSync(iconPath)) return;
  try {
    const img = nativeImage.createFromPath(iconPath);
    if (img.isEmpty()) return;
    if (process.platform === "darwin") img.setTemplateImage(true);
    tray = new Tray(img);
    tray.setToolTip("Vigil");
    updateTray();
  } catch (e) {
    tray = null;
    console.error("tray unavailable on this desktop:", e);
  }
}

ipcMain.handle("retry", async () => {
  await bringUpStack();
});

ipcMain.handle("quit", () => app.quit());

// The reason is collected on the splash: dialog.showMessageBox has no field.
ipcMain.handle("acknowledge", async (_e, reason: unknown) => {
  if (typeof reason !== "string" || !reason.trim()) return;
  writeConfig({ upgradeAckVersion: stackVersion(), upgradeAckReason: reason.trim() });
  appLog(`upgrade to ${stackVersion()} acknowledged without a restore point`);
  await bringUpStack();
});

app.whenReady().then(async () => {
  appLog = openAppLog(app.getPath("logs"));
  // Order matters: the external apps we drive must exist, and we must know
  // where the source tree is, before any script can run.
  if (!(await checkDependencies())) return app.exit(1);

  // A checkout wins when present: its live source is the point of running from
  // one. Otherwise fall back to images, and only ask for a folder as a last
  // resort — an installed copy has no repo and needs no prompt. VIGIL_MODE
  // overrides the choice, which is the only way to exercise standalone on a
  // machine that has a checkout.
  repoRoot = process.env.VIGIL_MODE === "standalone" ? null : findRepoRoot();
  if (!repoRoot && standaloneAvailable()) {
    mode = "standalone";
  } else {
    repoRoot = repoRoot ?? (await promptForRepoRoot());
    if (!repoRoot) return app.exit(1);
    mode = "source";
  }

  createSplash();
  createTray();
  bringUpStack();
  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      if (stackReady) createMainWindow();
      else createSplash();
    }
  });
});

// Full shutdown on quit: stop the backend AND the Docker containers the app
// started ("close it and it shuts everything down"). Ollama is left alone — it
// may be the user's own instance; Docker Desktop itself stays running. Hold the
// quit until app_down.sh returns so nothing is orphaned.
app.on("before-quit", async (e) => {
  if (quitting || !mode) return;
  e.preventDefault();
  quitting = true;
  if (mainWindow && !mainWindow.isDestroyed()) mainWindow.hide();
  const teardown = (async () => {
    // `down` without -v: containers go, the volumes holding cases and
    // credentials stay.
    if (mode === "standalone") {
      // `down` removes the containers and their logs, so save them first. The
      // 5 s cap leaves most of the 15 s quit deadline for `down` itself.
      await snapshotContainerLogs(
        spawnCompose,
        composeArgs("logs", "--no-color", "--timestamps"),
        app.getPath("logs"),
        5000,
      ).catch(() => {});
      await runCompose(composeArgs("down"));
    } else await runScript("app_down.sh", ["--stop-docker"]);
  })().catch(() => {}); // best effort
  const deadline = new Promise((r) => setTimeout(r, 15000)); // a wedged daemon must not trap the quit
  await Promise.race([teardown, deadline]);
  app.exit(0);
});
