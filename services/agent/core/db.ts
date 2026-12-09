import { readFileSync } from "node:fs";
import type { ConnectionOptions } from "node:tls";
import type { PoolConfig } from "pg";
import { logger } from "./log.js";

const log = logger("agent.db");

// Names the source used and the file left unused, never a value.
function shadowed(source: string): void {
  const file = process.env["POSTGRES_PASSWORD_FILE"];
  if (file) log.warn("POSTGRES_PASSWORD_FILE is not used: a higher source supplies the password", { file, source });
}

// Password order: DATABASE_URL, then a non-empty POSTGRES_PASSWORD, then the file
// POSTGRES_PASSWORD_FILE names (Compose's secret), trimmed like the Python reader.
// A missing or empty file is fatal; a pointer a higher source shadows is logged once.
function postgresPassword(): string | undefined {
  const value = process.env["POSTGRES_PASSWORD"];
  if (value !== undefined && value !== "") {
    shadowed("POSTGRES_PASSWORD");
    return value;
  }
  const file = process.env["POSTGRES_PASSWORD_FILE"];
  if (!file) return undefined;
  let fromFile = "";
  let why = "it is empty";
  try {
    fromFile = readFileSync(file, "utf8").trim();
  } catch (err) {
    why = `it could not be read (${(err as NodeJS.ErrnoException).code ?? err})`;
  }
  if (fromFile === "") {
    const fix = file.startsWith("/run/secrets/")
      ? "On Compose, run ./start.sh secrets, export the lines it prints, then recreate the services that read it (docker compose up -d --force-recreate)."
      : "./start.sh creates it and sets the database to match.";
    throw new Error(`POSTGRES_PASSWORD_FILE names ${file}, but ${why}. ${fix}`);
  }
  return fromFile;
}

// TLS from POSTGRES_SSL_MODE, read as the Python engine reads it
// (core/storage/connection.py). At `prefer` (the default) Python sends no sslmode
// and libpq falls to PGSSLMODE; undefined here lets pg do the same. pg cannot
// fall back from TLS to cleartext, so `prefer`/`allow` alone stay cleartext, as
// against the bundled Postgres, which offers no TLS. The CA is PGSSLROOTCERT,
// else Node's store (plus NODE_EXTRA_CA_CERTS, which the chart's caBundle sets).
function sslConfig(): PoolConfig["ssl"] {
  const mode = (process.env["POSTGRES_SSL_MODE"] ?? "").trim().toLowerCase();
  if (mode === "" || mode === "prefer" || mode === "allow") return undefined;
  if (mode === "disable") return false;
  const root = process.env["PGSSLROOTCERT"];
  const ca = root && root !== "system" ? readFileSync(root, "utf8") : undefined;
  const opts: ConnectionOptions = ca ? { ca } : {};
  switch (mode) {
    case "require":
      // libpq checks the chain, not the name, at require when a root cert is set.
      return ca ? { ...opts, checkServerIdentity: () => undefined } : { rejectUnauthorized: false };
    case "verify-ca":
      return { ...opts, checkServerIdentity: () => undefined };
    case "verify-full":
      return opts;
  }
  throw new Error(`POSTGRES_SSL_MODE=${mode} is not a libpq sslmode (disable, allow, prefer, require, verify-ca, verify-full)`);
}

// DATABASE_URL wins when it is set, but a deployed process has no DSN to pass:
// the chart ships discrete POSTGRES_* vars because Kubernetes `$(VAR)`
// substitution does no URL-encoding, so a password containing @ or / would render
// a malformed one (infra/helm/vigil/templates/_env.tpl). pg takes the parts, so
// nothing needs encoding either way.
//
// Here rather than in worker.ts because both entry points open a pool: the worker
// drains the queue and serve answers the HTTP surface, and they are separate
// Deployments since #635.
export function poolConfig(): PoolConfig {
  const url = process.env["DATABASE_URL"];
  if (url !== undefined && url !== "") {
    shadowed("DATABASE_URL");
    // An sslmode (or other ssl param) in the URL wins, as it does for Python.
    const params = new URL(url).searchParams;
    const inUrl = ["sslmode", "ssl", "sslrootcert", "sslcert", "sslkey"].some((k) => params.has(k));
    const ssl = inUrl ? undefined : sslConfig();
    return ssl === undefined ? { connectionString: url } : { connectionString: url, ssl };
  }

  const host = process.env["POSTGRES_HOST"];
  if (host === undefined || host === "") {
    throw new Error("set DATABASE_URL, or POSTGRES_HOST and the other POSTGRES_* vars");
  }
  const ssl = sslConfig();
  return {
    host,
    port: Number(process.env["POSTGRES_PORT"] ?? 5432),
    database: process.env["POSTGRES_DB"],
    user: process.env["POSTGRES_USER"],
    password: postgresPassword(),
    ...(ssl === undefined ? {} : { ssl }),
  };
}

export interface RedisConfig {
  host: string;
  port: number;
  db: number;
  password?: string;
  // TLS, which ioredis reads from this same field. Set from the URL's scheme
  // below: an external Redis reaches the agent as a URL and nowhere else.
  tls?: Record<string, never>;
}

// The parts win, unlike poolConfig above: vigil.env hands every pod a REDIS_URL
// for Python's sake, and under Bitnami auth the kubelet substitutes the password
// into it unencoded, so one holding @ / : or # parses to the wrong thing.
export function redisConfig(): RedisConfig {
  const host = process.env["REDIS_HOST"];
  if (host !== undefined && host !== "") {
    const password = process.env["REDIS_PASSWORD"];
    return {
      host,
      port: Number(process.env["REDIS_PORT"] ?? 6379),
      db: Number(process.env["REDIS_DB"] ?? 0),
      ...(password === undefined || password === "" ? {} : { password }),
    };
  }

  // Decoded: new URL() leaves the password percent-encoded.
  const url = new URL(process.env["REDIS_URL"] ?? "redis://localhost:6379/0");
  return {
    host: url.hostname,
    port: Number(url.port || 6379),
    db: Number(url.pathname.slice(1) || 0),
    ...(url.password === "" ? {} : { password: decodeURIComponent(url.password) }),
    // A rediss:// URL asks for TLS, and reading only host/port/password off it
    // would dial the TLS port in the clear. Azure Cache for Redis answers a
    // plaintext client with nothing at all -- no error to log, just a socket
    // that never speaks -- so the connection churns through retries, BullMQ
    // never takes the queue, and /readyz answers 503 while /healthz stays green.
    // The scheme is the only place this is said: the discrete REDIS_HOST form is
    // emitted for an in-cluster Redis alone, which has no TLS to ask for.
    ...(url.protocol === "rediss:" ? { tls: {} } : {}),
  };
}
