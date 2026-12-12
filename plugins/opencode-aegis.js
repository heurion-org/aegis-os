// Aegis OS OpenCode plugin (V1 `server` hooks + V2 `setup` placeholder).
// The plugin only talks to the per-session broker over AOS_CONTROL_SOCKET; it does not
// implement policy itself. Outside `aos run` it is inert.

import net from "node:net";

const MAX_BROKER_RESPONSE_BYTES = 2 * 1024 * 1024;

function isAegisSessionActive() {
  return Boolean(
    process.env.AOS_CONTROL_SOCKET ||
      (process.env.AOS_ENFORCEMENT &&
        process.env.AOS_ENFORCEMENT.toLowerCase() !== "unsandboxed")
  );
}

function brokerRequest(method, path, payload, timeoutMs = 5000) {
  const socketPath = process.env.AOS_CONTROL_SOCKET;
  const token = process.env.AOS_SESSION_TOKEN;
  if (!socketPath || !token) {
    return Promise.reject(new Error("Aegis broker is not available in this session"));
  }
  if (/[\r\n]/.test(token)) {
    return Promise.reject(new Error("invalid Aegis session token"));
  }
  const body = payload === undefined ? "" : JSON.stringify(payload);
  const request =
    `${method} ${path} HTTP/1.1\r\n` +
    "Host: aegis-session-broker\r\n" +
    `X-Aegis-Token: ${token}\r\n` +
    "Content-Type: application/json\r\n" +
    `Content-Length: ${Buffer.byteLength(body)}\r\n` +
    "Connection: close\r\n\r\n" +
    body;

  return new Promise((resolve, reject) => {
    const socket = net.createConnection(socketPath, () => socket.write(request));
    const chunks = [];
    let totalBytes = 0;
    let settled = false;
    const fail = (error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(error);
    };
    socket.setTimeout(timeoutMs, () => fail(new Error("Aegis broker request timed out")));
    socket.on("data", (chunk) => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > MAX_BROKER_RESPONSE_BYTES) {
        fail(new Error("Aegis broker response exceeded 2 MiB limit"));
        return;
      }
      chunks.push(chunk);
    });
    socket.on("error", fail);
    socket.on("end", () => {
      if (settled) return;
      settled = true;
      const data = Buffer.concat(chunks).toString("utf8");
      const split = data.indexOf("\r\n\r\n");
      if (split < 0) return reject(new Error("malformed Aegis broker response"));
      const head = data.slice(0, split);
      const bodyText = data.slice(split + 4);
      const statusLine = head.split("\r\n")[0] || "";
      let parsed = null;
      try {
        parsed = JSON.parse(bodyText);
      } catch {
        if (!/^HTTP\/1\.[01] 200\b/.test(statusLine)) {
          return reject(new Error(`Aegis broker returned ${statusLine}`));
        }
        return reject(new Error(`Aegis broker returned non-JSON: ${bodyText.slice(0, 200)}`));
      }
      if (!/^HTTP\/1\.[01] 200\b/.test(statusLine)) {
        return reject(new Error(parsed?.error || `Aegis broker returned ${statusLine}`));
      }
      resolve(parsed);
    });
    socket.on("close", () => {
      fail(new Error("Aegis broker closed connection before response completed"));
    });
  });
}

function formatEscalationSuffix(decision) {
  const escId = decision?.escalation_id;
  if (!escId) return "";
  return ` (escalation_id: ${escId}; approve with \`aegis-os approve ${escId}\`)`;
}

function decisionError(decision) {
  const effect = decision?.effect || "deny";
  const reason =
    decision?.reason ||
    decision?.suggested_lease_scope ||
    "Aegis policy requires human approval";
  const err = new Error(`[Aegis ${effect}] ${reason}${formatEscalationSuffix(decision)}`);
  if (decision?.escalation_id) {
    err.escalation_id = decision.escalation_id;
  }
  return err;
}

export default {
  id: "heurion.aegis",

  // OpenCode V1 loader.
  async server() {
    if (!isAegisSessionActive()) return {};
    if (!process.env.AOS_CONTROL_SOCKET || !process.env.AOS_SESSION_TOKEN) {
      console.warn(
        "[Aegis fail-closed] Active Aegis session detected without AOS_CONTROL_SOCKET or AOS_SESSION_TOKEN; tool execution and permission hooks will fail closed."
      );
    }
    return {
      "tool.execute.before": async (event, output) => {
        let decision;
        try {
          decision = await brokerRequest("POST", "/v1/adapter/evaluate", {
            tool: event.tool,
            input: output.args ?? {},
          });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          console.warn(
            `[Aegis fail-closed] tool.execute.before broker evaluation failed for '${event?.tool ?? "unknown"}': ${msg}`
          );
          throw err;
        }
        if (!decision || decision.effect !== "allow") {
          const err = decisionError(decision);
          if (decision?.effect === "ask") {
            console.warn(err.message);
          }
          throw err;
        }
      },

      "tool.execute.after": async (event, output) => {
        try {
          await brokerRequest("POST", "/v1/adapter/effect", {
            tool: event.tool,
            input: output?.args ?? event?.args ?? {},
            effect: "observed",
            output: { title: output?.title ?? "" },
          });
        } catch (err) {
          // Effect telemetry must never break a tool that already completed,
          // but log diagnostics so broker disconnects remain observable.
          const msg = err instanceof Error ? err.message : String(err);
          console.warn(
            `[Aegis telemetry] tool.execute.after effect report failed for '${event?.tool ?? "unknown"}': ${msg}`
          );
        }
      },

      "permission.ask": async (input, output) => {
        try {
          const decision = await brokerRequest("POST", "/v1/adapter/evaluate", {
            tool: input?.type ?? "permission",
            input,
          });
          if (!decision || decision.effect !== "allow") {
            const status = decision?.effect === "ask" ? "ask" : "deny";
            output.status = status;
            if (decision?.escalation_id) {
              output.escalation_id = decision.escalation_id;
            }
            const reason =
              decision?.reason ||
              decision?.suggested_lease_scope ||
              "Aegis policy requires human approval";
            output.reason = `[Aegis ${status}] ${reason}${formatEscalationSuffix(decision)}`;
            console.warn(output.reason);
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          console.warn(
            `[Aegis fail-closed] permission.ask broker evaluation failed for '${input?.type ?? "permission"}': ${msg}`
          );
          if (isAegisSessionActive()) {
            output.status = "deny";
            output.reason = `[Aegis fail-closed] Broker evaluation failed: ${msg}`;
          }
          // Outside an active Aegis session, fall back to OpenCode's native permission decision.
        }
      },

      "shell.env": async (_input, output) => {
        if (isAegisSessionActive()) {
          if (process.env.AOS_CONTROL_SOCKET) {
            output.env.AOS_CONTROL_SOCKET = process.env.AOS_CONTROL_SOCKET;
          }
          if (process.env.AOS_SESSION_TOKEN) {
            output.env.AOS_SESSION_TOKEN = process.env.AOS_SESSION_TOKEN;
          }
          output.env.AOS_ENFORCEMENT = process.env.AOS_ENFORCEMENT ?? "";
        }
      },
    };
  },

  // OpenCode V2 loader currently has no tool hooks; fail loudly when Aegis enforcement is
  // active instead of silently running unguarded.
  async setup() {
    if (isAegisSessionActive()) {
      throw new Error(
        "Aegis OS plugin cannot enforce tool policies on OpenCode V2 (setup() lacks tool hooks); use OpenCode V1 server hooks or an enforced sandbox."
      );
    }
  },
};
