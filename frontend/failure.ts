// Shared by all three clients. Keep contextual details separate from the
// decision to retry, request credentials, or require a newer reader.
export const messages = {
  credentials: "Wrong username or password.",
  update: "Update Passman to continue.",
  invalid: "Verification failed. The data may have been changed.",
  damaged: "Passman couldn't read the data. It may be damaged.",
  offline: "Offline. Can't reach the server.",
  server: "Server error.",
};
export type FailureKind = keyof typeof messages;

export class Failure extends Error {
  constructor(
    readonly kind: FailureKind,
    message = messages[kind],
  ) {
    super(message);
  }
}

/** Preserve status and error code for callers that handle individual
 * conflicts or policy errors. Extra response fields are informational. */
export class ServerError extends Failure {
  constructor(
    readonly status: number,
    readonly type: string | null,
    detail: string,
    readonly suite?: unknown,
    refusal?: Failure,
  ) {
    const kind =
      type === "kdf-mismatch" || status === 426 || type === "update-required"
        ? "update"
        : type === "E_AUTH" || type === "E_SERVER_NS"
          ? "credentials"
          : "server";
    super(
      refusal?.kind ?? kind,
      refusal?.message ??
        (type === "server-update-required"
          ? "The server needs an update before this change can be saved."
          : kind === "server"
            ? `${messages.server} (${status}) ${detail}`
            : kind === "credentials" && type === "E_SERVER_NS"
              ? "Check the server password and namespace."
              : messages[kind]),
    );
  }
}

export async function describeError(response: Response): Promise<ServerError> {
  if (response.status === 426)
    return new ServerError(426, "update-required", "");
  const text = await response.text();
  let type: string | null = null;
  let detail = text;
  let suite: unknown;
  try {
    const body: unknown = JSON.parse(text);
    if (body && typeof body === "object") {
      if ("suite" in body) suite = body.suite;
      if ("type" in body && typeof body.type === "string") type = body.type;
      if ("policy_message" in body && typeof body.policy_message === "string")
        detail = body.policy_message;
      else if ("message" in body && typeof body.message === "string")
        detail = body.message;
    }
  } catch {
    // The server or a proxy returned plain text.
  }
  return new ServerError(response.status, type, detail, suite);
}
