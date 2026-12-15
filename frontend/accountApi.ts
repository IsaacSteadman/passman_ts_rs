// Requests to the server's account routes (boot release, push), with the
// unlocked account's credentials.

import type { Session } from "./contentArea";
import { credentialHeaders } from "./loginArea";
import { serverFetch, serverUrl } from "./serverOrigin";

/** An error answer from the server: its message and "type". */
export class ApiError extends Error {
  constructor(
    message: string,
    readonly type: string | null,
    readonly status: number,
  ) {
    super(message);
  }
}

export async function accountRequest(
  session: Session,
  method: string,
  path: string,
  body?: unknown,
): Promise<Response> {
  const url = serverUrl(path);
  url.searchParams.set("username", session.username);
  if (session.serverNs != null)
    url.searchParams.set("server_ns", session.serverNs);
  const response = await serverFetch(url, {
    method,
    headers: {
      ...credentialHeaders(session.authKeyB64, session.serverPass),
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store",
  });
  if (!response.ok) {
    const text = await response.text();
    let message = `${response.status} ${response.statusText}`;
    let type: string | null = null;
    try {
      const parsed = JSON.parse(text) as { message?: unknown; type?: unknown };
      if (typeof parsed.message === "string") message = parsed.message;
      if (typeof parsed.type === "string") type = parsed.type;
    } catch {
      if (text) message = text;
    }
    throw new ApiError(message, type, response.status);
  }
  return response;
}
