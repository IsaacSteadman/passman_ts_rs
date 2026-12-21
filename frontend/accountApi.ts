import { Failure } from "./failure";
// Requests to the server's account routes (boot release, push), with the
// unlocked account's credentials.

import type { Session } from "./contentArea";
import { credentialHeaders, describeError } from "./loginArea";
import { serverFetch, serverUrl } from "./serverOrigin";

export { ServerError as ApiError } from "./failure";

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
      ...credentialHeaders(
        session.authKeyB64,
        session.serverPass,
        session.suite,
      ),
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store",
  }).catch(() => {
    throw new Failure("offline");
  });
  if (!response.ok) throw await describeError(response, session.suite);
  return response;
}
