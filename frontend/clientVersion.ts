import { version } from "../package.json";

export type ClientKind = "web" | "extension" | "android";
export function clientHeader(kind: ClientKind) {
  return { "Passman-Client": `${kind}/${version}` };
}
