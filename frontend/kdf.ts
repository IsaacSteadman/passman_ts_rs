import { Failure } from "./failure";

// IDs only. All parameters and domain labels are compiled into Rust.
export const newestSuite = 1;
const suites = new Set([1]);
export const weaker =
  "The server reported weaker key protection than this device has used. The account was not unlocked.";
export function chooseSuite({
  reported,
  pinned = 0,
  sent,
  supported = suites,
  minimum = 1,
}: {
  reported: unknown;
  pinned?: number;
  sent?: number;
  supported?: ReadonlySet<number>;
  minimum?: number;
}): number {
  if (
    typeof reported !== "number" ||
    !Number.isSafeInteger(reported) ||
    !Number.isSafeInteger(pinned) ||
    pinned < 0
  )
    throw new Failure("invalid");
  if (reported < minimum || reported < pinned)
    throw new Failure("invalid", weaker);
  if (!supported.has(reported)) throw new Failure("update");
  if (reported === sent) throw new Failure("invalid");
  return reported;
}
