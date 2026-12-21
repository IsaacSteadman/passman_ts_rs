import type { ZxcvbnFactory } from "@zxcvbn-ts/core";

// The dictionaries load only when a new master password is chosen (the
// service worker still caches them for offline use).
let estimator: Promise<ZxcvbnFactory> | undefined;

async function loadEstimator(): Promise<ZxcvbnFactory> {
  const { createEstimator } = await import("./passwordEstimator");
  return createEstimator();
}

/** Why `password` is too weak to be a master password, or null if it's
 *  strong enough. A password that can't be checked is refused. */
export async function masterPasswordProblem(
  username: string,
  password: string,
): Promise<string | null> {
  let checker: ZxcvbnFactory;
  try {
    checker = await (estimator ??= loadEstimator());
  } catch (e) {
    estimator = undefined;
    return `Couldn't load the password strength check (${e}). Try again.`;
  }
  const { score, feedback } = checker.check(password, [username]);
  if (score >= 3) return null;
  return [
    `Master password too weak (${score}/4, minimum 3/4).`,
    feedback.warning,
    ...feedback.suggestions,
    "Try four or more randomly chosen words.",
  ]
    .filter(Boolean)
    .join(" ");
}
