import type { ZxcvbnFactory } from "@zxcvbn-ts/core";

// The dictionaries load only when a new password is chosen (the service
// worker still caches them for offline use).
let estimator: Promise<ZxcvbnFactory> | undefined;

async function loadEstimator(): Promise<ZxcvbnFactory> {
  const { createEstimator } = await import("./passwordEstimator");
  return createEstimator();
}

/** Starts loading the checker ahead of use, e.g. while the device is still
 *  online. A failure is reported when a password is checked. */
export function preloadPasswordCheck(): void {
  void (estimator ??= loadEstimator()).catch(() => {
    estimator = undefined;
  });
}

/** zxcvbn's top score: an estimated 10^10 guesses or more. */
const MIN_SCORE = 4;

/** Why `password` is too weak to protect a vault, or null if it's strong
 *  enough. `label` names it in the message ("Master password"), and
 *  `userInputs` are words an attacker would try first, like the username.
 *  A password that can't be checked is refused. */
export async function passwordProblem(
  label: string,
  password: string,
  userInputs: string[] = [],
): Promise<string | null> {
  let checker: ZxcvbnFactory;
  try {
    checker = await (estimator ??= loadEstimator());
  } catch (e) {
    estimator = undefined;
    return `Couldn't load the password strength check (${e}). Try again.`;
  }
  const { score, feedback } = checker.check(password, userInputs);
  if (score >= MIN_SCORE) return null;
  return [
    `${label} too weak (${score}/4, minimum ${MIN_SCORE}/4).`,
    feedback.warning,
    ...feedback.suggestions,
    "Try four or more randomly chosen words.",
  ]
    .filter(Boolean)
    .join(" ");
}
