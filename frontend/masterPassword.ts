import { ZxcvbnFactory } from "@zxcvbn-ts/core";
import * as common from "@zxcvbn-ts/language-common";
import * as english from "@zxcvbn-ts/language-en";

// Bundled dictionaries work offline. Only evaluate newly chosen passwords.
let estimator: ZxcvbnFactory | undefined;

export function masterPasswordProblem(
  username: string,
  password: string,
): string | null {
  estimator ??= new ZxcvbnFactory({
    translations: english.translations,
    graphs: common.adjacencyGraphs,
    dictionary: { ...common.dictionary, ...english.dictionary },
  });
  const { score, feedback } = estimator.check(password, [username]);
  if (score >= 3) return null;
  return [
    `Master password too weak (${score}/4, minimum 3/4).`,
    feedback.warning,
    ...feedback.suggestions,
    "Try four or more randomly chosen words.",
  ].filter(Boolean).join(" ");
}
