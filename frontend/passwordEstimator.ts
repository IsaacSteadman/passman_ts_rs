import { ZxcvbnFactory } from "@zxcvbn-ts/core";
import * as common from "@zxcvbn-ts/language-common";
import * as english from "@zxcvbn-ts/language-en";

/** Builds the strength estimator. This module holds the dictionaries (about
 *  1.7 MB of script), so it's loaded only when a password is checked. */
export function createEstimator(): ZxcvbnFactory {
  return new ZxcvbnFactory({
    translations: english.translations,
    graphs: common.adjacencyGraphs,
    dictionary: { ...common.dictionary, ...english.dictionary },
  });
}
