// The WebAssembly crypto module, for modules that are also loaded without it
// (the unit tests run some in Node, which can't load it): set by `initWasm`
// (passman_crypto_glue.ts) before the app uses anything.

import type * as PassmanCrypto from "passman_crypto";

let loaded: typeof PassmanCrypto | null = null;

export function setWasm(module: typeof PassmanCrypto): void {
  loaded = module;
}

export function wasm(): typeof PassmanCrypto {
  if (loaded == null) throw new Error("The crypto module isn't loaded yet.");
  return loaded;
}
