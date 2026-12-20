import { download } from "./dialog";
import { callNative, nativeBridge } from "./nativeApp";
import { toBase64Url } from "./passman_crypto_glue";

export let savingNative = false;
export async function saveLocal(
  name: string,
  data: string | Uint8Array<ArrayBuffer>,
) {
  if (nativeBridge()) {
    if (savingNative) throw new Error("Finish the current file save first.");
    savingNative = true;
    try {
      await callNative("saveFile", {
        name,
        type: "application/octet-stream",
        ...(typeof data === "string"
          ? { text: data }
          : { binary: toBase64Url(data) }),
      });
    } finally {
      savingNative = false;
    }
  } else download(name, data);
}
