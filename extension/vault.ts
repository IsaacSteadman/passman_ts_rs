import "../frontend/main.less";
import { initWasm } from "../frontend/passman_crypto_glue";
import { initOfflineBackup } from "../frontend/offlineBackup";

void initWasm().then(() => {
  initOfflineBackup();
  document.getElementById("open-offline")!.click();
});
