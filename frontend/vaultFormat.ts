import { Failure } from "./failure";
export const currentFormat = { format: 1, readVersion: 1, writeVersion: 1 };
export type VaultFormat = typeof currentFormat;
export const readOnlyMessage =
  "Read-only vault. Update Passman to make changes.";

export function classifyVault(value: unknown) {
  if (!value || typeof value !== "object") return "invalid";
  const { format, readVersion, writeVersion } = value as VaultFormat;
  if (
    ![format, readVersion, writeVersion].every(Number.isSafeInteger) ||
    readVersion < 1 ||
    writeVersion < readVersion ||
    format < writeVersion
  )
    return "invalid";
  if (readVersion > currentFormat.format) return "update";
  return writeVersion > currentFormat.format ? "read-only" : "writable";
}

export class VaultFormatError extends Failure {
  constructor(message: string, kind: "update" | "damaged" = "update") {
    super(kind, message);
  }
}

export function checkVault(value: unknown, writing = false): void {
  switch (classifyVault(value)) {
    case "invalid":
      throw new VaultFormatError("Invalid vault version.", "damaged");
    case "update":
      throw new VaultFormatError("Update Passman to open this vault.");
    case "read-only":
      if (writing) throw new VaultFormatError(readOnlyMessage);
      return;
    case "writable":
      return;
  }
}

// A writable document may have come from a newer writer. Check the original
// gates before recording this writer's version, including for offline drafts.
export function forWrite<T extends VaultFormat>(value: T): T {
  checkVault(value, true);
  return { ...value, ...currentFormat };
}
