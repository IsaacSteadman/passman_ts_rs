import { Failure } from "./failure";

export const deviceFormat = 1;
export const newerDevice =
  "This device's data was saved by a newer Passman. Update Passman to use it.";

export function currentRecord(record: unknown): boolean {
  return (
    !!record &&
    typeof record === "object" &&
    "format" in record &&
    record.format === deviceFormat
  );
}

export function checkRecord(record: unknown) {
  if (!currentRecord(record)) throw new Failure("update", newerDevice);
}

export function storageError(error: DOMException | null) {
  return error?.name === "VersionError"
    ? new Failure("update", newerDevice)
    : error;
}

// Check and merge under the same lock as the write. A different tab may
// have upgraded a record after this session read it.
export function changeRecord(
  tx: IDBTransaction,
  store: string,
  id: string,
  value?: object,
) {
  const records = tx.objectStore(store);
  const request = records.get(id);
  request.onsuccess = () => {
    const old: unknown = request.result;
    if (
      old !== undefined &&
      (!currentRecord(old) ||
        (value &&
          "suite" in value &&
          typeof value.suite === "number" &&
          (old as { suite: number }).suite > value.suite))
    ) {
      tx.abort();
      return;
    }
    if (!value) records.delete(id);
    else records.put({ ...(old as object), ...value, format: deviceFormat });
  };
}
