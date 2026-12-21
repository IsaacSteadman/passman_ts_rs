import type { PassTableData, PasswordCellData } from "./PassTable";

export function knownPasswordType(
  type: string,
): type is PasswordCellData["type"] {
  return (
    type === "password" ||
    type === "mfa-key" ||
    type === "passkey" ||
    type === "symmetric-key" ||
    type === "key-pair"
  );
}

export function classifyTable(table: PassTableData) {
  return table.columns.every(
    (column) =>
      column.type === "textarea" ||
      column.type === "link" ||
      (column.type === "password" &&
        column.data.every((cell) => knownPasswordType(cell.type))),
  )
    ? "writable"
    : "read-only";
}
